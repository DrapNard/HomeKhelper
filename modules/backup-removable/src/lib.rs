//! A backup transport for already-mounted removable media.
//!
//! This plugin writes only below a configured mount root and never mounts or formats devices. A
//! separately authorized storage provider must mount removable media first. The system inspector
//! accepts only Linux block mounts whose backing device reports `removable=1`; unsupported or
//! ambiguous devices fail closed.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_backup_source::{AppVolumeSnapshotManager, BackupOperationGate, BackupSource};
use homekhelper_events::EventBus;
#[cfg(target_os = "linux")]
use homekhelper_events::{Event, STORAGE_MOUNT_CHANGED_TOPIC};
use homekhelper_plugin_api::{
    InvocationContext, OperationKind, Plugin, PluginContext, PluginMetadata, PluginOperation,
    PluginTier,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{Arc, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};
#[cfg(target_os = "linux")]
use std::{
    io::{self, ErrorKind},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::Mutex,
    time::Duration,
};
#[cfg(target_os = "linux")]
use tokio::{io::unix::AsyncFd, task::JoinHandle};
use uuid::Uuid;

const PLANS_NAMESPACE: &str = "backup.removable.plans";
const MANIFEST_NAME: &str = ".homekhelper-manifest.json";
const MANIFEST_SCHEMA_VERSION: u32 = 1;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MANIFEST_FILES: usize = 100_000;
#[cfg(target_os = "linux")]
const STALE_STAGING_AGE: Duration = Duration::from_secs(24 * 60 * 60);
#[cfg(target_os = "linux")]
const MAX_UEVENT_BYTES: usize = 4096;
#[cfg(target_os = "linux")]
const MAX_UEVENTS_PER_BATCH: usize = 64;
#[cfg(target_os = "linux")]
const UEVENT_DEBOUNCE: Duration = Duration::from_millis(200);
#[cfg(target_os = "linux")]
const UEVENT_RETRY_BASE: Duration = Duration::from_secs(1);
#[cfg(target_os = "linux")]
const UEVENT_RETRY_MAX: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct BackupManifest {
    schema_version: u32,
    files: Vec<BackupManifestFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct BackupManifestFile {
    path: String,
    size: u64,
    sha256: String,
}

/// A versioned backup stored below an already mounted removable filesystem.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RemovableBackupPlan {
    pub id: String,
    pub name: String,
    /// A portable child directory of the plugin's fixed removable-media mount root, never a host path.
    pub mount_id: String,
    pub source: String,
    pub destination: String,
    pub enabled: bool,
    #[serde(default)]
    pub keep_versions: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RemovableBackupVersion {
    pub version: String,
}

/// Identity of one mounted removable-filesystem instance.
///
/// The Linux `STATX_MNT_ID_UNIQUE` value distinguishes a device unmounted and replaced at the
/// same path even when the kernel reuses both its ordinary mount ID and `major:minor` number. The
/// device number additionally binds the mount to its backing block device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovableMountIdentity {
    pub unique_mount_id: u64,
    pub device_major_minor: String,
}

/// Host-specific proof that a resolved directory is backed by removable block media.
///
/// The trait is injected so the copy/retention boundaries are testable without a real share.
pub trait RemovableMountInspector: Send + Sync {
    fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>>;
}

#[derive(Default)]
pub struct SystemRemovableMountInspector;

impl RemovableMountInspector for SystemRemovableMountInspector {
    fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
        #[cfg(target_os = "linux")]
        {
            let mountinfo =
                fs::read_to_string("/proc/self/mountinfo").context("read Linux mount table")?;
            removable_mount_identity_from(
                mount,
                &mountinfo,
                Path::new("/sys/dev/block"),
                Path::new("/sys"),
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = mount;
            Ok(None)
        }
    }
}

#[cfg(target_os = "linux")]
fn removable_mount_identity_from(
    mount: &Path,
    mountinfo: &str,
    dev_block_root: &Path,
    sys_root: &Path,
) -> Result<Option<RemovableMountIdentity>> {
    let canonical = fs::canonicalize(mount).context("resolve removable-media mount")?;
    let sys_root = fs::canonicalize(sys_root).context("resolve Linux sysfs root")?;
    let (current_mount_id, current_identity) = statx_removable_mount_identity(&canonical)?;
    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        let mut before_fields = before.split_whitespace();
        let Some(mount_id) = before_fields
            .next()
            .and_then(|value| value.parse::<u64>().ok())
        else {
            continue;
        };
        if mount_id != current_mount_id {
            continue;
        }
        let _parent = before_fields.next();
        let Some(major_minor) = before_fields.next() else {
            continue;
        };
        if major_minor != current_identity.device_major_minor {
            continue;
        }
        let _root = before_fields.next();
        let Some(point) = before_fields.next() else {
            continue;
        };
        let filesystem = after.split_whitespace().next().unwrap_or_default();
        if matches!(
            filesystem,
            "tmpfs" | "devtmpfs" | "overlay" | "cifs" | "smb3"
        ) {
            continue;
        }
        if fs::canonicalize(unescape_mountinfo_path(point))
            .ok()
            .as_deref()
            == Some(canonical.as_path())
        {
            if removable_block_device(major_minor, dev_block_root, &sys_root)? {
                return Ok(Some(current_identity));
            }
            return Ok(None);
        }
    }
    Ok(None)
}

/// Read the kernel's non-reused mount identity and bind it to the ordinary ID used by mountinfo.
/// The two unique-ID reads bracket the ordinary-ID read so a mount replacement during inspection
/// is detected. Older kernels do not support this statx request; removable backups fail closed
/// instead of falling back to an ID that can be reused after unmount.
#[cfg(target_os = "linux")]
fn statx_removable_mount_identity(mount: &Path) -> Result<(u64, RemovableMountIdentity)> {
    const STATX_MNT_ID_UNIQUE: libc::c_uint = 0x0000_4000;
    const STATX_MNT_ID: libc::c_uint = 0x0000_1000;

    let path = CString::new(mount.as_os_str().as_bytes())
        .context("removable-media mount path contains a NUL byte")?;
    let read_mount_fields = |mask: libc::c_uint| -> Result<(u64, String)> {
        // SAFETY: statx is an output-only C struct made of integer fields and padding. Zero is a
        // valid initial value for every field, and the kernel writes it only on success.
        let mut result = unsafe { std::mem::MaybeUninit::<libc::statx>::zeroed().assume_init() };
        // SAFETY: `path` is NUL-terminated and remains alive for the call; `result` points to a
        // writable, correctly sized statx struct. The struct is inspected only after success.
        let status = unsafe { libc::statx(libc::AT_FDCWD, path.as_ptr(), 0, mask, &mut result) };
        if status != 0 {
            return Err(std::io::Error::last_os_error())
                .context("read removable-media mount identity");
        }
        if result.stx_mask & mask == 0 || result.stx_mnt_id == 0 {
            bail!("kernel does not provide the requested removable-media mount identity")
        }
        Ok((
            result.stx_mnt_id,
            format!("{}:{}", result.stx_dev_major, result.stx_dev_minor),
        ))
    };
    let (unique_before, device_before) = read_mount_fields(STATX_MNT_ID_UNIQUE)?;
    let (reusable_mount_id, device_middle) = read_mount_fields(STATX_MNT_ID)?;
    let (unique_after, device_after) = read_mount_fields(STATX_MNT_ID_UNIQUE)?;
    if unique_before != unique_after
        || device_before != device_middle
        || device_before != device_after
    {
        bail!("removable-media mount changed during identity inspection")
    }
    Ok((
        reusable_mount_id,
        RemovableMountIdentity {
            unique_mount_id: unique_before,
            device_major_minor: device_before,
        },
    ))
}

#[cfg(target_os = "linux")]
#[cfg(test)]
fn is_removable_mount_from(
    mount: &Path,
    mountinfo: &str,
    dev_block_root: &Path,
    sys_root: &Path,
) -> Result<bool> {
    Ok(removable_mount_identity_from(mount, mountinfo, dev_block_root, sys_root)?.is_some())
}

#[cfg(target_os = "linux")]
fn removable_block_device(
    major_minor: &str,
    dev_block_root: &Path,
    sys_root: &Path,
) -> Result<bool> {
    if major_minor.len() > 16
        || !major_minor
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b':')
        || major_minor.matches(':').count() != 1
    {
        return Ok(false);
    }
    let device = match fs::canonicalize(dev_block_root.join(major_minor)) {
        Ok(device) => device,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("resolve removable block device"),
    };
    if !device.starts_with(sys_root) {
        return Ok(false);
    }
    removable_block_device_tree(&device, sys_root, &mut std::collections::BTreeSet::new(), 0)
}

/// Inspect stacked block devices such as dm-crypt by following their `slaves` links to physical
/// leaves. Every leaf must be removable: a multi-device mapper that combines USB and fixed media
/// must not be treated as a safe removable-backup destination.
#[cfg(target_os = "linux")]
fn removable_block_device_tree(
    device: &Path,
    sys_root: &Path,
    visited: &mut std::collections::BTreeSet<PathBuf>,
    depth: usize,
) -> Result<bool> {
    const MAX_BLOCK_DEVICE_DEPTH: usize = 32;
    const MAX_BLOCK_DEVICE_SLAVES: usize = 64;

    if depth >= MAX_BLOCK_DEVICE_DEPTH {
        return Ok(false);
    }
    let device = fs::canonicalize(device).context("resolve block device backing path")?;
    if !device.starts_with(sys_root) || !visited.insert(device.clone()) {
        return Ok(false);
    }

    let slaves_path = device.join("slaves");
    let mut slaves = match fs::read_dir(&slaves_path) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error).context("inspect block device backing slaves"),
    };
    if slaves.len() > MAX_BLOCK_DEVICE_SLAVES {
        return Ok(false);
    }
    if !slaves.is_empty() {
        slaves.sort();
        for slave in slaves {
            if !removable_block_device_tree(&slave, sys_root, visited, depth + 1)? {
                return Ok(false);
            }
        }
        return Ok(true);
    }

    let mut current = Some(device.as_path());
    while let Some(path) = current {
        match fs::read_to_string(path.join("removable")) {
            Ok(value) => return Ok(value.trim() == "1"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("read block device removable attribute"),
        }
        if path == sys_root {
            break;
        }
        current = path.parent();
    }
    Ok(false)
}

#[cfg(target_os = "linux")]
fn unescape_mountinfo_path(value: &str) -> PathBuf {
    // mountinfo only escapes space, tab, newline and backslash using octal notation.
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 3 < bytes.len() {
            let digits = &bytes[index + 1..index + 4];
            if digits.iter().all(u8::is_ascii_digit) {
                let number = (digits[0] - b'0') * 64 + (digits[1] - b'0') * 8 + digits[2] - b'0';
                output.push(number);
                index += 4;
                continue;
            }
        }
        output.push(bytes[index]);
        index += 1;
    }
    PathBuf::from(String::from_utf8_lossy(&output).into_owned())
}

pub struct BackupRemovablePlugin {
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    mount_root: PathBuf,
    inspector: Arc<dyn RemovableMountInspector>,
    state: RwLock<Option<StateStore>>,
    snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>>,
    operation_gate: BackupOperationGate,
    events: RwLock<Option<EventBus>>,
    #[cfg(target_os = "linux")]
    hotplug_task: Mutex<Option<JoinHandle<()>>>,
    #[cfg(target_os = "linux")]
    mount_change_task: Mutex<Option<JoinHandle<()>>>,
    #[cfg(target_os = "linux")]
    hotplug_listener_available: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(target_os = "linux")]
async fn removable_media_hotplug_events(
    events: EventBus,
    available: Arc<std::sync::atomic::AtomicBool>,
) {
    let mut retry_attempt = 0_u32;
    loop {
        let socket = match open_uevent_socket() {
            Ok(socket) => {
                available.store(true, std::sync::atomic::Ordering::Release);
                socket
            }
            Err(_) => {
                available.store(false, std::sync::atomic::Ordering::Release);
                tokio::time::sleep(uevent_retry_delay(retry_attempt)).await;
                retry_attempt = retry_attempt.saturating_add(1);
                continue;
            }
        };

        loop {
            let message = match receive_uevent(&socket).await {
                Ok(message) => message,
                Err(_) => {
                    available.store(false, std::sync::atomic::Ordering::Release);
                    tokio::time::sleep(uevent_retry_delay(retry_attempt)).await;
                    retry_attempt = retry_attempt.saturating_add(1);
                    break;
                }
            };
            retry_attempt = 0;
            if !is_block_uevent(&message) {
                continue;
            }

            // Coalesce a burst of partition/disk notifications into one path-free refresh event.
            tokio::time::sleep(UEVENT_DEBOUNCE).await;
            for _ in 0..MAX_UEVENTS_PER_BATCH {
                match try_receive_uevent(&socket) {
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                }
            }
            // Keep the UI event path tied to the same strict block/action filter tested below.
            // Payloads intentionally contain no kernel device path or other host inventory.
            let _ = publish_block_uevent_refresh(&message, &events);
        }
    }
}

#[cfg(target_os = "linux")]
async fn removable_storage_mount_events(events: EventBus) {
    let mut receiver = events.subscribe();
    loop {
        match receiver.recv().await {
            Ok(event) => {
                let _ = publish_storage_mount_refresh(&event, &events);
            }
            // A full bounded event ring means some invalidations were dropped. Publish one
            // generic refresh so removable-media clients re-query the current mount inventory.
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                publish_media_refresh(&events);
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
        }
    }
}

#[cfg(target_os = "linux")]
fn uevent_retry_delay(attempt: u32) -> Duration {
    let shift = attempt.min(6);
    UEVENT_RETRY_BASE
        .saturating_mul(1_u32 << shift)
        .min(UEVENT_RETRY_MAX)
}

#[cfg(target_os = "linux")]
fn publish_media_refresh(events: &EventBus) {
    events.publish(Event::new(
        "backup.removable.media.changed",
        "backup.removable",
        serde_json::json!({"state":"changed"}),
    ));
}

#[cfg(target_os = "linux")]
fn publish_block_uevent_refresh(message: &[u8], events: &EventBus) -> bool {
    if !is_block_uevent(message) {
        return false;
    }
    publish_media_refresh(events);
    true
}

#[cfg(target_os = "linux")]
fn publish_storage_mount_refresh(event: &Event, events: &EventBus) -> bool {
    if event.topic != STORAGE_MOUNT_CHANGED_TOPIC {
        return false;
    }
    // The mount provider intentionally emits path-free invalidations. Publish a fresh fixed
    // payload instead of forwarding provider data across the plugin boundary.
    publish_media_refresh(events);
    true
}

#[cfg(target_os = "linux")]
fn open_uevent_socket() -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: socket returns an owned descriptor on success and takes only scalar arguments.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_KOBJECT_UEVENT,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful socket call returned a fresh descriptor owned by this function.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    // SAFETY: sockaddr_nl is a C address struct whose integer fields and padding accept zero.
    let mut address = unsafe { std::mem::zeroed::<libc::sockaddr_nl>() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    address.nl_pid = 0;
    address.nl_groups = 1;
    // SAFETY: address points to a fully initialized sockaddr_nl of the matching length.
    let result = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_nl).cast(),
            std::mem::size_of_val(&address) as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` owns the successful socket descriptor and is kept unchanged by `AsyncFd`.
    unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)
}

#[cfg(target_os = "linux")]
async fn receive_uevent(socket: &AsyncFd<OwnedFd>) -> io::Result<Vec<u8>> {
    loop {
        let mut readiness = socket.readable().await?;
        match readiness.try_io(|inner| receive_uevent_once(inner.get_ref())) {
            Ok(result) => return result,
            Err(_) => continue,
        }
    }
}

#[cfg(target_os = "linux")]
fn try_receive_uevent(socket: &AsyncFd<OwnedFd>) -> io::Result<Option<Vec<u8>>> {
    match receive_uevent_once(socket.get_ref()) {
        Ok(message) => Ok(Some(message)),
        Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
fn receive_uevent_once(fd: &OwnedFd) -> io::Result<Vec<u8>> {
    let mut message = vec![0_u8; MAX_UEVENT_BYTES];
    // SAFETY: the output buffer is writable for its full length and the socket is owned by us.
    let received = unsafe {
        libc::recv(
            fd.as_raw_fd(),
            message.as_mut_ptr().cast(),
            message.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received as usize == MAX_UEVENT_BYTES {
        return Ok(Vec::new());
    }
    message.truncate(received as usize);
    Ok(message)
}

#[cfg(target_os = "linux")]
fn is_block_uevent(message: &[u8]) -> bool {
    let mut subsystem_is_block = false;
    let mut action_is_relevant = false;
    for field in message.split(|byte| *byte == 0) {
        if field == b"SUBSYSTEM=block" {
            subsystem_is_block = true;
        } else if matches!(field, b"ACTION=add" | b"ACTION=remove" | b"ACTION=change") {
            action_is_relevant = true;
        }
    }
    subsystem_is_block && action_is_relevant
}

impl BackupRemovablePlugin {
    pub fn new(source_root: impl Into<PathBuf>, mount_root: impl Into<PathBuf>) -> Self {
        Self::with_mount_inspector(
            source_root,
            mount_root,
            Arc::new(SystemRemovableMountInspector),
        )
    }

    pub fn with_mount_inspector(
        source_root: impl Into<PathBuf>,
        mount_root: impl Into<PathBuf>,
        inspector: Arc<dyn RemovableMountInspector>,
    ) -> Self {
        Self {
            source_root: source_root.into(),
            files_root: None,
            mount_root: mount_root.into(),
            inspector,
            state: RwLock::new(None),
            snapshot_manager: None,
            operation_gate: BackupOperationGate::default(),
            events: RwLock::new(None),
            #[cfg(target_os = "linux")]
            hotplug_task: Mutex::new(None),
            #[cfg(target_os = "linux")]
            mount_change_task: Mutex::new(None),
            #[cfg(target_os = "linux")]
            hotplug_listener_available: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Expose the managed file-explorer root through the explicit `files/<path>` prefix.
    /// Unprefixed plan sources keep their existing managed-data meaning.
    pub fn with_files_root(mut self, files_root: impl Into<PathBuf>) -> Self {
        self.files_root = Some(files_root.into());
        self
    }

    pub fn with_snapshot_manager(mut self, manager: Arc<dyn AppVolumeSnapshotManager>) -> Self {
        self.snapshot_manager = Some(manager);
        self
    }

    fn store(&self) -> Result<StateStore> {
        self.state
            .read()
            .map_err(|_| anyhow!("removable-media backup state lock is poisoned"))?
            .clone()
            .context("removable-media backup plugin is not initialized")
    }

    fn list(&self) -> Result<Vec<RemovableBackupPlan>> {
        let mut plans: Vec<RemovableBackupPlan> = self
            .store()?
            .list(PLANS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        plans.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(plans)
    }

    /// Return only opaque IDs of active removable mounts that the caller may view. Mount paths
    /// and device identity stay inside this provider; callers cannot turn an inventory response
    /// into arbitrary host path access.
    fn available_mount_ids(&self) -> Result<Vec<String>> {
        let root = fs::canonicalize(&self.mount_root)
            .context("resolve configured removable-media mount root")?;
        let mut ids = Vec::new();
        for entry in fs::read_dir(&root).context("list configured removable-media mounts")? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !portable_identifier(&name) {
                continue;
            }
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                continue;
            }
            if removable_mount(&root, &name, self.inspector.as_ref()).is_ok() {
                ids.push(name);
            }
        }
        ids.sort();
        Ok(ids)
    }

    fn plan(&self, id: &str) -> Result<RemovableBackupPlan> {
        if !portable_identifier(id) {
            bail!("removable-media backup plan id is invalid")
        }
        self.store()?
            .get(PLANS_NAMESPACE, id)?
            .context("removable-media backup plan does not exist")
            .and_then(|value| serde_json::from_str(&value).map_err(Into::into))
    }

    async fn run(&self, id: &str) -> Result<serde_json::Value> {
        let _operation = self.operation_gate.enter()?;
        let plan = self.plan(id)?;
        if !plan.enabled {
            bail!("removable-media backup plan is disabled")
        }
        let prepared = BackupSource::prepare(
            &plan.source,
            &self.source_root,
            self.files_root.as_deref(),
            self.snapshot_manager.clone(),
        )
        .await?;
        let app_volume = matches!(prepared.source(), BackupSource::AppVolume(_));
        let source = app_volume.then(|| prepared.path().to_path_buf());
        let source_root = self.source_root.clone();
        let files_root = self.files_root.clone();
        let mount_root = self.mount_root.clone();
        let inspector = self.inspector.clone();
        let operation = tokio::task::spawn_blocking(move || {
            run_removable_backup_from_source(
                source,
                source_root,
                files_root,
                mount_root,
                inspector,
                plan,
            )
        })
        .await
        .map_err(|_| anyhow!("removable-media backup worker terminated unexpectedly"))
        .and_then(|result| result);
        prepared.finish(operation).await
    }
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

async fn require_volume_view(context: &InvocationContext, mount_id: &str) -> Result<()> {
    let resource = format!("storage:volume:{mount_id}");
    if context.can(&resource, "storage.view").await? {
        Ok(())
    } else {
        bail!("removable-media backup is not authorized for storage volume {mount_id}")
    }
}

fn validate_relative_path(value: &str, label: &str) -> Result<()> {
    let path = Path::new(value);
    if value.is_empty()
        || value.len() > 512
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("{label} must be a portable relative path")
    }
    Ok(())
}

pub fn validate_plan(plan: &RemovableBackupPlan) -> Result<()> {
    if !portable_identifier(&plan.id) || !portable_identifier(&plan.mount_id) {
        bail!("removable-media backup ids must be portable identifiers")
    }
    if plan.name.trim().is_empty() || plan.name.len() > 128 {
        bail!("removable-media backup plan name must contain between 1 and 128 characters")
    }
    validate_relative_path(&plan.source, "removable-media backup source")?;
    validate_relative_path(&plan.destination, "removable-media backup destination")?;
    if plan
        .keep_versions
        .is_some_and(|value| value == 0 || value > 3650)
    {
        bail!("removable-media backup retention must retain between 1 and 3650 versions")
    }
    Ok(())
}

fn existing_directory_with_files(
    data_root: &Path,
    files_root: Option<&Path>,
    relative: &str,
    label: &str,
) -> Result<PathBuf> {
    validate_relative_path(relative, label)?;
    if relative == "files" || relative == "files/" {
        bail!("{label} must name a folder below files/")
    }
    let (root, relative) = if let Some(relative) = relative.strip_prefix("files/") {
        if !Path::new(relative)
            .components()
            .any(|component| matches!(component, Component::Normal(_)))
        {
            bail!("{label} must name a folder below files/")
        }
        (
            files_root.context("managed file-explorer source root is unavailable")?,
            relative,
        )
    } else {
        (data_root, relative)
    };
    let root = fs::canonicalize(root).with_context(|| format!("resolve {label} root"))?;
    let path = root.join(relative);
    let metadata = fs::symlink_metadata(&path).with_context(|| format!("inspect {label}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("{label} must be a non-symlink directory")
    }
    let path = fs::canonicalize(path).with_context(|| format!("resolve {label}"))?;
    if !path.starts_with(&root) {
        bail!("{label} escapes its managed root")
    }
    Ok(path)
}

fn removable_mount(
    root: &Path,
    mount_id: &str,
    inspector: &dyn RemovableMountInspector,
) -> Result<PathBuf> {
    Ok(removable_mount_with_identity(root, mount_id, inspector)?.0)
}

fn removable_mount_with_identity(
    root: &Path,
    mount_id: &str,
    inspector: &dyn RemovableMountInspector,
) -> Result<(PathBuf, RemovableMountIdentity)> {
    if !portable_identifier(mount_id) {
        bail!("removable-media mount id is invalid")
    }
    let root = fs::canonicalize(root).context("resolve configured removable-media mount root")?;
    let mount = root.join(mount_id);
    let metadata = fs::symlink_metadata(&mount).map_err(|error| {
        anyhow!(
            "inspect removable-media mount {}: {error} (kind: {:?}, OS code: {:?})",
            mount.display(),
            error.kind(),
            error.raw_os_error()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("removable-media mount must be a non-symlink directory")
    }
    let mount = fs::canonicalize(mount).context("resolve removable-media mount")?;
    if !mount.starts_with(&root) {
        bail!("removable-media mount escapes configured mount root")
    }
    let identity = inspector.removable_mount_identity(&mount)?.ok_or_else(|| {
        anyhow!(
            "configured removable-media destination is not an active removable filesystem mount"
        )
    })?;
    Ok((mount, identity))
}

fn verify_removable_mount_identity(
    root: &Path,
    mount_id: &str,
    inspector: &dyn RemovableMountInspector,
    expected: &RemovableMountIdentity,
) -> Result<PathBuf> {
    let (mount, actual) = removable_mount_with_identity(root, mount_id, inspector)?;
    if &actual != expected {
        bail!("removable-media mount identity changed during the backup operation")
    }
    Ok(mount)
}

#[cfg(not(target_os = "linux"))]
fn destination_directory(mount: &Path, relative: &str) -> Result<PathBuf> {
    validate_relative_path(relative, "removable-media backup destination")?;
    let mount = fs::canonicalize(mount).context("resolve removable-media mount")?;
    let mut destination = mount.clone();
    for component in Path::new(relative).components() {
        let Component::Normal(component) = component else {
            bail!("removable-media backup destination must be a portable relative path")
        };
        destination.push(component);
        if destination.exists() {
            let metadata = fs::symlink_metadata(&destination)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("removable-media backup destination must be a non-symlink directory")
            }
            let canonical = fs::canonicalize(&destination)?;
            if !canonical.starts_with(&mount) {
                bail!("removable-media backup destination escapes configured mount")
            }
        } else {
            // The immediate parent has already been inspected/canonicalized in the previous
            // iteration, so creation cannot traverse an unchecked destination component.
            fs::create_dir(&destination).context("create removable-media backup destination")?;
        }
    }
    fs::canonicalize(destination).context("resolve removable-media backup destination")
}

#[cfg(target_os = "linux")]
fn destination_directory_on_pinned_mount(
    mount: &RetentionDirectory,
    relative: &str,
    expected_identity: &RemovableMountIdentity,
) -> Result<RetentionDirectory> {
    validate_relative_path(relative, "removable-media backup destination")?;
    let mut current = None;
    for component in Path::new(relative).components() {
        let Component::Normal(name) = component else {
            bail!("removable-media backup destination must be a portable relative path")
        };
        let parent = current.as_ref().unwrap_or(mount);
        current = Some(parent.open_child_directory(name, expected_identity)?);
    }
    current.context("removable-media backup destination must be below its mount root")
}

/// Resolve a destination for a read-only operation without creating remote directories.
fn existing_destination_directory(mount: &Path, relative: &str) -> Result<Option<PathBuf>> {
    validate_relative_path(relative, "removable-media backup destination")?;
    let mount = fs::canonicalize(mount).context("resolve removable-media mount")?;
    let destination = mount.join(relative);
    let metadata = match fs::symlink_metadata(&destination) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect removable-media backup destination"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("removable-media backup destination must be a non-symlink directory")
    }
    let destination =
        fs::canonicalize(destination).context("resolve removable-media backup destination")?;
    if !destination.starts_with(&mount) {
        bail!("removable-media backup destination escapes configured mount")
    }
    Ok(Some(destination))
}

fn copy_tree(
    source: &Path,
    destination: &Path,
    relative: &Path,
    manifest_files: &mut Vec<BackupManifestFile>,
    exclude_root_manifest: bool,
    create_destination: bool,
) -> Result<(u64, u64)> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("removable-media backup source must be a non-symlink directory")
    }
    if create_destination {
        create_private_directory(destination)?;
    } else {
        let metadata = fs::symlink_metadata(destination)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("removable restore staging root is not a real directory")
        }
    }
    let mut files = 0;
    let mut bytes = 0;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source = entry.path();
        let target = destination.join(entry.file_name());
        if exclude_root_manifest
            && relative.as_os_str().is_empty()
            && entry.file_name() == MANIFEST_NAME
        {
            let manifest_metadata = fs::symlink_metadata(&source)?;
            if manifest_metadata.file_type().is_symlink() || !manifest_metadata.is_file() {
                bail!("removable-media backup manifest changed during restore")
            }
            continue;
        }
        let metadata = fs::symlink_metadata(&source)?;
        if metadata.file_type().is_symlink() {
            bail!("removable-media backup refuses symbolic links")
        }
        if metadata.is_dir() {
            let filename = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow!("removable-media backup path is not valid UTF-8"))?;
            let child_relative = relative.join(filename);
            let (child_files, child_bytes) = copy_tree(
                &source,
                &target,
                &child_relative,
                manifest_files,
                exclude_root_manifest,
                true,
            )?;
            files += child_files;
            bytes += child_bytes;
        } else if metadata.is_file() {
            if manifest_files.len() >= MAX_MANIFEST_FILES {
                bail!("removable-media backup exceeds its manifest file-count limit")
            }
            let filename = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow!("removable-media backup path is not valid UTF-8"))?;
            let relative_file = relative.join(filename);
            let relative_text = relative_file
                .to_str()
                .context("removable-media backup path is not valid UTF-8")?;
            validate_manifest_path(relative_text)?;
            let (size, sha256) = copy_and_hash_file(&source, &target)?;
            manifest_files.push(BackupManifestFile {
                path: relative_text.to_owned(),
                size,
                sha256,
            });
            files += 1;
            bytes = bytes
                .checked_add(size)
                .context("removable-media backup byte count overflow")?;
        } else {
            bail!("removable-media backup source contains unsupported filesystem entry")
        }
    }
    Ok((files, bytes))
}

fn copy_and_hash_file(source: &Path, destination: &Path) -> Result<(u64, String)> {
    let mut input = open_regular_nofollow(source).context("open removable backup source file")?;
    let before = input.metadata()?;
    if !before.is_file() {
        bail!("removable-media backup source changed to a non-file")
    }
    let mut output =
        create_private_file(destination).context("create staged removable backup file")?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut copied = 0_u64;
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        copied = copied
            .checked_add(read as u64)
            .context("removable backup file size overflow")?;
        hasher.update(&buffer[..read]);
        output.write_all(&buffer[..read])?;
    }
    let after = input.metadata()?;
    if copied != before.len() || copied != after.len() {
        bail!("removable-media backup source changed while being copied")
    }
    output
        .sync_all()
        .context("sync staged removable backup file")?;
    Ok((copied, format!("{:x}", hasher.finalize())))
}

fn create_private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    fs::File::open(path)
        .context("open removable-media directory for synchronization")?
        .sync_all()
        .context("synchronize removable-media directory")?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn sync_directory_tree(path: &Path) -> Result<()> {
    sync_directory_tree_with(path, &mut sync_directory)
}

fn sync_directory_tree_with(
    path: &Path,
    sync_one: &mut impl FnMut(&Path) -> Result<()>,
) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .context("inspect removable-media directory tree for synchronization")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("removable-media synchronization tree contains a non-directory root")
    }
    for entry in fs::read_dir(path).context("read removable-media directory tree for sync")? {
        let entry = entry.context("read removable-media directory tree entry")?;
        let child = entry.path();
        let metadata = fs::symlink_metadata(&child)
            .context("inspect removable-media synchronization tree entry")?;
        if metadata.file_type().is_symlink() {
            bail!("removable-media synchronization tree contains a symbolic link")
        }
        if metadata.is_dir() {
            sync_directory_tree_with(&child, sync_one)?;
        } else if !metadata.is_file() {
            bail!("removable-media synchronization tree contains an unsupported entry")
        }
    }
    sync_one(path).with_context(|| format!("synchronize directory {}", path.display()))
}

fn create_private_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn open_regular_nofollow(path: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        Ok(OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?)
    }
    #[cfg(not(unix))]
    {
        Ok(File::open(path)?)
    }
}

fn validate_manifest_path(value: &str) -> Result<()> {
    if value.is_empty()
        || value == MANIFEST_NAME
        || Path::new(value).is_absolute()
        || Path::new(value)
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        bail!("removable-media backup manifest contains an unsafe path")
    }
    Ok(())
}

fn validate_manifest(manifest: &BackupManifest) -> Result<()> {
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION
        || manifest.files.len() > MAX_MANIFEST_FILES
    {
        bail!("removable-media backup manifest version or file count is unsupported")
    }
    let mut paths = manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect::<Vec<_>>();
    for file in &manifest.files {
        validate_manifest_path(&file.path)?;
        if file.sha256.len() != 64 || !file.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("removable-media backup manifest contains an invalid digest")
        }
    }
    paths.sort_unstable();
    if paths.windows(2).any(|pair| pair[0] == pair[1]) {
        bail!("removable-media backup manifest contains duplicate paths")
    }
    Ok(())
}

fn verify_backup_version(version_root: &Path) -> Result<BackupManifest> {
    let root_metadata =
        fs::symlink_metadata(version_root).context("inspect removable-media backup version")?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        bail!("removable-media backup version must be a real directory")
    }
    let root = fs::canonicalize(version_root)?;
    let manifest_path = root.join(MANIFEST_NAME);
    let metadata =
        fs::symlink_metadata(&manifest_path).context("inspect removable-media backup manifest")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_MANIFEST_BYTES
    {
        bail!("removable-media backup manifest is not a bounded regular file")
    }
    let manifest_file = open_regular_nofollow(&manifest_path)?;
    let opened_metadata = manifest_file.metadata()?;
    if !opened_metadata.is_file() || opened_metadata.len() > MAX_MANIFEST_BYTES {
        bail!("removable-media backup manifest changed or exceeds its size limit")
    }
    let mut manifest_bytes = Vec::with_capacity(opened_metadata.len() as usize);
    manifest_file
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut manifest_bytes)?;
    if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES {
        bail!("removable-media backup manifest exceeds its size limit")
    }
    let manifest: BackupManifest =
        serde_json::from_slice(&manifest_bytes).context("parse removable-media backup manifest")?;
    validate_manifest(&manifest)?;

    verify_payload(&root, &manifest)?;
    Ok(manifest)
}

fn verify_payload(root: &Path, manifest: &BackupManifest) -> Result<()> {
    let mut actual = Vec::new();
    collect_payload_files(root, root, Path::new(""), &mut actual)?;
    actual.sort_unstable();
    let mut expected = manifest
        .files
        .iter()
        .map(|file| file.path.clone())
        .collect::<Vec<_>>();
    expected.sort_unstable();
    if actual != expected {
        bail!("removable-media backup contents do not match its manifest")
    }
    for file in &manifest.files {
        let path = root.join(&file.path);
        let mut reader = open_regular_nofollow(&path)?;
        let metadata = reader.metadata()?;
        if !metadata.is_file() || metadata.len() != file.size {
            bail!("removable-media backup file size does not match its manifest")
        }
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        let mut read_total = 0_u64;
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            read_total = read_total
                .checked_add(read as u64)
                .context("removable backup verification size overflow")?;
            hasher.update(&buffer[..read]);
        }
        if read_total != file.size || format!("{:x}", hasher.finalize()) != file.sha256 {
            bail!("removable-media backup file failed integrity verification")
        }
    }
    Ok(())
}

fn collect_payload_files(
    root: &Path,
    directory: &Path,
    relative: &Path,
    files: &mut Vec<String>,
) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            bail!("removable-media backup contains a symbolic link")
        }
        if metadata.is_dir() {
            collect_payload_files(root, &path, &relative.join(entry.file_name()), files)?;
        } else if metadata.is_file() {
            if path == root.join(MANIFEST_NAME) {
                continue;
            }
            let relative = relative
                .join(entry.file_name())
                .to_str()
                .context("removable-media backup path is not valid UTF-8")?
                .to_owned();
            validate_manifest_path(&relative)?;
            if files.len() >= MAX_MANIFEST_FILES {
                bail!("removable-media backup exceeds its manifest file-count limit")
            }
            files.push(relative);
        } else {
            bail!("removable-media backup contains an unsupported filesystem entry")
        }
    }
    Ok(())
}

fn version_name() -> Result<String> {
    Ok(format!(
        "{:020}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis()
    ))
}

fn is_version(value: &str) -> bool {
    value.len() == 20 && value.bytes().all(|byte| byte.is_ascii_digit())
}

struct RetentionDirectory {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    file: File,
    #[cfg(target_os = "linux")]
    identity: RemovableMountIdentity,
}

impl RetentionDirectory {
    fn open(path: &Path, expected_identity: Option<&RemovableMountIdentity>) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;

            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .context("open removable retention directory without following symlinks")?;
            let actual_identity = statx_removable_mount_identity_for_fd(file.as_raw_fd())?;
            if expected_identity.is_some_and(|expected| expected != &actual_identity) {
                bail!("removable-media retention directory is on a replaced mount")
            }
            let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
            Ok(Self {
                path,
                file,
                identity: actual_identity,
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = expected_identity;
            let path = fs::canonicalize(path).context("resolve removable retention directory")?;
            Ok(Self { path })
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(target_os = "linux")]
    fn open_child_directory(
        &self,
        component: &std::ffi::OsStr,
        expected_identity: &RemovableMountIdentity,
    ) -> Result<Self> {
        let name = CString::new(component.as_bytes())
            .context("removable-media destination contains a NUL byte")?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `self.file` is a live directory handle and `name` is one validated path
        // component. openat resolves only that component relative to the pinned parent handle.
        let mut raw_fd = unsafe { libc::openat(self.file.as_raw_fd(), name.as_ptr(), flags) };
        if raw_fd < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != ErrorKind::NotFound {
                return Err(error).context("open removable destination component safely");
            }
            // Create relative to the pinned mount handle. If the media was unmounted, this still
            // addresses its pinned filesystem, never the now-exposed mountpoint directory.
            // SAFETY: `name` is one NUL-terminated component; mkdirat cannot escape `self.file`.
            let result = unsafe { libc::mkdirat(self.file.as_raw_fd(), name.as_ptr(), 0o777) };
            if result < 0 {
                let create_error = io::Error::last_os_error();
                if create_error.kind() != ErrorKind::AlreadyExists {
                    return Err(create_error).context("create removable destination component");
                }
            }
            // SAFETY: as above, this opens exactly one child component and refuses symlinks.
            raw_fd = unsafe { libc::openat(self.file.as_raw_fd(), name.as_ptr(), flags) };
            if raw_fd < 0 {
                return Err(io::Error::last_os_error())
                    .context("open created removable destination component");
            }
        }
        // SAFETY: openat returned a new descriptor owned by this function.
        let file = File::from(unsafe { OwnedFd::from_raw_fd(raw_fd) });
        let identity = statx_removable_mount_identity_for_fd(file.as_raw_fd())?;
        if &identity != expected_identity {
            bail!("removable-media destination crosses into a different mount")
        }
        let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        Ok(Self {
            path,
            file,
            identity,
        })
    }

    fn version_path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    fn remove_version(&self, name: &str) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let name = CString::new(name).context("retention version contains a NUL byte")?;
            remove_directory_tree_at(self.file.as_raw_fd(), &name, &self.identity)
        }

        #[cfg(not(target_os = "linux"))]
        fs::remove_dir_all(self.version_path(name))
            .context("remove expired removable-media backup version")
    }

    fn sync(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        self.file
            .sync_all()
            .context("synchronize removable-media retention directory")?;
        #[cfg(not(target_os = "linux"))]
        sync_directory(&self.path)?;
        Ok(())
    }
}

/// Recognize only staging directories created by this provider. The timestamp and UUID format
/// make this namespace distinct from user data and published backup versions.
fn is_removable_staging_name(name: &str) -> bool {
    let Some(value) = name.strip_prefix(".homekhelper-") else {
        return false;
    };
    let Some((version, id)) = value.split_once('-') else {
        return false;
    };
    is_version(version)
        && Uuid::parse_str(id).is_ok_and(|parsed| parsed.hyphenated().to_string() == id)
}

#[cfg(target_os = "linux")]
fn staging_entry_is_stale(modified: SystemTime, now: SystemTime) -> bool {
    now.duration_since(modified)
        .is_ok_and(|age| age >= STALE_STAGING_AGE)
}

/// Reclaim abandoned copies left by a daemon crash or a media removal. Cleanup is deliberately
/// conservative: only old, real directories in our private staging namespace qualify, and their
/// tree is removed through a pinned descriptor for the same removable mount instance.
#[cfg(target_os = "linux")]
fn cleanup_stale_staging(pinned_destination: &RetentionDirectory) -> Result<u32> {
    let now = SystemTime::now();
    let mut stale = Vec::new();
    for entry in fs::read_dir(pinned_destination.path())? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !is_removable_staging_name(&name) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            continue;
        }
        let Ok(modified) = metadata.modified() else {
            continue;
        };
        if staging_entry_is_stale(modified, now) {
            stale.push(name);
        }
    }

    for name in &stale {
        pinned_destination.remove_version(name)?;
    }
    if !stale.is_empty() {
        pinned_destination
            .sync()
            .context("synchronize abandoned removable backup cleanup")?;
    }
    Ok(stale.len() as u32)
}

#[cfg(target_os = "linux")]
fn statx_removable_mount_identity_for_fd(fd: RawFd) -> Result<RemovableMountIdentity> {
    const STATX_MNT_ID_UNIQUE: libc::c_uint = 0x0000_4000;
    let empty_path = b"\0";
    // SAFETY: statx writes into a zero-initialized output struct; an empty path with AT_EMPTY_PATH
    // refers to the already-open directory descriptor and never resolves through a mountpoint.
    let mut metadata = unsafe { std::mem::MaybeUninit::<libc::statx>::zeroed().assume_init() };
    // SAFETY: `empty_path` is NUL-terminated and `metadata` is a valid writable statx struct.
    let result = unsafe {
        libc::statx(
            fd,
            empty_path.as_ptr().cast(),
            libc::AT_EMPTY_PATH,
            libc::STATX_BASIC_STATS | STATX_MNT_ID_UNIQUE,
            &mut metadata,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error()).context("read pinned removable mount identity");
    }
    if metadata.stx_mask & STATX_MNT_ID_UNIQUE == 0 {
        bail!("kernel does not provide a unique mount identity for retention")
    }
    Ok(RemovableMountIdentity {
        unique_mount_id: metadata.stx_mnt_id,
        device_major_minor: format!("{}:{}", metadata.stx_dev_major, metadata.stx_dev_minor),
    })
}

#[cfg(target_os = "linux")]
fn remove_directory_tree_at(
    parent_fd: RawFd,
    name: &CString,
    expected_identity: &RemovableMountIdentity,
) -> Result<()> {
    // SAFETY: name is a valid NUL-terminated component; flags ensure only a real directory is
    // opened, never a symlink, and the returned descriptor is owned on success.
    let raw_fd = unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error()).context("open expired backup directory by handle");
    }
    // SAFETY: openat returned a fresh descriptor owned by this function.
    let directory = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let actual_identity = statx_removable_mount_identity_for_fd(directory.as_raw_fd())?;
    if &actual_identity != expected_identity {
        bail!("retention refuses to cross into a nested mount")
    }
    let path = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    for entry in fs::read_dir(&path).context("list pinned expired backup directory")? {
        let entry = entry.context("read pinned expired backup entry")?;
        let child_name = CString::new(entry.file_name().as_bytes())
            .context("expired backup entry name contains a NUL byte")?;
        let child_path = path.join(entry.file_name());
        let metadata =
            fs::symlink_metadata(&child_path).context("inspect pinned expired backup entry")?;
        if metadata.file_type().is_symlink() {
            bail!("retention refuses symbolic links inside an expired backup")
        } else if metadata.is_dir() {
            remove_directory_tree_at(directory.as_raw_fd(), &child_name, expected_identity)?;
        } else if metadata.is_file() {
            // SAFETY: `child_name` is one directory entry from this opened directory. Unlinking
            // relative to its pinned descriptor cannot traverse a replacement mount or symlink.
            let result = unsafe { libc::unlinkat(directory.as_raw_fd(), child_name.as_ptr(), 0) };
            if result < 0 {
                return Err(io::Error::last_os_error()).context("unlink pinned backup file");
            }
        } else {
            bail!("retention refuses unsupported entries inside an expired backup")
        }
    }

    // SAFETY: `name` remains a child of the pinned parent descriptor; AT_REMOVEDIR refuses a
    // non-empty or non-directory entry and cannot follow a symlink.
    let result = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), libc::AT_REMOVEDIR) };
    if result < 0 {
        return Err(io::Error::last_os_error())
            .context("remove expired backup directory by handle");
    }
    Ok(())
}

#[cfg(test)]
fn apply_retention(destination: &Path, keep: u32) -> Result<u32> {
    apply_retention_with_mount_check(destination, keep, None, || Ok(()))
}

fn apply_retention_with_mount_check(
    destination: &Path,
    keep: u32,
    expected_identity: Option<&RemovableMountIdentity>,
    mut verify_destination: impl FnMut() -> Result<()>,
) -> Result<u32> {
    let pinned_destination = RetentionDirectory::open(destination, expected_identity)?;
    let mut versions = Vec::new();
    for entry in fs::read_dir(pinned_destination.path())? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_version(&name) {
            continue;
        }
        let version_path = pinned_destination.version_path(&name);
        let metadata = fs::symlink_metadata(&version_path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("removable-media backup version path is not a regular directory")
        }
        versions.push((name, version_path));
    }
    versions.sort_by(|left, right| left.0.cmp(&right.0));
    let remove_count = versions.len().saturating_sub(keep as usize);
    let expired = versions.into_iter().take(remove_count).collect::<Vec<_>>();
    // Validate every candidate before deleting any one version. Numeric directories may have
    // been created by another program on the mounted device; only our complete manifest-backed
    // versions are eligible for retention cleanup.
    for (_, path) in &expired {
        verify_backup_version(path).context("refuse retention of an unverified backup version")?;
    }
    for (_, path) in expired {
        // Verification can read a large version tree. Confirm the same removable mount again
        // immediately before every destructive deletion so a device swap during verification
        // cannot redirect retention onto whatever is now mounted at the same pathname.
        verify_destination().context("removable-media mount changed before retention deletion")?;
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .context("retention version name is not valid UTF-8")?;
        pinned_destination.remove_version(name)?;
    }
    verify_destination()
        .context("removable-media mount changed before retention synchronization")?;
    pinned_destination
        .sync()
        .context("synchronize removable-media retention deletions")?;
    Ok(remove_count as u32)
}

fn publish_no_replace(source: &Path, destination: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let source = CString::new(source.as_os_str().as_bytes())
            .context("removable-media staging path contains a NUL byte")?;
        let destination = CString::new(destination.as_os_str().as_bytes())
            .context("removable-media destination path contains a NUL byte")?;
        // SAFETY: the two absolute paths remain NUL-terminated for the call. renameat2 performs
        // the destination-existence check and rename atomically, so an existing backup is never
        // replaced in a check/rename race.
        let result = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("atomically publish removable-media backup without replacement");
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (source, destination);
        bail!("atomic removable-media backup publication is unsupported on this platform")
    }
}

fn resolve_restore_target(
    data_root: &Path,
    files_root: Option<&Path>,
    destination: &str,
) -> Result<PathBuf> {
    if destination == "files" || destination == "files/" {
        bail!("restore destination must name a new folder below the Files root")
    }
    let (root, relative) = if let Some(relative) = destination.strip_prefix("files/") {
        (
            files_root.context("managed file-explorer restore root is unavailable")?,
            relative,
        )
    } else {
        (data_root, destination)
    };
    let relative_path = Path::new(relative);
    if relative.is_empty()
        || relative.len() > 512
        || relative_path.is_absolute()
        || relative_path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        || relative.bytes().any(|byte| byte.is_ascii_control())
    {
        bail!("removable-media restore destination must be a normalized managed-root path")
    }
    let root = fs::canonicalize(root).context("resolve managed removable restore root")?;
    let target = root.join(relative_path);
    match fs::symlink_metadata(&target) {
        Ok(_) => bail!("restore destination already exists; removable restore never overwrites"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect removable restore destination"),
    }
    let parent = target
        .parent()
        .context("removable restore destination has no parent")?;
    let canonical_parent =
        fs::canonicalize(parent).context("resolve removable restore destination parent")?;
    if !canonical_parent.starts_with(&root) {
        bail!("removable restore destination escapes its managed root")
    }
    Ok(target)
}

fn restore_acl_resources(destination: &str, files: &[BackupManifestFile]) -> Result<Vec<String>> {
    let relative_destination = destination.strip_prefix("files/").unwrap_or(destination);
    validate_acl_relative_path(relative_destination, "restore destination")?;
    let destination_resource = format!("file:/{relative_destination}");
    let mut descendants = Vec::with_capacity(files.len() * 2);
    for file in files {
        validate_acl_relative_path(&file.path, "backup manifest path")?;
        let mut resource = destination_resource.clone();
        for component in file.path.split('/') {
            resource.push('/');
            resource.push_str(component);
            // Restore creates every ancestor directory, so a deny on one of them must be
            // checked before any removable-media data is downloaded or staging is created.
            descendants.push(resource.clone());
        }
    }
    descendants.sort();
    descendants.dedup();
    let mut resources = Vec::with_capacity(descendants.len() + 1);
    resources.push(destination_resource);
    resources.extend(descendants);
    Ok(resources)
}

fn validate_acl_relative_path(value: &str, label: &str) -> Result<()> {
    validate_relative_path(value, label)?;
    if value.contains('\\')
        || value
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
    {
        bail!("{label} is not a normalized portable path")
    }
    Ok(())
}

struct PreparedRemovableRestore {
    version: String,
    destination: String,
    staging_guard: RestoreStagingGuard,
    target: PathBuf,
    files: u64,
    bytes: u64,
}

struct RestoreStagingGuard {
    parent: PathBuf,
    staging: PathBuf,
}

impl RestoreStagingGuard {
    fn cleanup(&mut self) -> Result<()> {
        cleanup_restore_staging(&self.parent, &self.staging)
    }
}

impl Drop for RestoreStagingGuard {
    fn drop(&mut self) {
        // Keep cancellation and unwinding from leaving sensitive staged restore data behind.
        // Callers that can report errors invoke cleanup() explicitly before dropping the guard.
        let _ = self.cleanup();
    }
}

fn prepare_restore_version(
    version_root: &Path,
    data_root: &Path,
    files_root: Option<&Path>,
    destination: &str,
    authorized_resources: &[String],
) -> Result<PreparedRemovableRestore> {
    let manifest = verify_backup_version(version_root)
        .map_err(|error| anyhow!("verify backup before restore: {error:#}"))?;
    if restore_acl_resources(destination, &manifest.files)? != authorized_resources {
        bail!("removable-media backup manifest changed after file.write authorization")
    }
    let bytes = manifest.files.iter().try_fold(0_u64, |total, file| {
        total
            .checked_add(file.size)
            .context("removable restore byte count overflow")
    })?;
    let target = resolve_restore_target(data_root, files_root, destination)?;
    let parent = target
        .parent()
        .context("removable restore destination has no parent")?;
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .context("removable restore destination must have a valid filename")?;
    let staging = parent.join(format!(
        ".{name}.homekhelper-removable-restore-{}.staging",
        Uuid::new_v4().simple()
    ));
    match fs::symlink_metadata(&staging) {
        Ok(_) => bail!("removable restore staging collision"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect removable restore staging path"),
    }

    let result = (|| -> Result<u64> {
        let files = stage_restore_version(version_root, &staging, &manifest)?;
        sync_directory_tree(&staging).context("synchronize staged removable restore")?;
        Ok(files)
    })();
    let files = match result {
        Ok(files) => files,
        Err(error) => match cleanup_restore_staging(parent, &staging) {
            Ok(()) => return Err(error),
            Err(cleanup) => {
                return Err(error.context(format!(
                    "removable restore staging cleanup failed at {}: {cleanup:#}",
                    staging.display()
                )));
            }
        },
    };
    Ok(PreparedRemovableRestore {
        version: version_root
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned(),
        destination: destination.to_owned(),
        staging_guard: RestoreStagingGuard {
            parent: parent.to_path_buf(),
            staging,
        },
        target,
        files,
        bytes,
    })
}

fn publish_prepared_restore(prepared: PreparedRemovableRestore) -> Result<serde_json::Value> {
    let PreparedRemovableRestore {
        version,
        destination,
        mut staging_guard,
        target,
        files,
        bytes,
    } = prepared;
    if let Err(error) = publish_no_replace(&staging_guard.staging, &target)
        .context("publish removable restore without replacing existing data")
    {
        return match staging_guard.cleanup() {
            Ok(()) => Err(error),
            Err(cleanup) => Err(error.context(format!(
                "removable restore staging cleanup failed at {}: {cleanup:#}",
                staging_guard.staging.display()
            ))),
        };
    }
    sync_directory(&staging_guard.parent).context(
        "removable restore was published, but its destination directory could not be synchronized",
    )?;
    Ok(serde_json::json!({
        "version": version,
        "destination": destination,
        "files_restored": files,
        "bytes_restored": bytes,
        "overwrite_policy": "never",
    }))
}

fn stage_restore_version(
    version_root: &Path,
    staging: &Path,
    manifest: &BackupManifest,
) -> Result<u64> {
    create_private_directory(staging).context("create removable restore staging directory")?;
    let result = (|| -> Result<u64> {
        let mut staged_manifest = Vec::new();
        let (files, _bytes) = copy_tree(
            version_root,
            staging,
            Path::new(""),
            &mut staged_manifest,
            true,
            false,
        )?;
        staged_manifest.sort_by(|left, right| left.path.cmp(&right.path));
        let mut expected_manifest = manifest.files.clone();
        expected_manifest.sort_by(|left, right| left.path.cmp(&right.path));
        if staged_manifest != expected_manifest {
            bail!("restored staging inventory differs from the verified manifest")
        }
        verify_payload(staging, manifest).context("verify staged removable restore")?;
        Ok(files)
    })();
    match result {
        Ok(files) => Ok(files),
        Err(error) => {
            let parent = staging
                .parent()
                .context("removable restore staging has no parent")?;
            match cleanup_restore_staging(parent, staging) {
                Ok(()) => Err(error),
                Err(cleanup) => Err(error.context(format!(
                    "removable restore staging cleanup failed at {}: {cleanup:#}",
                    staging.display()
                ))),
            }
        }
    }
}

fn cleanup_restore_staging(parent: &Path, staging: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(staging) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect removable restore staging after failure"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("removable restore staging path is not a real directory")
    }
    let canonical_parent = fs::canonicalize(parent)?;
    let canonical_staging = fs::canonicalize(staging)?;
    if canonical_staging.parent() != Some(canonical_parent.as_path()) {
        bail!("removable restore staging directory escaped its managed destination")
    }
    fs::remove_dir_all(canonical_staging).context("remove failed removable restore staging")
}

#[cfg(test)]
fn run_removable_backup(
    source_root: PathBuf,
    mount_root: PathBuf,
    inspector: Arc<dyn RemovableMountInspector>,
    plan: RemovableBackupPlan,
) -> Result<serde_json::Value> {
    run_removable_backup_with_files(source_root, None, mount_root, inspector, plan)
}

#[cfg(test)]
fn run_removable_backup_with_files(
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    mount_root: PathBuf,
    inspector: Arc<dyn RemovableMountInspector>,
    plan: RemovableBackupPlan,
) -> Result<serde_json::Value> {
    validate_plan(&plan)?;
    let source = existing_directory_with_files(
        &source_root,
        files_root.as_deref(),
        &plan.source,
        "removable-media backup source",
    )?;
    run_removable_backup_from_source(
        Some(source),
        source_root,
        files_root,
        mount_root,
        inspector,
        plan,
    )
}

fn run_removable_backup_from_source(
    source: Option<PathBuf>,
    source_root: PathBuf,
    files_root: Option<PathBuf>,
    mount_root: PathBuf,
    inspector: Arc<dyn RemovableMountInspector>,
    plan: RemovableBackupPlan,
) -> Result<serde_json::Value> {
    validate_plan(&plan)?;
    let source = match source {
        Some(source) => source,
        None => existing_directory_with_files(
            &source_root,
            files_root.as_deref(),
            &plan.source,
            "removable-media backup source",
        )?,
    };
    let (mount, mount_identity) =
        removable_mount_with_identity(&mount_root, &plan.mount_id, inspector.as_ref())?;
    #[cfg(target_os = "linux")]
    let pinned_mount = RetentionDirectory::open(&mount, Some(&mount_identity))?;
    #[cfg(target_os = "linux")]
    let pinned_destination =
        destination_directory_on_pinned_mount(&pinned_mount, &plan.destination, &mount_identity)?;
    #[cfg(target_os = "linux")]
    let destination = pinned_destination.path().to_path_buf();
    #[cfg(target_os = "linux")]
    let destination_path_for_retention = mount.join(&plan.destination);
    #[cfg(not(target_os = "linux"))]
    let destination = destination_directory(&mount, &plan.destination)?;
    #[cfg(not(target_os = "linux"))]
    let destination = fs::canonicalize(destination)?;
    #[cfg(not(target_os = "linux"))]
    if !destination.starts_with(&mount) {
        bail!("removable-media backup destination escapes configured mount")
    }
    let recovered_staging = {
        #[cfg(target_os = "linux")]
        {
            cleanup_stale_staging(&pinned_destination)?
        }
        #[cfg(not(target_os = "linux"))]
        {
            0
        }
    };
    let version = version_name()?;
    let staging = destination.join(format!(".homekhelper-{version}-{}", Uuid::new_v4()));
    let final_path = destination.join(&version);
    for path in [&staging, &final_path] {
        match fs::symlink_metadata(path) {
            Ok(_) => bail!("removable-media backup version collision"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect removable-media backup path"),
        }
    }
    let mut manifest_files = Vec::new();
    let (files, bytes) = match copy_tree(
        &source,
        &staging,
        Path::new(""),
        &mut manifest_files,
        false,
        true,
    ) {
        Ok(report) => report,
        Err(error) => {
            cleanup_staging_on_live_mount(
                &mount_root,
                &plan.mount_id,
                inspector.as_ref(),
                &mount_identity,
                &staging,
            );
            return Err(error).context("stage removable-media backup");
        }
    };
    // The pinned destination descriptor keeps staging on the original removable filesystem even
    // if its mountpoint is unmounted or replaced. Recheck the live identity before writing the
    // manifest or publishing; on failure leave staging on that pinned filesystem for safe later
    // recovery instead of following a path into the mountpoint's underlay or replacement device.
    verify_removable_mount_identity(
        &mount_root,
        &plan.mount_id,
        inspector.as_ref(),
        &mount_identity,
    )
    .context("removable-media destination changed or became unavailable while staging backup")?;
    manifest_files.sort_by(|left, right| left.path.cmp(&right.path));
    let manifest_result = (|| -> Result<()> {
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            files: manifest_files,
        };
        validate_manifest(&manifest)?;
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES {
            bail!("removable-media backup manifest exceeds its size limit")
        }
        let manifest_path = staging.join(MANIFEST_NAME);
        let mut manifest_file = create_private_file(&manifest_path)
            .context("create removable-media backup manifest")?;
        manifest_file.write_all(&manifest_bytes)?;
        manifest_file
            .sync_all()
            .context("sync removable-media backup manifest")?;
        Ok(())
    })();
    if let Err(error) = manifest_result {
        cleanup_staging_on_live_mount(
            &mount_root,
            &plan.mount_id,
            inspector.as_ref(),
            &mount_identity,
            &staging,
        );
        return Err(error).context("write removable-media backup manifest");
    }
    if let Err(error) = sync_directory_tree(&staging) {
        cleanup_staging_on_live_mount(
            &mount_root,
            &plan.mount_id,
            inspector.as_ref(),
            &mount_identity,
            &staging,
        );
        return Err(error).context("synchronize staged removable-media backup");
    }
    // Manifest generation and fsync may take long enough for media to be removed. Do not
    // atomically publish (or run retention against) a path unless the mount is still live.
    verify_removable_mount_identity(
        &mount_root,
        &plan.mount_id,
        inspector.as_ref(),
        &mount_identity,
    )
    .context(
        "removable-media destination changed or became unavailable before publishing backup",
    )?;
    if let Err(error) = publish_no_replace(&staging, &final_path) {
        cleanup_staging_on_live_mount(
            &mount_root,
            &plan.mount_id,
            inspector.as_ref(),
            &mount_identity,
            &staging,
        );
        return Err(error).context("publish removable-media backup version");
    }
    verify_removable_mount_identity(
        &mount_root,
        &plan.mount_id,
        inspector.as_ref(),
        &mount_identity,
    )
    .context(
        "removable-media destination changed during backup publication; retention was skipped",
    )?;
    if let Err(error) = sync_directory(&destination) {
        return Err(error).context(format!(
            "removable-media version {version} was published, but its destination directory could not be synchronized; retention was skipped"
        ));
    }
    let removed_versions = match plan.keep_versions {
        Some(keep) => {
            verify_removable_mount_identity(
                &mount_root,
                &plan.mount_id,
                inspector.as_ref(),
                &mount_identity,
            )
            .context(
                "removable-media destination changed or became unavailable before retention",
            )?;
            {
                #[cfg(target_os = "linux")]
                let retention_destination = destination_path_for_retention.as_path();
                #[cfg(not(target_os = "linux"))]
                let retention_destination = destination.as_path();
                apply_retention_with_mount_check(
                    retention_destination,
                    keep,
                    Some(&mount_identity),
                    || {
                        verify_removable_mount_identity(
                            &mount_root,
                            &plan.mount_id,
                            inspector.as_ref(),
                            &mount_identity,
                        )
                        .map(|_| ())
                    },
                )?
            }
        }
        None => 0,
    };
    Ok(serde_json::json!({
        "id": plan.id,
        "version": version,
        "files": files,
        "bytes": bytes,
        "removed_versions": removed_versions,
        "recovered_staging": recovered_staging,
    }))
}

/// Remove an incomplete staging tree only while its original destination is still a verified
/// removable mount. The staging path is rooted at a pinned directory descriptor, so a stale mount
/// cannot redirect cleanup into the mountpoint's underlying filesystem or a replacement device.
fn cleanup_staging_on_live_mount(
    mount_root: &Path,
    mount_id: &str,
    inspector: &dyn RemovableMountInspector,
    expected_identity: &RemovableMountIdentity,
    staging: &Path,
) {
    if verify_removable_mount_identity(mount_root, mount_id, inspector, expected_identity).is_ok() {
        let _ = fs::remove_dir_all(staging);
    }
}

#[async_trait]
impl Plugin for BackupRemovablePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "backup.removable".into(),
            name: "removable-media backups".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        }
    }

    async fn init(&self, context: PluginContext) -> Result<()> {
        *self
            .state
            .write()
            .map_err(|_| anyhow!("removable-media backup state lock is poisoned"))? =
            Some(context.state);
        *self
            .events
            .write()
            .map_err(|_| anyhow!("removable-media event lock is poisoned"))? = Some(context.events);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn start(&self) -> Result<()> {
        let events = self
            .events
            .read()
            .map_err(|_| anyhow!("removable-media event lock is poisoned"))?
            .clone()
            .context("removable-media backup plugin has no event bus")?;
        let mut task = self
            .hotplug_task
            .lock()
            .map_err(|_| anyhow!("removable-media hotplug task lock is poisoned"))?;
        if task.is_none() {
            *task = Some(tokio::spawn(removable_media_hotplug_events(
                events.clone(),
                self.hotplug_listener_available.clone(),
            )));
        }
        let mut mount_change_task = self
            .mount_change_task
            .lock()
            .map_err(|_| anyhow!("removable-media mount-change task lock is poisoned"))?;
        if mount_change_task.is_none() {
            *mount_change_task = Some(tokio::spawn(removable_storage_mount_events(events)));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    async fn stop(&self) -> Result<()> {
        let task = self
            .hotplug_task
            .lock()
            .map_err(|_| anyhow!("removable-media hotplug task lock is poisoned"))?
            .take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        let mount_change_task = self
            .mount_change_task
            .lock()
            .map_err(|_| anyhow!("removable-media mount-change task lock is poisoned"))?
            .take();
        if let Some(task) = mount_change_task {
            task.abort();
            let _ = task.await;
        }
        self.hotplug_listener_available
            .store(false, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    fn status(&self) -> serde_json::Value {
        let mut status = serde_json::json!({
            "state":"healthy",
            "plans":self.list().map(|plans| plans.len()).unwrap_or(0)
        });
        #[cfg(target_os = "linux")]
        if let Some(object) = status.as_object_mut() {
            object.insert(
                "hotplug_notifications".into(),
                serde_json::Value::from(
                    self.hotplug_listener_available
                        .load(std::sync::atomic::Ordering::Acquire),
                ),
            );
        }
        status
    }

    fn operations(&self) -> Vec<PluginOperation> {
        let (source_description, source_example) = if self.snapshot_manager.is_some() {
            (
                "Persist a plan. Prefix the source with files/ to select the file-explorer root; use volumes/<root-id>/<container-id>/<volume-id> for a private Btrfs volume snapshot, or shared-volumes/<root-id>/<stack-id>/<volume-id> for a stack-shared snapshot. Shared volumes are crash-consistent only. The volumes-graceful-docker/… and volumes-graceful-podman/… forms stop one selected private-volume container. The destination mount must be provisioned separately beneath the configured removable-media mount root.",
                serde_json::json!({"id":"usb-documents","name":"USB Documents","mount_id":"usb1","source":"volumes/default/media-server/config","destination":"homekhelper/documents","enabled":true,"keep_versions":7}),
            )
        } else {
            (
                "Persist a plan. Prefix the source with files/ to select the file-explorer root. The destination mount must be provisioned separately beneath the configured removable-media mount root.",
                serde_json::json!({"id":"usb-documents","name":"USB Documents","mount_id":"usb1","source":"files/documents","destination":"homekhelper/documents","enabled":true,"keep_versions":7}),
            )
        };
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List removable-media backup plans".into(),
                description: "List plans targeting previously mounted removable block devices."
                    .into(),
                kind: OperationKind::Query,
                capability: "backup.removable.view".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "available_mounts".into(),
                title: "List authorized removable destinations".into(),
                description: "List active removable mounts that the current user may view. Only opaque mount IDs are returned.".into(),
                kind: OperationKind::Query,
                capability: "backup.removable.manage".into(),
                input_example: serde_json::json!({}),
            },
            PluginOperation {
                id: "upsert".into(),
                title: "Create or update removable-media backup plan".into(),
                description: source_description.into(),
                kind: OperationKind::Command,
                capability: "backup.removable.manage".into(),
                input_example: source_example,
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove removable-media backup plan".into(),
                description: "Remove a plan without deleting its stored versions.".into(),
                kind: OperationKind::Command,
                capability: "backup.removable.manage".into(),
                input_example: serde_json::json!({"id":"usb-documents"}),
            },
            PluginOperation {
                id: "run".into(),
                title: "Run removable-media backup".into(),
                description: "Create a version on an active removable block-device mount.".into(),
                kind: OperationKind::Command,
                capability: "backup.removable.run".into(),
                input_example: serde_json::json!({"id":"usb-documents"}),
            },
            PluginOperation {
                id: "list_versions".into(),
                title: "List removable-media backup versions".into(),
                description: "List provider-created versions without exposing host paths.".into(),
                kind: OperationKind::Query,
                capability: "backup.removable.view".into(),
                input_example: serde_json::json!({"id":"usb-documents"}),
            },
            PluginOperation {
                id: "verify".into(),
                title: "Verify removable-media backup version".into(),
                description:
                    "Check a stored version against its SHA-256 inventory before relying on it."
                        .into(),
                kind: OperationKind::Query,
                capability: "backup.removable.view".into(),
                input_example: serde_json::json!({"id":"usb-documents","version":"00000000000000000001"}),
            },
            PluginOperation {
                id: "restore".into(),
                title: "Restore removable-media backup version".into(),
                description: "Verify a stored version and restore it below a managed data or Files root. Existing paths are never overwritten; choose a new destination.".into(),
                kind: OperationKind::Command,
                capability: "backup.restore".into(),
                input_example: serde_json::json!({"id":"usb-documents","version":"00000000000000000001","destination":"files/restored-documents","overwrite":false}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        match operation {
            "list" | "available_mounts" => Ok("plugin:backup.removable".into()),
            "upsert" | "remove" | "run" | "list_versions" | "verify" | "restore" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("removable-media backup plan id is required")?;
                Ok(format!("backup.removable:{id}"))
            }
            _ => bail!("unknown removable-media backup operation {operation}"),
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        match operation {
            "list" => {
                bail!("removable backup plan listing requires an invocation authorization context")
            }
            "available_mounts" => {
                bail!("removable mount inventory requires an invocation authorization context")
            }
            "upsert" => {
                let plan: RemovableBackupPlan = serde_json::from_value(input)?;
                validate_plan(&plan)?;
                self.store()?
                    .put(PLANS_NAMESPACE, &plan.id, &serde_json::to_string(&plan)?)?;
                Ok(serde_json::to_value(plan)?)
            }
            "remove" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| portable_identifier(id))
                    .context("removable-media backup plan id is required")?;
                self.store()?.delete(PLANS_NAMESPACE, id)?;
                Ok(serde_json::json!({"removed":id}))
            }
            "run" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("removable-media backup plan id is required")?;
                self.run(id).await
            }
            "list_versions" => {
                let _operation = self.operation_gate.enter()?;
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("removable-media backup plan id is required")?;
                let plan = self.plan(id)?;
                let mount_root = self.mount_root.clone();
                let mount_id = plan.mount_id.clone();
                let destination_path = plan.destination.clone();
                let inspector = self.inspector.clone();
                let versions = tokio::task::spawn_blocking(move || {
                    let (mount, identity) =
                        removable_mount_with_identity(&mount_root, &mount_id, inspector.as_ref())?;
                    let Some(destination) =
                        existing_destination_directory(&mount, &destination_path)?
                    else {
                        verify_removable_mount_identity(
                            &mount_root,
                            &mount_id,
                            inspector.as_ref(),
                            &identity,
                        )?;
                        return Ok(Vec::new());
                    };
                    // Keep enumeration relative to an open directory on the verified mount.
                    // If the removable volume is unplugged or replaced during the scan, do not
                    // return names collected from the old or replacement filesystem.
                    let destination = RetentionDirectory::open(&destination, Some(&identity))?;
                    let mut versions = Vec::new();
                    for entry in fs::read_dir(destination.path())? {
                        let entry = entry?;
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if is_version(&name) {
                            let metadata = fs::symlink_metadata(entry.path())?;
                            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                                bail!(
                                    "removable-media backup version path is not a regular directory"
                                )
                            }
                            versions.push(RemovableBackupVersion { version: name });
                        }
                    }
                    verify_removable_mount_identity(
                        &mount_root,
                        &mount_id,
                        inspector.as_ref(),
                        &identity,
                    )?;
                    versions.sort_by(|left, right| right.version.cmp(&left.version));
                    Ok(versions)
                })
                .await
                .map_err(|_| {
                    anyhow!("removable-media version-list worker terminated unexpectedly")
                })??;
                Ok(serde_json::to_value(versions)?)
            }
            "verify" => {
                let _operation = self.operation_gate.enter()?;
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("removable-media backup plan id is required")?;
                let version = input
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .filter(|version| is_version(version))
                    .context("removable-media backup version is invalid")?;
                let plan = self.plan(id)?;
                let mount_root = self.mount_root.clone();
                let mount_id = plan.mount_id.clone();
                let destination_path = plan.destination.clone();
                let version = version.to_owned();
                let inspector = self.inspector.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let (mount, identity) =
                        removable_mount_with_identity(&mount_root, &mount_id, inspector.as_ref())?;
                    let Some(destination) =
                        existing_destination_directory(&mount, &destination_path)?
                    else {
                        bail!("removable-media backup destination is unavailable")
                    };
                    let destination = RetentionDirectory::open(&destination, Some(&identity))?;
                    let manifest = verify_backup_version(&destination.version_path(&version))?;
                    let bytes = manifest.files.iter().try_fold(0_u64, |total, file| {
                        total
                            .checked_add(file.size)
                            .context("removable-media verified byte count overflow")
                    })?;
                    verify_removable_mount_identity(
                        &mount_root,
                        &mount_id,
                        inspector.as_ref(),
                        &identity,
                    )?;
                    Ok(serde_json::json!({
                        "version": version,
                        "files_verified": manifest.files.len(),
                        "bytes_verified": bytes,
                    }))
                })
                .await
                .map_err(|_| {
                    anyhow!("removable-media verification worker terminated unexpectedly")
                })??;
                Ok(result)
            }
            "restore" => {
                bail!("removable-media restore requires an invocation authorization context")
            }
            _ => bail!("unknown removable-media backup operation {operation}"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        match operation {
            "available_mounts" => {
                let mut visible = Vec::new();
                for id in self.available_mount_ids()? {
                    let resource = format!("storage:volume:{id}");
                    if context.can(&resource, "storage.view").await? {
                        visible.push(serde_json::json!({ "id": id }));
                    }
                }
                return Ok(serde_json::Value::Array(visible));
            }
            "list" => {
                let mut visible = Vec::new();
                for plan in self.list()? {
                    let resource = format!("storage:volume:{}", plan.mount_id);
                    let plan_resource = format!("backup.removable:{}", plan.id);
                    if context.can(&plan_resource, "backup.removable.view").await?
                        && context.can(&resource, "storage.view").await?
                    {
                        let mount_available = removable_mount(
                            &self.mount_root,
                            &plan.mount_id,
                            self.inspector.as_ref(),
                        )
                        .is_ok();
                        let mut entry = serde_json::to_value(plan)?;
                        entry["mount_available"] = mount_available.into();
                        visible.push(entry);
                    }
                }
                return Ok(serde_json::Value::Array(visible));
            }
            "upsert" => {
                let plan: RemovableBackupPlan = serde_json::from_value(input.clone())?;
                validate_plan(&plan)?;
                require_volume_view(&context, &plan.mount_id).await?;
                return self.invoke(operation, input).await;
            }
            "remove" => return self.invoke(operation, input).await,
            "run" | "list_versions" | "verify" => {
                let id = input
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .context("removable-media backup plan id is required")?;
                let plan = self.plan(id)?;
                require_volume_view(&context, &plan.mount_id).await?;
                return self.invoke(operation, input).await;
            }
            "restore" => {}
            _ => bail!("unknown removable-media backup operation {operation}"),
        }
        let _operation = self.operation_gate.enter()?;
        let id = input
            .get("id")
            .and_then(serde_json::Value::as_str)
            .context("removable-media backup plan id is required")?;
        let version = input
            .get("version")
            .and_then(serde_json::Value::as_str)
            .filter(|version| is_version(version))
            .context("removable-media backup version is invalid")?
            .to_owned();
        if let Some(overwrite) = input.get("overwrite")
            && overwrite.as_bool() != Some(false)
        {
            bail!("removable-media restore never overwrites existing data")
        }
        let destination = input
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .context("managed restore destination is required")?
            .to_owned();
        let plan = self.plan(id)?;
        require_volume_view(&context, &plan.mount_id).await?;
        let mount_root = self.mount_root.clone();
        let inspector = self.inspector.clone();
        let preflight_plan = plan.clone();
        let preflight_version = version.clone();
        let preflight_destination = destination.clone();
        let preflight_data_root = self.source_root.clone();
        let preflight_files_root = self.files_root.clone();
        let (resources, mount_identity) = tokio::task::spawn_blocking(move || {
            let (mount, mount_identity) = removable_mount_with_identity(
                &mount_root,
                &preflight_plan.mount_id,
                inspector.as_ref(),
            )?;
            let Some(backup_destination) =
                existing_destination_directory(&mount, &preflight_plan.destination)?
            else {
                bail!("removable-media backup destination is unavailable")
            };
            let version_root = backup_destination.join(preflight_version);
            let manifest = verify_backup_version(&version_root)
                .context("verify removable-media backup before ACL checks")?;
            resolve_restore_target(
                &preflight_data_root,
                preflight_files_root.as_deref(),
                &preflight_destination,
            )?;
            Ok((
                restore_acl_resources(&preflight_destination, &manifest.files)?,
                mount_identity,
            ))
        })
        .await
        .map_err(|_| {
            anyhow!("removable-media restore authorization worker terminated unexpectedly")
        })??;
        for resource in &resources {
            if !context.can(resource, "file.write").await? {
                bail!(
                    "removable-media restore is not authorized for its destination, directories, and files"
                )
            }
        }
        let mount_root = self.mount_root.clone();
        let inspector = self.inspector.clone();
        let data_root = self.source_root.clone();
        let files_root = self.files_root.clone();
        let prepared_resources = resources.clone();
        let mount_id = plan.mount_id.clone();
        let final_mount_id = mount_id.clone();
        let final_mount_identity = mount_identity.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            let mount = verify_removable_mount_identity(
                &mount_root,
                &mount_id,
                inspector.as_ref(),
                &mount_identity,
            )?;
            let Some(backup_destination) =
                existing_destination_directory(&mount, &plan.destination)?
            else {
                bail!("removable-media backup destination is unavailable")
            };
            prepare_restore_version(
                &backup_destination.join(version),
                &data_root,
                files_root.as_deref(),
                &destination,
                &prepared_resources,
            )
        })
        .await
        .map_err(|_| anyhow!("removable-media restore worker terminated unexpectedly"))??;

        // Restoring from removable media may take a long time. Recheck the same destination and
        // manifest paths after staging and immediately before the atomic publish so a policy
        // revocation during the copy cannot still write the restored tree.
        let storage_resource = format!("storage:volume:{}", plan.mount_id);
        let storage_allowed = context
            .revalidate(&storage_resource, "storage.view")
            .await
            .with_context(|| format!("revalidate removable restore access for {storage_resource}"));
        match storage_allowed {
            Ok(true) => {}
            Ok(false) => {
                cleanup_prepared_restore(prepared).await?;
                bail!("removable-media storage access was revoked before restore publication")
            }
            Err(error) => {
                cleanup_prepared_restore(prepared).await?;
                return Err(error);
            }
        }
        for resource in &resources {
            let decision = context
                .revalidate(resource, "file.write")
                .await
                .with_context(|| {
                    format!("revalidate removable restore authorization for {resource}")
                });
            match decision {
                Ok(true) => {}
                Ok(false) => {
                    cleanup_prepared_restore(prepared).await?;
                    bail!("removable-media restore authorization was revoked before publication")
                }
                Err(error) => {
                    cleanup_prepared_restore(prepared).await?;
                    return Err(error);
                }
            }
        }

        let mount_root = self.mount_root.clone();
        let inspector = self.inspector.clone();
        tokio::task::spawn_blocking(move || {
            // The source mount may have been removed or replaced while authorization was being
            // rechecked. Validate the original mount identity again immediately before publish.
            verify_removable_mount_identity(
                &mount_root,
                &final_mount_id,
                inspector.as_ref(),
                &final_mount_identity,
            )?;
            publish_prepared_restore(prepared)
        })
        .await
        .map_err(|_| anyhow!("removable-media restore publish worker terminated unexpectedly"))?
    }
}

async fn cleanup_prepared_restore(prepared: PreparedRemovableRestore) -> Result<()> {
    let mut staging_guard = prepared.staging_guard;
    tokio::task::spawn_blocking(move || staging_guard.cleanup())
        .await
        .map_err(|_| anyhow!("removable-media restore cleanup worker terminated unexpectedly"))?
        .context("remove staged removable restore after authorization failure")
}

#[cfg(test)]
mod tests {
    use super::*;
    use homekhelper_auth::Subject;
    use homekhelper_events::EventBus;
    use homekhelper_plugin_api::{InvocationAuthorizer, InvocationContext};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[cfg(target_os = "linux")]
    #[test]
    fn block_hotplug_events_are_filtered_and_refresh_is_path_free() {
        assert!(is_block_uevent(
            b"add@/devices/pci0000:00/usb1/block/sdb\0ACTION=add\0SUBSYSTEM=block\0"
        ));
        assert!(is_block_uevent(
            b"remove@/devices/pci0000:00/usb1/block/sdb\0ACTION=remove\0SUBSYSTEM=block\0"
        ));
        assert!(!is_block_uevent(
            b"add@/devices/virtual/net/lo\0ACTION=add\0SUBSYSTEM=net\0"
        ));
        assert!(!is_block_uevent(
            b"move@/devices/block/sdb\0ACTION=move\0SUBSYSTEM=block\0"
        ));

        let events = EventBus::default();
        let mut receiver = events.subscribe();
        assert!(!publish_block_uevent_refresh(
            b"add@/devices/virtual/net/lo\0ACTION=add\0SUBSYSTEM=net\0",
            &events,
        ));
        assert!(receiver.try_recv().is_err());
        assert!(publish_block_uevent_refresh(
            b"remove@/devices/pci0000:00/usb1/block/sdb\0ACTION=remove\0SUBSYSTEM=block\0",
            &events,
        ));
        let event = receiver.try_recv().unwrap();
        assert_eq!(event.topic, "backup.removable.media.changed");
        assert_eq!(event.source, "backup.removable");
        assert_eq!(event.payload, serde_json::json!({"state":"changed"}));
        assert!(!event.payload.to_string().contains("/devices"));
        assert_eq!(uevent_retry_delay(0), Duration::from_secs(1));
        assert_eq!(uevent_retry_delay(1), Duration::from_secs(2));
        assert_eq!(uevent_retry_delay(5), Duration::from_secs(32));
        assert_eq!(uevent_retry_delay(6), Duration::from_secs(60));
        assert_eq!(uevent_retry_delay(u32::MAX), Duration::from_secs(60));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn managed_mount_changes_forward_a_path_free_removable_refresh() {
        let events = EventBus::new(8);
        let mut observer = events.subscribe();
        let task = tokio::spawn(removable_storage_mount_events(events.clone()));
        tokio::time::timeout(Duration::from_secs(1), async {
            while events.subscriber_count() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("mount-change listener should subscribe without hardware access");

        events.publish(Event::new(
            STORAGE_MOUNT_CHANGED_TOPIC,
            "storage.mount",
            serde_json::json!({"state":"changed", "mount_path":"/host/private"}),
        ));

        let mut refresh = None;
        tokio::time::timeout(Duration::from_secs(1), async {
            while refresh.is_none() {
                let event = observer.recv().await.unwrap();
                if event.topic == "backup.removable.media.changed" {
                    refresh = Some(event);
                }
            }
        })
        .await
        .expect("mount change should produce a removable-media refresh");

        let refresh = refresh.unwrap();
        assert_eq!(refresh.source, "backup.removable");
        assert_eq!(refresh.payload, serde_json::json!({"state":"changed"}));
        assert!(!refresh.payload.to_string().contains("/host/private"));
        task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn plugin_start_and_stop_manage_mount_event_listener_lifecycle() {
        let events = EventBus::new(8);
        let mut observer = events.subscribe();
        let plugin = BackupRemovablePlugin::new("/tmp/homekhelper-removable-source", "/tmp");
        plugin
            .init(PluginContext {
                events: events.clone(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();

        plugin.start().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while events.subscriber_count() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("plugin start should subscribe to managed-mount events");

        events.publish(Event::new(
            STORAGE_MOUNT_CHANGED_TOPIC,
            "storage.mount",
            serde_json::json!({"mount_path":"/private/mount"}),
        ));
        let mut refresh = None;
        tokio::time::timeout(Duration::from_secs(1), async {
            while refresh.is_none() {
                let event = observer.recv().await.unwrap();
                if event.topic == "backup.removable.media.changed" {
                    refresh = Some(event);
                }
            }
        })
        .await
        .expect("plugin listener should forward a removable-media refresh");
        let refresh = refresh.unwrap();
        assert_eq!(refresh.payload, serde_json::json!({"state":"changed"}));
        assert!(!refresh.payload.to_string().contains("/private/mount"));

        plugin.stop().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while events.subscriber_count() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("plugin stop should release its event listener");

        plugin.start().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while events.subscriber_count() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("plugin start should recreate its event listener after restart");
        plugin.stop().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while events.subscriber_count() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("plugin stop should release the restarted event listener");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn lagged_mount_event_listener_requests_inventory_refresh() {
        let events = EventBus::new(4);
        let mut observer = events.subscribe();
        let task = tokio::spawn(removable_storage_mount_events(events.clone()));
        tokio::time::timeout(Duration::from_secs(1), async {
            while events.subscriber_count() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("mount-change listener should subscribe before the bounded burst");

        // Publish synchronously so the listener cannot drain the small ring between sends.
        for sequence in 0..8 {
            events.publish(Event::new(
                "unrelated.event",
                "test",
                serde_json::json!({"sequence":sequence}),
            ));
        }

        let mut refresh = None;
        tokio::time::timeout(Duration::from_secs(1), async {
            while refresh.is_none() {
                match observer.recv().await {
                    Ok(event) if event.topic == "backup.removable.media.changed" => {
                        refresh = Some(event);
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        panic!("event bus closed before removable inventory refresh")
                    }
                }
            }
        })
        .await
        .expect("a lagged listener should request a bounded inventory resynchronization");

        let refresh = refresh.unwrap();
        assert_eq!(refresh.source, "backup.removable");
        assert_eq!(refresh.payload, serde_json::json!({"state":"changed"}));
        task.abort();
        let _ = task.await;
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interrupted_backup_recovery_only_matches_old_provider_staging() {
        let uuid = Uuid::new_v4();
        let staging = format!(".homekhelper-00000000000000000001-{uuid}");
        assert!(is_removable_staging_name(&staging));
        assert!(!is_removable_staging_name("00000000000000000001"));
        assert!(!is_removable_staging_name(
            ".homekhelper-00000000000000000001-not-a-uuid"
        ));
        assert!(!is_removable_staging_name(&format!(
            ".homekhelper-00000000000000000001-{}-extra",
            uuid.hyphenated()
        )));

        let now = SystemTime::now();
        let threshold = now.checked_sub(STALE_STAGING_AGE).unwrap();
        let recent = now.checked_sub(Duration::from_secs(1)).unwrap();
        let future = now + Duration::from_secs(1);
        assert!(staging_entry_is_stale(threshold, now));
        assert!(!staging_entry_is_stale(recent, now));
        assert!(!staging_entry_is_stale(future, now));
    }

    struct FileWritePolicy {
        denied_resource: Option<String>,
    }

    struct StorageViewPolicy {
        allowed_mount_id: Option<String>,
    }

    #[async_trait]
    impl InvocationAuthorizer for StorageViewPolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(match action {
                "backup.removable.view" => true,
                "storage.view" => self
                    .allowed_mount_id
                    .as_deref()
                    .is_some_and(|mount_id| resource == format!("storage:volume:{mount_id}")),
                _ => false,
            })
        }
    }

    fn storage_view_context(allowed_mount_id: Option<&str>) -> InvocationContext {
        InvocationContext::new(
            Subject::bootstrap_admin(),
            Arc::new(StorageViewPolicy {
                allowed_mount_id: allowed_mount_id.map(str::to_owned),
            }),
        )
    }

    #[async_trait]
    impl InvocationAuthorizer for FileWritePolicy {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(match action {
                "storage.view" => true,
                "file.write" => self.denied_resource.as_deref() != Some(resource),
                _ => false,
            })
        }
    }

    struct RevokingFileWritePolicy {
        calls: AtomicUsize,
        allowed_calls: usize,
    }

    #[async_trait]
    impl InvocationAuthorizer for RevokingFileWritePolicy {
        async fn can(&self, _: &str, action: &str) -> Result<bool> {
            if action == "storage.view" {
                return Ok(true);
            }
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(action == "file.write" && call < self.allowed_calls)
        }
    }

    fn file_write_context(denied_resource: Option<&str>) -> InvocationContext {
        InvocationContext::new(
            Subject::bootstrap_admin(),
            Arc::new(FileWritePolicy {
                denied_resource: denied_resource.map(str::to_owned),
            }),
        )
    }

    struct Mounted;
    impl RemovableMountInspector for Mounted {
        fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
            Ok(Some(test_mount_identity(mount)?))
        }
    }

    struct NamedRemovableMounts;

    impl RemovableMountInspector for NamedRemovableMounts {
        fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
            match mount.file_name().and_then(|name| name.to_str()) {
                Some("usb1" | "usb2") => Ok(Some(test_mount_identity(mount)?)),
                _ => Ok(None),
            }
        }
    }

    #[tokio::test]
    async fn removable_mount_picker_and_plans_obey_storage_view_acl() {
        let root = root("authorized-removable-mounts");
        let source_root = root.join("source");
        let mount_root = root.join("mounts");
        fs::create_dir_all(&source_root).unwrap();
        fs::create_dir_all(mount_root.join("usb1")).unwrap();
        fs::create_dir_all(mount_root.join("usb2")).unwrap();
        fs::create_dir_all(mount_root.join("not-removable")).unwrap();

        let plugin = BackupRemovablePlugin::with_mount_inspector(
            source_root,
            mount_root.clone(),
            Arc::new(NamedRemovableMounts),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();

        let picker = plugin
            .invoke_with_context(
                "available_mounts",
                serde_json::json!({}),
                storage_view_context(Some("usb2")),
            )
            .await
            .unwrap();
        assert_eq!(picker, serde_json::json!([{ "id": "usb2" }]));
        assert!(!picker.to_string().contains(mount_root.to_str().unwrap()));
        let non_removable = plugin
            .invoke_with_context(
                "available_mounts",
                serde_json::json!({}),
                storage_view_context(Some("not-removable")),
            )
            .await
            .unwrap();
        assert_eq!(non_removable, serde_json::json!([]));

        let mut denied_plan = plan();
        denied_plan.mount_id = "usb1".into();
        let denied = plugin
            .invoke_with_context(
                "upsert",
                serde_json::to_value(&denied_plan).unwrap(),
                storage_view_context(Some("usb2")),
            )
            .await;
        assert!(denied.is_err());
        assert!(plugin.plan(&denied_plan.id).is_err());

        let mut allowed_plan = denied_plan.clone();
        allowed_plan.mount_id = "usb2".into();
        plugin
            .invoke_with_context(
                "upsert",
                serde_json::to_value(&allowed_plan).unwrap(),
                storage_view_context(Some("usb2")),
            )
            .await
            .unwrap();
        let visible = plugin
            .invoke_with_context(
                "list",
                serde_json::json!({}),
                storage_view_context(Some("usb2")),
            )
            .await
            .unwrap();
        assert_eq!(visible.as_array().unwrap().len(), 1);
        assert_eq!(visible[0]["mount_id"], "usb2");

        let hidden = plugin
            .invoke_with_context("list", serde_json::json!({}), storage_view_context(None))
            .await
            .unwrap();
        assert_eq!(hidden, serde_json::json!([]));
        fs::remove_dir_all(root).unwrap();
    }

    fn test_mount_identity(mount: &Path) -> Result<RemovableMountIdentity> {
        #[cfg(target_os = "linux")]
        {
            Ok(statx_removable_mount_identity(mount)?.1)
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = mount;
            Ok(RemovableMountIdentity {
                unique_mount_id: 77,
                device_major_minor: "8:1".into(),
            })
        }
    }
    struct Unmounted;
    impl RemovableMountInspector for Unmounted {
        fn removable_mount_identity(&self, _: &Path) -> Result<Option<RemovableMountIdentity>> {
            Ok(None)
        }
    }

    struct HotplugMountInspector(AtomicBool);
    impl RemovableMountInspector for HotplugMountInspector {
        fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
            self.0
                .load(Ordering::Acquire)
                .then(|| test_mount_identity(mount))
                .transpose()
        }
    }

    struct RemoveAfterMountChecks(AtomicUsize);
    impl RemovableMountInspector for RemoveAfterMountChecks {
        fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
            if self.0.fetch_add(1, Ordering::AcqRel) == 0 {
                Ok(Some(test_mount_identity(mount)?))
            } else {
                Ok(None)
            }
        }
    }

    struct ReplaceWithSameDeviceNumber(AtomicUsize);
    impl RemovableMountInspector for ReplaceWithSameDeviceNumber {
        fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
            let mut identity = test_mount_identity(mount)?;
            if self.0.fetch_add(1, Ordering::AcqRel) > 0 {
                identity.unique_mount_id = identity.unique_mount_id.saturating_add(1);
            }
            Ok(Some(RemovableMountIdentity {
                unique_mount_id: identity.unique_mount_id,
                device_major_minor: identity.device_major_minor,
            }))
        }
    }

    struct ReplaceAfterRestoreStaging(AtomicUsize);
    impl RemovableMountInspector for ReplaceAfterRestoreStaging {
        fn removable_mount_identity(&self, mount: &Path) -> Result<Option<RemovableMountIdentity>> {
            let mut identity = test_mount_identity(mount)?;
            if self.0.fetch_add(1, Ordering::SeqCst) >= 2 {
                identity.unique_mount_id = identity.unique_mount_id.saturating_add(1);
            }
            Ok(Some(identity))
        }
    }

    struct AppVolumeSnapshotFixture {
        path: PathBuf,
        publication_root: PathBuf,
        releases: AtomicUsize,
        published_at_release: AtomicBool,
    }

    #[async_trait]
    impl AppVolumeSnapshotManager for AppVolumeSnapshotFixture {
        async fn create(
            &self,
            _: &homekhelper_backup_source::AppVolumeSource,
        ) -> Result<homekhelper_backup_source::BackupSnapshotLease> {
            Ok(homekhelper_backup_source::BackupSnapshotLease {
                lease_id: "123e4567-e89b-42d3-a456-426614174000".into(),
                read_only_path: self.path.clone(),
            })
        }

        async fn release(&self, lease_id: &str) -> Result<()> {
            anyhow::ensure!(
                lease_id == "123e4567-e89b-42d3-a456-426614174000",
                "unexpected lease id"
            );
            let published = fs::read_dir(&self.publication_root)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(std::result::Result::ok)
                .any(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    is_version(&name) && entry.path().join("config.db").is_file()
                });
            self.published_at_release
                .store(published, Ordering::Release);
            self.releases.fetch_add(1, Ordering::AcqRel);
            fs::remove_dir_all(&self.path).context("delete test snapshot lease")?;
            Ok(())
        }
    }

    fn plan() -> RemovableBackupPlan {
        RemovableBackupPlan {
            id: "usb-documents".into(),
            name: "USB documents".into(),
            mount_id: "usb1".into(),
            source: "documents".into(),
            destination: "homekhelper/documents".into(),
            enabled: true,
            keep_versions: Some(1),
        }
    }
    fn root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("homekhelper-removable-{label}-{}", Uuid::new_v4()))
    }

    #[test]
    fn staged_directory_sync_is_bottom_up_and_a_failure_stops_publication_work() {
        let root = root("sync-tree");
        let nested = root.join("nested");
        let deep = nested.join("deep");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("payload.txt"), b"payload").unwrap();

        let mut synced = Vec::new();
        sync_directory_tree_with(&root, &mut |path| {
            synced.push(path.to_path_buf());
            Ok(())
        })
        .unwrap();
        assert_eq!(synced, vec![deep.clone(), nested.clone(), root.clone()]);

        let mut attempted = Vec::new();
        let error = sync_directory_tree_with(&root, &mut |path| {
            attempted.push(path.to_path_buf());
            if path == deep.as_path() {
                bail!("simulated removable-media sync failure")
            }
            Ok(())
        })
        .unwrap_err();
        assert!(error.chain().any(|cause| {
            cause
                .to_string()
                .contains("simulated removable-media sync failure")
        }));
        assert_eq!(attempted, vec![deep]);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[cfg(unix)]
    #[test]
    fn system_mount_inspection_requires_removable_sysfs_device() {
        use std::os::unix::fs::symlink;

        let root = root("sysfs");
        let mount = root.join("mount root/usb1");
        let sys = root.join("sys");
        let device = sys.join("devices/pci0000:00/usb1/block/sda/sda1");
        fs::create_dir_all(&mount).unwrap();
        fs::create_dir_all(&device).unwrap();
        fs::create_dir_all(device.parent().unwrap()).unwrap();
        fs::write(device.parent().unwrap().join("removable"), "1\n").unwrap();
        let dev_block = sys.join("dev/block");
        fs::create_dir_all(&dev_block).unwrap();
        let (current_mount_id, current_identity) = statx_removable_mount_identity(&mount).unwrap();
        symlink(
            &device,
            dev_block.join(&current_identity.device_major_minor),
        )
        .unwrap();
        let escaped_mount = mount.display().to_string().replace(' ', "\\040");
        let mountinfo = format!(
            "{current_mount_id} 1 {} / {escaped_mount} rw - ext4 /dev/sda1 rw\n",
            current_identity.device_major_minor
        );

        let identity = removable_mount_identity_from(&mount, &mountinfo, &dev_block, &sys)
            .unwrap()
            .unwrap();
        assert_eq!(
            identity.device_major_minor,
            current_identity.device_major_minor
        );
        assert_ne!(identity.unique_mount_id, 0);
        fs::write(device.parent().unwrap().join("removable"), "0\n").unwrap();
        assert!(!is_removable_mount_from(&mount, &mountinfo, &dev_block, &sys).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[cfg(unix)]
    #[test]
    fn removable_mount_inspection_follows_dm_crypt_backing_devices() {
        use std::os::unix::fs::symlink;

        let root = root("dm-removable");
        let mount = root.join("mount/usb-crypt");
        let sys = root.join("sys");
        let dm = sys.join("devices/virtual/block/dm-0");
        let usb_partition = sys.join("devices/pci0000:00/usb1/block/sda/sda1");
        let fixed_partition = sys.join("devices/pci0000:01/block/nvme0n1/nvme0n1p1");
        fs::create_dir_all(&mount).unwrap();
        fs::create_dir_all(dm.join("slaves")).unwrap();
        fs::create_dir_all(&usb_partition).unwrap();
        fs::create_dir_all(&fixed_partition).unwrap();
        fs::write(usb_partition.parent().unwrap().join("removable"), "1\n").unwrap();
        fs::write(fixed_partition.parent().unwrap().join("removable"), "0\n").unwrap();
        symlink(&usb_partition, dm.join("slaves/sda1")).unwrap();
        let dev_block = sys.join("dev/block");
        fs::create_dir_all(&dev_block).unwrap();
        let (current_mount_id, current_identity) = statx_removable_mount_identity(&mount).unwrap();
        symlink(&dm, dev_block.join(&current_identity.device_major_minor)).unwrap();
        let mountinfo = format!(
            "{current_mount_id} 1 {} / {} rw - ext4 /dev/mapper/backup rw\n",
            current_identity.device_major_minor,
            mount.display(),
        );

        assert!(is_removable_mount_from(&mount, &mountinfo, &dev_block, &sys).unwrap());

        // A mapper combining removable and fixed backing devices must fail closed.
        symlink(&fixed_partition, dm.join("slaves/nvme0n1p1")).unwrap();
        assert!(!is_removable_mount_from(&mount, &mountinfo, &dev_block, &sys).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn plan_and_resource_reject_host_paths() {
        let mut invalid = plan();
        invalid.mount_id = "../mnt".into();
        assert!(validate_plan(&invalid).is_err());
        invalid = plan();
        invalid.destination = "/etc".into();
        assert!(validate_plan(&invalid).is_err());
        let plugin = BackupRemovablePlugin::new("source", "mounts");
        assert_eq!(
            plugin
                .operation_resource("run", &serde_json::json!({"id":"usb-documents"}))
                .unwrap(),
            "backup.removable:usb-documents"
        );
        assert!(
            plugin
                .operation_resource("run", &serde_json::json!({"id":"../usb"}))
                .is_err()
        );
    }

    #[test]
    fn missing_mount_error_includes_path_and_os_cause() {
        let root = root("missing-mount");
        let mount_root = root.join("mounts");
        fs::create_dir_all(&mount_root).unwrap();
        let error = removable_mount(&mount_root, "usb-missing", &Unmounted).unwrap_err();
        let message = error.to_string();
        assert!(message.contains(mount_root.join("usb-missing").to_str().unwrap()));
        assert!(message.contains("kind: NotFound"), "{message}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_requires_a_removable_mount_and_publishes_only_after_copy() {
        let root = root("copy");
        let data_root = root.join("data");
        let files_root = root.join("files");
        fs::create_dir_all(files_root.join("documents/nested")).unwrap();
        fs::write(files_root.join("documents/nested/a.txt"), b"safe").unwrap();
        fs::create_dir_all(root.join("mounts/usb1")).unwrap();
        let mut file_plan = plan();
        file_plan.source = "files/documents".into();
        let report = run_removable_backup_with_files(
            data_root.clone(),
            Some(files_root.clone()),
            root.join("mounts"),
            Arc::new(Mounted),
            file_plan.clone(),
        )
        .unwrap();
        let version = report["version"].as_str().unwrap();
        assert_eq!(
            fs::read(
                root.join("mounts/usb1/homekhelper/documents")
                    .join(version)
                    .join("nested/a.txt")
            )
            .unwrap(),
            b"safe"
        );
        assert_eq!(report["files"], 1);
        let mut empty_prefix_plan = file_plan.clone();
        empty_prefix_plan.source = "files/".into();
        assert!(
            run_removable_backup_with_files(
                data_root.clone(),
                Some(files_root.clone()),
                root.join("mounts"),
                Arc::new(Mounted),
                empty_prefix_plan,
            )
            .is_err()
        );
        assert!(
            run_removable_backup_with_files(
                data_root.clone(),
                Some(files_root.clone()),
                root.join("mounts"),
                Arc::new(Unmounted),
                file_plan.clone()
            )
            .is_err()
        );
        let mut root_prefix_plan = file_plan.clone();
        root_prefix_plan.source = "files/.".into();
        assert!(
            run_removable_backup_with_files(
                data_root.clone(),
                Some(files_root.clone()),
                root.join("mounts"),
                Arc::new(Mounted),
                root_prefix_plan,
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_source_and_retention_entries_fail_closed() {
        use std::os::unix::fs::symlink;
        let root = root("symlink");
        fs::create_dir_all(root.join("source/documents")).unwrap();
        fs::create_dir_all(root.join("mounts/usb1/homekhelper/documents")).unwrap();
        symlink("/etc", root.join("source/documents/unsafe")).unwrap();
        assert!(
            run_removable_backup(
                root.join("source"),
                root.join("mounts"),
                Arc::new(Mounted),
                plan()
            )
            .is_err()
        );
        let destination = root.join("mounts/usb1/homekhelper/documents");
        fs::create_dir(destination.join("00000000000000000001")).unwrap();
        symlink("/tmp", destination.join("00000000000000000002")).unwrap();
        assert!(apply_retention(&destination, 1).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retention_rechecks_mount_after_version_verification_before_deleting() {
        let root = root("retention-mount-swap");
        let destination = root.join("destination");
        fs::create_dir_all(&destination).unwrap();
        for number in 1..=3 {
            let version_root = destination.join(format!("{number:020}"));
            fs::create_dir(&version_root).unwrap();
            let payload = format!("backup version {number}").into_bytes();
            fs::write(version_root.join("payload.txt"), &payload).unwrap();
            let manifest = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                files: vec![BackupManifestFile {
                    path: "payload.txt".into(),
                    size: payload.len() as u64,
                    sha256: format!("{:x}", Sha256::digest(&payload)),
                }],
            };
            fs::write(
                version_root.join(MANIFEST_NAME),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
        }

        let mut mount_checks = 0;
        let error = apply_retention_with_mount_check(&destination, 1, None, || {
            mount_checks += 1;
            bail!("simulated removable mount replacement")
        })
        .unwrap_err();

        assert!(format!("{error:#}").contains("mount changed before retention deletion"));
        assert_eq!(mount_checks, 1);
        for number in 1..=3 {
            assert!(destination.join(format!("{number:020}")).is_dir());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retention_deletes_relative_to_pinned_directory_if_path_is_replaced() {
        let root = root("retention-pinned-directory");
        let destination = root.join("destination");
        let original_volume = root.join("original-volume");
        fs::create_dir_all(&destination).unwrap();
        for number in 1..=3 {
            let version_root = destination.join(format!("{number:020}"));
            fs::create_dir(&version_root).unwrap();
            let payload = format!("backup version {number}").into_bytes();
            fs::write(version_root.join("payload.txt"), &payload).unwrap();
            let manifest = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                files: vec![BackupManifestFile {
                    path: "payload.txt".into(),
                    size: payload.len() as u64,
                    sha256: format!("{:x}", Sha256::digest(&payload)),
                }],
            };
            fs::write(
                version_root.join(MANIFEST_NAME),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
        }

        let mut replaced = false;
        let removed = apply_retention_with_mount_check(&destination, 1, None, || {
            if !replaced {
                // Simulate the mountpoint being replaced after the pathname check but before
                // unlinkat. The open directory descriptor must keep deletion on the old tree.
                fs::rename(&destination, &original_volume)?;
                fs::create_dir(&destination)?;
                fs::create_dir(destination.join("00000000000000000001"))?;
                fs::write(
                    destination.join("00000000000000000001/untouched"),
                    b"replacement volume",
                )?;
                replaced = true;
            }
            Ok(())
        })
        .unwrap();

        assert_eq!(removed, 2);
        assert!(!original_volume.join("00000000000000000001").exists());
        assert!(!original_volume.join("00000000000000000002").exists());
        assert!(original_volume.join("00000000000000000003").is_dir());
        assert_eq!(
            fs::read(destination.join("00000000000000000001/untouched")).unwrap(),
            b"replacement volume"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_hot_unplug_during_copy_never_publishes_or_deletes_by_mountpoint_path() {
        let root = root("hot-unplug-during-copy");
        let source = root.join("source/documents");
        let destination = root.join("mounts/usb1/homekhelper/documents");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&destination).unwrap();
        fs::write(source.join("payload.txt"), b"copy me").unwrap();
        fs::write(destination.join("preexisting.txt"), b"leave this intact").unwrap();
        let inspector = Arc::new(RemoveAfterMountChecks(AtomicUsize::new(0)));

        let result = run_removable_backup(
            root.join("source"),
            root.join("mounts"),
            inspector.clone(),
            plan(),
        );

        assert!(result.is_err());
        assert!(inspector.0.load(Ordering::Acquire) >= 2);
        assert_eq!(
            fs::read(destination.join("preexisting.txt")).unwrap(),
            b"leave this intact"
        );
        assert!(
            fs::read_dir(&destination)
                .unwrap()
                .filter_map(std::result::Result::ok)
                .all(|entry| !is_version(&entry.file_name().to_string_lossy()))
        );
        // The mount disappeared, so the provider deliberately leaves any partial staging tree
        // alone rather than deleting through a path that may now resolve to another filesystem.
        assert!(
            fs::read_dir(&destination)
                .unwrap()
                .filter_map(std::result::Result::ok)
                .any(|entry| entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".homekhelper-"))
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_backup_destination_writes_to_original_media_after_mountpoint_replacement() {
        let root = root("pinned-backup-destination");
        let mount = root.join("mounts/usb1");
        let replaced_media = root.join("removed-media");
        fs::create_dir_all(&mount).unwrap();
        let identity = test_mount_identity(&mount).unwrap();
        let pinned_mount = RetentionDirectory::open(&mount, Some(&identity)).unwrap();
        let pinned_destination = destination_directory_on_pinned_mount(
            &pinned_mount,
            "homekhelper/documents",
            &identity,
        )
        .unwrap();

        // Model unmounting the removable device and exposing a different directory at its old
        // mountpoint. Writes through the retained destination handle must stay on the old tree.
        fs::rename(&mount, &replaced_media).unwrap();
        fs::create_dir(&mount).unwrap();
        let staging = pinned_destination.path().join(".homekhelper-staging");
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("payload.txt"), b"pinned media").unwrap();

        assert_eq!(
            fs::read(replaced_media.join("homekhelper/documents/.homekhelper-staging/payload.txt"))
                .unwrap(),
            b"pinned media"
        );
        assert!(fs::read_dir(&mount).unwrap().next().is_none());
        drop(pinned_destination);
        drop(pinned_mount);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_rejects_replacement_mount_with_reused_device_number() {
        let root = root("replaced-mount-during-copy");
        let source = root.join("source/documents");
        let destination = root.join("mounts/usb1/homekhelper/documents");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&destination).unwrap();
        fs::write(source.join("payload.txt"), b"copy me").unwrap();
        fs::write(destination.join("preexisting.txt"), b"leave this intact").unwrap();
        let inspector = Arc::new(ReplaceWithSameDeviceNumber(AtomicUsize::new(0)));

        let error = run_removable_backup(
            root.join("source"),
            root.join("mounts"),
            inspector.clone(),
            plan(),
        )
        .unwrap_err();

        assert!(format!("{error:#}").contains("identity changed"));
        assert!(inspector.0.load(Ordering::Acquire) >= 2);
        assert_eq!(
            fs::read(destination.join("preexisting.txt")).unwrap(),
            b"leave this intact"
        );
        let entries = fs::read_dir(&destination)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>();
        assert!(
            entries
                .iter()
                .all(|entry| !is_version(&entry.file_name().to_string_lossy()))
        );
        assert!(entries.iter().any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".homekhelper-")
        }));
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn removable_backup_manifest_detects_changed_missing_and_unlisted_files() {
        let root = root("integrity");
        let source_root = root.join("source");
        let files_root = root.join("files");
        let mount_root = root.join("mounts");
        let source = source_root.join("documents/nested");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&files_root).unwrap();
        fs::write(source.join("notes.txt"), b"verified removable backup").unwrap();
        fs::create_dir_all(mount_root.join("usb1")).unwrap();
        let plugin = BackupRemovablePlugin::with_mount_inspector(
            source_root.clone(),
            mount_root.clone(),
            Arc::new(Mounted),
        )
        .with_files_root(files_root.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();
        let result = plugin
            .invoke("run", serde_json::json!({"id":"usb-documents"}))
            .await
            .unwrap();
        let version = result["version"].as_str().unwrap();
        let version_root = mount_root.join("usb1/homekhelper/documents").join(version);
        let manifest = verify_backup_version(&version_root).unwrap();
        assert_eq!(manifest.files.len(), 1);
        assert_eq!(manifest.files[0].path, "nested/notes.txt");
        assert_eq!(
            manifest.files[0].size,
            b"verified removable backup".len() as u64
        );
        let verified = plugin
            .invoke(
                "verify",
                serde_json::json!({"id":"usb-documents","version":version}),
            )
            .await
            .unwrap();
        assert_eq!(verified["files_verified"], 1);
        assert_eq!(
            verified["bytes_verified"],
            b"verified removable backup".len()
        );

        assert!(
            plugin
                .invoke("restore", serde_json::json!({}))
                .await
                .is_err()
        );
        let denied_restore = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"usb-documents",
                    "version":version,
                    "destination":"files/denied-restore",
                }),
                file_write_context(Some("file:/denied-restore/nested/notes.txt")),
            )
            .await;
        assert!(denied_restore.is_err());
        assert!(!files_root.join("denied-restore").exists());

        let denied_nested_directory = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"usb-documents",
                    "version":version,
                    "destination":"files/denied-restore-directory",
                }),
                file_write_context(Some("file:/denied-restore-directory/nested")),
            )
            .await;
        assert!(denied_nested_directory.is_err());
        assert!(!files_root.join("denied-restore-directory").exists());

        let restored = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"usb-documents",
                    "version":version,
                    "destination":"files/restored-documents",
                    "overwrite":false,
                }),
                file_write_context(None),
            )
            .await
            .unwrap();
        assert_eq!(restored["overwrite_policy"], "never");
        assert_eq!(restored["files_restored"], 1);
        assert_eq!(
            restored["bytes_restored"],
            b"verified removable backup".len()
        );
        assert_eq!(
            fs::read(files_root.join("restored-documents/nested/notes.txt")).unwrap(),
            b"verified removable backup"
        );
        assert!(
            plugin
                .invoke_with_context(
                    "restore",
                    serde_json::json!({
                        "id":"usb-documents",
                        "version":version,
                        "destination":"files/restored-documents",
                        "overwrite":false,
                    }),
                    file_write_context(None),
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke_with_context(
                    "restore",
                    serde_json::json!({
                        "id":"usb-documents",
                        "version":version,
                        "destination":"would-overwrite",
                        "overwrite":true,
                    }),
                    file_write_context(None),
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke_with_context(
                    "restore",
                    serde_json::json!({
                        "id":"usb-documents",
                        "version":version,
                        "destination":"files/../outside",
                    }),
                    file_write_context(None),
                )
                .await
                .is_err()
        );

        let backed_up_file = version_root.join("nested/notes.txt");
        fs::write(&backed_up_file, b"tampered").unwrap();
        assert!(verify_backup_version(&version_root).is_err());
        assert!(
            plugin
                .invoke(
                    "verify",
                    serde_json::json!({"id":"usb-documents","version":version}),
                )
                .await
                .is_err()
        );
        let tampered_restore_error = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"usb-documents",
                    "version":version,
                    "destination":"files/restore-tampered",
                }),
                file_write_context(None),
            )
            .await
            .unwrap_err();
        let tampered_restore_chain = format!("{tampered_restore_error:#}");
        assert!(
            tampered_restore_chain
                .contains("removable-media backup file size does not match its manifest"),
            "{tampered_restore_chain}"
        );
        assert!(!files_root.join("restore-tampered").exists());
        assert!(fs::read_dir(&files_root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("homekhelper-removable-restore")
        }));
        fs::write(&backed_up_file, b"verified removable backup").unwrap();
        fs::remove_file(&backed_up_file).unwrap();
        assert!(verify_backup_version(&version_root).is_err());
        fs::write(&backed_up_file, b"verified removable backup").unwrap();
        fs::write(version_root.join("unlisted.txt"), b"extra").unwrap();
        assert!(verify_backup_version(&version_root).is_err());

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn removable_restore_rejects_symlinked_managed_parent_and_traversal() {
        use std::os::unix::fs::symlink;

        let root = root("restore-path");
        let managed = root.join("managed");
        let outside = root.join("outside");
        fs::create_dir_all(&managed).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, managed.join("redirect")).unwrap();

        assert!(resolve_restore_target(&managed, None, "redirect/escape").is_err());
        assert!(resolve_restore_target(&managed, None, "../outside/escape").is_err());
        assert!(resolve_restore_target(&managed, None, "/tmp/escape").is_err());
        assert!(!outside.join("escape").exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn failed_removable_restore_stage_is_rolled_back_after_source_changes() {
        use std::os::unix::fs::symlink;

        let root = root("restore-rollback");
        let version_root = root.join("usb/version");
        let managed_root = root.join("managed");
        let payload = version_root.join("nested/notes.txt");
        fs::create_dir_all(payload.parent().unwrap()).unwrap();
        fs::create_dir_all(&managed_root).unwrap();
        fs::write(&payload, b"stable bytes").unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            files: vec![BackupManifestFile {
                path: "nested/notes.txt".into(),
                size: b"stable bytes".len() as u64,
                sha256: format!("{:x}", Sha256::digest(b"stable bytes")),
            }],
        };
        fs::write(
            version_root.join(MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let verified = verify_backup_version(&version_root).unwrap();

        fs::remove_file(&payload).unwrap();
        symlink(root.join("outside-file"), &payload).unwrap();
        let staging = managed_root.join(".restore.homekhelper-removable-restore-test.staging");
        let target = managed_root.join("restore");
        assert!(stage_restore_version(&version_root, &staging, &verified).is_err());
        assert!(!staging.exists());
        assert!(!target.exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn removable_restore_refuses_special_files_in_a_version() {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};

        let root = root("restore-special");
        let version_root = root.join("usb/version");
        fs::create_dir_all(&version_root).unwrap();
        let fifo = version_root.join("pipe");
        let fifo_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo_path` is a live, NUL-terminated absolute path for this call. The FIFO is
        // created only inside this test's temporary directory and is never opened.
        assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            files: Vec::new(),
        };
        fs::write(
            version_root.join(MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        assert!(verify_backup_version(&version_root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn plans_are_persistent_and_mount_paths_are_hidden() {
        let root = root("state");
        fs::create_dir_all(root.join("source/documents")).unwrap();
        fs::create_dir_all(root.join("mounts/usb1")).unwrap();
        let plugin = BackupRemovablePlugin::with_mount_inspector(
            root.join("source"),
            root.join("mounts"),
            Arc::new(Mounted),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();
        let listed = plugin
            .invoke_with_context(
                "list",
                serde_json::json!({}),
                storage_view_context(Some("usb1")),
            )
            .await
            .unwrap();
        assert_eq!(listed[0]["mount_id"], "usb1");
        assert!(listed[0].get("mount_path").is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn removable_backup_listing_tracks_hotplug_without_dropping_plans() {
        let root = root("hotplug-listing");
        fs::create_dir_all(root.join("source/documents")).unwrap();
        fs::create_dir_all(root.join("mounts/usb1")).unwrap();
        let inspector = Arc::new(HotplugMountInspector(AtomicBool::new(true)));
        let plugin = BackupRemovablePlugin::with_mount_inspector(
            root.join("source"),
            root.join("mounts"),
            inspector.clone(),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();

        let online = plugin
            .invoke_with_context(
                "list",
                serde_json::json!({}),
                storage_view_context(Some("usb1")),
            )
            .await
            .unwrap();
        assert_eq!(online[0]["mount_available"], true);
        assert_eq!(online[0]["id"], "usb-documents");

        inspector.0.store(false, Ordering::Release);
        let unplugged = plugin
            .invoke_with_context(
                "list",
                serde_json::json!({}),
                storage_view_context(Some("usb1")),
            )
            .await
            .unwrap();
        assert_eq!(unplugged[0]["mount_available"], false);
        assert_eq!(unplugged[0]["id"], "usb-documents");
        assert!(!unplugged.to_string().contains("/mounts/usb1"));

        inspector.0.store(true, Ordering::Release);
        let reconnected = plugin
            .invoke_with_context(
                "list",
                serde_json::json!({}),
                storage_view_context(Some("usb1")),
            )
            .await
            .unwrap();
        assert_eq!(reconnected[0]["mount_available"], true);
        assert_eq!(reconnected[0]["id"], "usb-documents");
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn removable_version_operations_refuse_a_disconnected_mount() {
        let root = root("hotplug-operations-offline");
        fs::create_dir_all(root.join("source/documents")).unwrap();
        fs::create_dir_all(root.join("mounts/usb1/homekhelper/documents")).unwrap();
        let plugin = BackupRemovablePlugin::with_mount_inspector(
            root.join("source"),
            root.join("mounts"),
            Arc::new(HotplugMountInspector(AtomicBool::new(false))),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();

        for (operation, input) in [
            ("list_versions", serde_json::json!({"id":"usb-documents"})),
            (
                "verify",
                serde_json::json!({"id":"usb-documents","version":"00000000000000000001"}),
            ),
        ] {
            let error = plugin.invoke(operation, input).await.unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("not an active removable filesystem mount"),
                "{operation} returned an unclear offline error: {error:#}"
            );
        }
        assert!(
            fs::read_dir(root.join("mounts/usb1/homekhelper/documents"))
                .unwrap()
                .next()
                .is_none()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn removable_version_readers_refuse_a_mount_replaced_during_inspection() {
        for operation in ["list_versions", "verify"] {
            let root = root(&format!("version-reader-mount-swap-{operation}"));
            let source_root = root.join("source");
            let mount_root = root.join("mounts");
            let plan = plan();
            let version_root = mount_root
                .join(&plan.mount_id)
                .join(&plan.destination)
                .join("00000000000000000001");
            fs::create_dir_all(&source_root).unwrap();
            fs::create_dir_all(&version_root).unwrap();
            fs::write(version_root.join("payload.txt"), b"version payload").unwrap();
            let manifest = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                files: vec![BackupManifestFile {
                    path: "payload.txt".into(),
                    size: b"version payload".len() as u64,
                    sha256: format!("{:x}", Sha256::digest(b"version payload")),
                }],
            };
            fs::write(
                version_root.join(MANIFEST_NAME),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
            let plugin = BackupRemovablePlugin::with_mount_inspector(
                source_root,
                mount_root,
                Arc::new(ReplaceWithSameDeviceNumber(AtomicUsize::new(0))),
            );
            plugin
                .init(PluginContext {
                    events: EventBus::default(),
                    state: StateStore::open(":memory:").unwrap(),
                })
                .await
                .unwrap();
            plugin
                .invoke("upsert", serde_json::to_value(plan).unwrap())
                .await
                .unwrap();

            let input = if operation == "list_versions" {
                serde_json::json!({"id":"usb-documents"})
            } else {
                serde_json::json!({
                    "id":"usb-documents",
                    "version":"00000000000000000001"
                })
            };
            let error = plugin.invoke(operation, input).await.unwrap_err();

            assert!(
                format!("{error:#}").contains("identity changed")
                    || format!("{error:#}").contains("replaced mount"),
                "{operation} did not report a replaced removable mount: {error:#}"
            );
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[tokio::test]
    async fn restore_refuses_replacement_media_after_acl_preflight() {
        let root = root("restore-replaced-media");
        let data_root = root.join("managed");
        let mount_root = root.join("mounts");
        let destination = mount_root.join("usb1/homekhelper/documents");
        let version_root = destination.join("00000000000000000001");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&version_root).unwrap();
        fs::write(
            version_root.join("payload.txt"),
            b"verified restore payload",
        )
        .unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            files: vec![BackupManifestFile {
                path: "payload.txt".into(),
                size: b"verified restore payload".len() as u64,
                sha256: format!("{:x}", Sha256::digest(b"verified restore payload")),
            }],
        };
        fs::write(
            version_root.join(MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let plugin = BackupRemovablePlugin::with_mount_inspector(
            data_root.clone(),
            mount_root,
            Arc::new(ReplaceWithSameDeviceNumber(AtomicUsize::new(0))),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();

        let error = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"usb-documents",
                    "version":"00000000000000000001",
                    "destination":"restored-copy",
                    "overwrite":false
                }),
                file_write_context(None),
            )
            .await
            .unwrap_err();

        assert!(format!("{error:#}").contains("mount identity changed"));
        assert!(!data_root.join("restored-copy").exists());
        assert!(fs::read_dir(&data_root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("homekhelper-removable-restore")
        }));
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn restore_rechecks_acl_after_staging_and_cleans_up_on_revocation() {
        let root = root("restore-acl-revoked");
        let data_root = root.join("managed");
        let mount_root = root.join("mounts");
        let version_root = mount_root.join("usb1/homekhelper/documents/00000000000000000001");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&version_root).unwrap();
        let content = b"verified restore payload";
        fs::write(version_root.join("payload.txt"), content).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            files: vec![BackupManifestFile {
                path: "payload.txt".into(),
                size: content.len() as u64,
                sha256: format!("{:x}", Sha256::digest(content)),
            }],
        };
        fs::write(
            version_root.join(MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let plugin = BackupRemovablePlugin::with_mount_inspector(
            data_root.clone(),
            mount_root,
            Arc::new(Mounted),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();

        let policy = Arc::new(RevokingFileWritePolicy {
            // Simulate the invocation's original ACL preflight having consumed two policy
            // evaluations. The cached grants below must not survive the post-stage revalidation.
            calls: AtomicUsize::new(2),
            allowed_calls: 2,
        });
        let authorized = restore_acl_resources("restored-copy", &manifest.files).unwrap();
        let context = InvocationContext::new(Subject::bootstrap_admin(), policy.clone())
            .with_authorized_decisions(authorized.into_iter().map(|resource| {
                homekhelper_plugin_api::InvocationAuthorizationDecision {
                    resource,
                    action: "file.write".into(),
                    allowed: true,
                }
            }))
            .unwrap();
        let error = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"usb-documents",
                    "version":"00000000000000000001",
                    "destination":"restored-copy",
                    "overwrite":false
                }),
                context,
            )
            .await
            .unwrap_err();

        assert!(format!("{error:#}").contains("authorization was revoked"));
        assert_eq!(policy.calls.load(Ordering::SeqCst), 3);
        assert!(!data_root.join("restored-copy").exists());
        assert!(fs::read_dir(&data_root).unwrap().next().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn restore_refuses_mount_replacement_after_staging_and_cleans_up() {
        let root = root("restore-replaced-after-stage");
        let data_root = root.join("managed");
        let mount_root = root.join("mounts");
        let version_root = mount_root.join("usb1/homekhelper/documents/00000000000000000001");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&version_root).unwrap();
        let content = b"verified restore payload";
        fs::write(version_root.join("payload.txt"), content).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            files: vec![BackupManifestFile {
                path: "payload.txt".into(),
                size: content.len() as u64,
                sha256: format!("{:x}", Sha256::digest(content)),
            }],
        };
        fs::write(
            version_root.join(MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let plugin = BackupRemovablePlugin::with_mount_inspector(
            data_root.clone(),
            mount_root,
            Arc::new(ReplaceAfterRestoreStaging(AtomicUsize::new(0))),
        );
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        plugin
            .invoke("upsert", serde_json::to_value(plan()).unwrap())
            .await
            .unwrap();

        let error = plugin
            .invoke_with_context(
                "restore",
                serde_json::json!({
                    "id":"usb-documents",
                    "version":"00000000000000000001",
                    "destination":"restored-copy",
                    "overwrite":false
                }),
                file_write_context(None),
            )
            .await
            .unwrap_err();

        assert!(format!("{error:#}").contains("mount identity changed"));
        assert!(!data_root.join("restored-copy").exists());
        assert!(fs::read_dir(&data_root).unwrap().next().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_restore_publish_removes_staging_without_replacing_destination() {
        let root = root("restore-publish-collision");
        let data_root = root.join("managed");
        let version_root = root.join("version");
        fs::create_dir_all(&data_root).unwrap();
        fs::create_dir_all(&version_root).unwrap();
        let content = b"verified restore payload";
        fs::write(version_root.join("payload.txt"), content).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            files: vec![BackupManifestFile {
                path: "payload.txt".into(),
                size: content.len() as u64,
                sha256: format!("{:x}", Sha256::digest(content)),
            }],
        };
        fs::write(
            version_root.join(MANIFEST_NAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let resources = vec![
            "file:/restored-copy".to_owned(),
            "file:/restored-copy/payload.txt".to_owned(),
        ];
        let prepared =
            prepare_restore_version(&version_root, &data_root, None, "restored-copy", &resources)
                .unwrap();
        let staging = prepared.staging_guard.staging.clone();
        let target = data_root.join("restored-copy");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("preserve.txt"), b"keep existing content").unwrap();

        let error = publish_prepared_restore(prepared).unwrap_err();

        assert!(format!("{error:#}").contains("without replacing existing data"));
        assert!(!staging.exists());
        assert_eq!(
            fs::read(target.join("preserve.txt")).unwrap(),
            b"keep existing content"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn app_volume_lease_is_released_only_after_removable_version_publish() {
        let root = root("volume-source");
        let snapshot = root
            .join(".homekhelper-backup-snapshots")
            .join("123e4567-e89b-42d3-a456-426614174000");
        let publication_root = root.join("mounts/usb1/homekhelper/documents");
        fs::create_dir_all(&snapshot).unwrap();
        fs::write(snapshot.join("config.db"), b"snapshot config").unwrap();
        fs::create_dir_all(root.join("mounts/usb1")).unwrap();
        let manager = Arc::new(AppVolumeSnapshotFixture {
            path: snapshot.clone(),
            publication_root,
            releases: AtomicUsize::new(0),
            published_at_release: AtomicBool::new(false),
        });
        let plugin = BackupRemovablePlugin::with_mount_inspector(
            root.join("source"),
            root.join("mounts"),
            Arc::new(Mounted),
        )
        .with_snapshot_manager(manager.clone());
        plugin
            .init(PluginContext {
                events: EventBus::default(),
                state: StateStore::open(":memory:").unwrap(),
            })
            .await
            .unwrap();
        let mut app_volume_plan = plan();
        app_volume_plan.source = "volumes/default/media/config".into();
        plugin
            .invoke("upsert", serde_json::to_value(app_volume_plan).unwrap())
            .await
            .unwrap();

        let result = plugin
            .invoke("run", serde_json::json!({"id":"usb-documents"}))
            .await
            .unwrap();

        assert!(result["version"].as_str().is_some());
        assert_eq!(manager.releases.load(Ordering::Acquire), 1);
        assert!(manager.published_at_release.load(Ordering::Acquire));
        assert!(!snapshot.exists());
        fs::remove_dir_all(root).unwrap();
    }
}
