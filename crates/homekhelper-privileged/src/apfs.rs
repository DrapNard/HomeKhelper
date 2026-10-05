//! Dedicated APFS workload volumes. Only a root-owned registry can enroll an APFS container;
//! only volumes whose UUID, parent container, name, and empty role set match our ledger can be
//! mounted, unmounted, or deleted. System/Data/Recovery volumes are never eligible.

use crate::{ApfsVolumeCommand, ManagedApfsVolume};
use anyhow::{Result, bail};
use serde_json::Value;
use uuid::Uuid;

/// Verify a ledger entry against the live APFS inventory before any mutation.
pub fn verify_managed_volume<'a>(
    inventory: &'a Value,
    managed: &ManagedApfsVolume,
) -> Result<&'a Value> {
    let containers = inventory["Containers"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("APFS inventory has no containers"))?;
    let mut found = None;
    for container in containers {
        if container["APFSContainerUUID"]
            .as_str()
            .and_then(|value| Uuid::parse_str(value).ok())
            != Some(managed.container_uuid)
        {
            continue;
        }
        let volumes = container["Volumes"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("APFS inventory has no volume list"))?;
        for volume in volumes {
            if volume["APFSVolumeUUID"]
                .as_str()
                .and_then(|value| Uuid::parse_str(value).ok())
                != Some(managed.volume_uuid)
            {
                continue;
            }
            if found.is_some() {
                bail!("APFS inventory contains duplicate volume identities")
            }
            if volume["Name"].as_str() != Some(format!("hkh-{}", managed.id).as_str())
                || !volume["Roles"].as_array().is_some_and(Vec::is_empty)
            {
                bail!("APFS workload volume name or roles changed; mutation refused")
            }
            if let Some(path) = volume["MountPoint"].as_str()
                && std::path::Path::new(path) != managed.mount_path
            {
                bail!("APFS workload is mounted outside its managed mount point")
            }
            found = Some(volume);
        }
    }
    found.ok_or_else(|| {
        anyhow::anyhow!("managed APFS volume is absent from its registered container")
    })
}

/// `diskutil info -plist` uses an explicit empty mount-point string for an unmounted volume.
/// Some macOS versions omit a `Mounted` boolean entirely. Absence of the mount-point field is
/// an error rather than evidence that deletion would be safe.
pub fn verified_mount_point(info: &Value, uuid: Uuid) -> Result<Value> {
    if info["VolumeUUID"]
        .as_str()
        .and_then(|value| Uuid::parse_str(value).ok())
        != Some(uuid)
    {
        bail!("APFS volume information returned a different identity")
    }
    let point = info["MountPoint"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("APFS mount state is unavailable"))?;
    if let Some(mounted) = info["Mounted"].as_bool()
        && mounted == point.is_empty()
    {
        bail!("APFS mount information is inconsistent")
    }
    if point.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(Value::String(point.into()))
    }
}

#[cfg(not(target_os = "macos"))]
pub fn manage(_: &ApfsVolumeCommand) -> Result<ManagedApfsVolume> {
    bail!("managed APFS volumes require macOS")
}

#[cfg(target_os = "macos")]
pub use macos::manage;

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use anyhow::Context;
    use std::{
        fs,
        io::{Read, Write},
        os::fd::AsRawFd,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::{Path, PathBuf},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    const ROOT: &str = "/Library/Application Support/HomeKhelper";
    const MAX_BYTES: u64 = 1024 * 1024;

    fn secure_file(path: &Path) -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            bail!("APFS registry must be a root-owned non-writable regular file")
        }
        Ok(())
    }

    fn secure_directory(path: &Path) -> Result<()> {
        for ancestor in path.ancestors() {
            let metadata = fs::symlink_metadata(ancestor)?;
            if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                bail!("APFS registry directory is not securely root-owned")
            }
        }
        Ok(())
    }

    fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
        secure_file(path)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_BYTES {
            bail!("APFS registry exceeds one MiB")
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn command(program: &str, arguments: &[String], input: Option<Vec<u8>>) -> Result<Vec<u8>> {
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
        let stdout = child.stdout.take().expect("piped output");
        let reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stdout.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
            std::io::Result::Ok(bytes)
        });
        if let Some(input) = input {
            let mut stdin = child.stdin.take().expect("piped input");
            std::thread::spawn(move || stdin.write_all(&input));
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                bail!("APFS command timed out; inspect live inventory before retrying")
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let bytes = reader
            .join()
            .map_err(|_| anyhow::anyhow!("APFS reader failed"))??;
        if !status.success() {
            bail!("APFS command failed")
        }
        if bytes.len() as u64 > MAX_BYTES {
            bail!("APFS command output exceeds one MiB")
        }
        Ok(bytes)
    }

    fn diskutil(arguments: &[String]) -> Result<()> {
        command("/usr/sbin/diskutil", arguments, None)?;
        Ok(())
    }

    fn inventory() -> Result<Value> {
        let plist = command(
            "/usr/sbin/diskutil",
            &["apfs".into(), "list".into(), "-plist".into()],
            None,
        )?;
        let bytes = command(
            "/usr/bin/plutil",
            &[
                "-convert".into(),
                "json".into(),
                "-o".into(),
                "-".into(),
                "-".into(),
            ],
            Some(plist),
        )?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn inventory_for(uuid: Uuid) -> Result<Value> {
        let mut live = inventory()?;
        let plist = command(
            "/usr/sbin/diskutil",
            &["info".into(), "-plist".into(), uuid.to_string()],
            None,
        )?;
        let bytes = command(
            "/usr/bin/plutil",
            &[
                "-convert".into(),
                "json".into(),
                "-o".into(),
                "-".into(),
                "-".into(),
            ],
            Some(plist),
        )?;
        let info: Value = serde_json::from_slice(&bytes)?;
        let mount_point = verified_mount_point(&info, uuid)?;
        for container in live["Containers"]
            .as_array_mut()
            .context("APFS container list is missing")?
        {
            for volume in container["Volumes"]
                .as_array_mut()
                .context("APFS volume list is missing")?
            {
                if volume["APFSVolumeUUID"]
                    .as_str()
                    .and_then(|value| Uuid::parse_str(value).ok())
                    == Some(uuid)
                {
                    volume["MountPoint"] = mount_point.clone();
                }
            }
        }
        Ok(live)
    }

    fn save_ledger(path: &Path, volumes: &[ManagedApfsVolume]) -> Result<()> {
        let parent = path.parent().expect("fixed ledger parent");
        let temporary = parent.join(format!(".apfs-ledger-{}", Uuid::new_v4()));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&serde_json::to_vec(volumes)?)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    }

    fn service_identity() -> Result<(libc::uid_t, libc::gid_t)> {
        // SAFETY: passwd is initialized to zero, the caller-owned buffer remains alive while
        // getpwnam_r fills it, and the returned fields are copied before the buffer is dropped.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut buffer = vec![0u8; 16 * 1024];
        let mut result = std::ptr::null_mut();
        // SAFETY: the constant account name is NUL terminated; all writable pointers refer to
        // allocated storage of the declared size and do not outlive this call.
        let code = unsafe {
            libc::getpwnam_r(
                c"homekhelper".as_ptr(),
                &mut entry,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if code != 0 || result.is_null() || entry.pw_uid == 0 {
            bail!("dedicated homekhelper service account is unavailable")
        }
        Ok((entry.pw_uid, entry.pw_gid))
    }

    fn grant_service_access(path: &Path) -> Result<()> {
        let (uid, gid) = service_identity()?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        // SAFETY: this descriptor is an opened non-symlink directory of the verified dedicated
        // mounted volume; UID/GID come exclusively from the fixed local service account.
        if unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: the same owned directory descriptor remains valid, and 0700 grants access
        // only to the service account. The root-owned mountpoint parent is never changed.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o700) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    pub fn manage(command_request: &ApfsVolumeCommand) -> Result<ManagedApfsVolume> {
        command_request.validate()?;
        let root = Path::new(ROOT);
        secure_directory(root)?;
        let lock_path = root.join("apfs-volumes.lock");
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)?;
        secure_file(&lock_path)?;
        // SAFETY: the descriptor is owned by `lock`, remains open for this whole request,
        // and flock receives only documented constant flags. Dropping it releases the lock.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            bail!("another managed APFS operation is in progress")
        }
        let containers: Vec<Uuid> = read_json(&root.join("apfs-containers.json"))
            .context("read administrator-enrolled APFS containers")?;
        if containers.len() > 64 || containers.iter().any(Uuid::is_nil) {
            bail!("APFS container registry is invalid")
        }
        let ledger_path = root.join("apfs-volumes.json");
        let mut ledger: Vec<ManagedApfsVolume> = match fs::symlink_metadata(&ledger_path) {
            Ok(_) => read_json(&ledger_path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        if ledger.len() > 256 {
            bail!("APFS managed volume registry limit reached")
        }
        let id = command_request.id();
        if let ApfsVolumeCommand::Create {
            container,
            quota_bytes,
            reserve_bytes,
            ..
        } = command_request
        {
            if ledger.len() >= 256 {
                bail!("APFS managed volume registry limit reached")
            }
            if !containers.contains(container) {
                bail!("APFS container was not enrolled by an administrator")
            }
            if ledger.iter().any(|volume| volume.id == id) {
                bail!("APFS workload volume already exists")
            }
            let live = inventory()?;
            let container_entry = live["Containers"]
                .as_array()
                .and_then(|list| {
                    list.iter().find(|entry| {
                        entry["APFSContainerUUID"]
                            .as_str()
                            .and_then(|value| Uuid::parse_str(value).ok())
                            == Some(*container)
                    })
                })
                .context("enrolled APFS container is absent")?;
            let device = container_entry["ContainerReference"]
                .as_str()
                .context("APFS container reference is missing")?;
            let capacity = container_entry["CapacityCeiling"]
                .as_u64()
                .context("APFS container capacity is missing")?;
            let free = container_entry["CapacityFree"]
                .as_u64()
                .context("APFS container free space is missing")?;
            if *quota_bytes > capacity || *reserve_bytes > free {
                bail!("APFS quota or reservation exceeds live container capacity")
            }
            if !device.strip_prefix("disk").is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
            }) {
                bail!("APFS container reference is invalid")
            }
            let name = format!("hkh-{id}");
            if live["Containers"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|entry| entry["Volumes"].as_array().into_iter().flatten())
                .any(|volume| volume["Name"].as_str() == Some(name.as_str()))
            {
                bail!("APFS workload volume name already exists; inspect the root-owned registry")
            }
            diskutil(&[
                "apfs".into(),
                "addVolume".into(),
                device.into(),
                "APFS".into(),
                name.clone(),
                "-nomount".into(),
                "-quota".into(),
                format!("{quota_bytes}B"),
                "-reserve".into(),
                format!("{reserve_bytes}B"),
            ])?;
            let live = inventory()?;
            let volume_uuid = live["Containers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|entry| {
                    entry["APFSContainerUUID"]
                        .as_str()
                        .and_then(|value| Uuid::parse_str(value).ok())
                        == Some(*container)
                })
                .flat_map(|entry| entry["Volumes"].as_array().into_iter().flatten())
                .filter(|volume| volume["Name"].as_str() == Some(name.as_str()))
                .map(|volume| {
                    volume["APFSVolumeUUID"]
                        .as_str()
                        .and_then(|value| Uuid::parse_str(value).ok())
                })
                .collect::<Vec<_>>();
            if volume_uuid.len() != 1 {
                bail!("APFS creation identity is ambiguous; inspect live inventory")
            }
            let volume = ManagedApfsVolume {
                id,
                volume_uuid: volume_uuid[0].context("APFS volume UUID is missing")?,
                container_uuid: *container,
                mount_path: PathBuf::from(ROOT).join("apfs").join(id.to_string()),
                quota_bytes: *quota_bytes,
                reserve_bytes: *reserve_bytes,
            };
            verify_managed_volume(&inventory_for(volume.volume_uuid)?, &volume)?;
            ledger.push(volume.clone());
            save_ledger(&ledger_path, &ledger)?;
            return Ok(volume);
        }
        let volume = ledger
            .iter()
            .find(|volume| volume.id == id)
            .cloned()
            .context("APFS workload is not recorded in the root-owned registry")?;
        if volume.mount_path != root.join("apfs").join(id.to_string())
            || ledger.iter().filter(|volume| volume.id == id).count() != 1
        {
            bail!("APFS ledger identity or mount point is invalid")
        }
        if !containers.contains(&volume.container_uuid) {
            bail!("APFS container enrollment was revoked")
        }
        let live = inventory_for(volume.volume_uuid)?;
        let entry = verify_managed_volume(&live, &volume)?;
        let device = entry["DeviceIdentifier"]
            .as_str()
            .context("APFS volume device is missing")?;
        let valid_device = device
            .strip_prefix("disk")
            .and_then(|suffix| suffix.split_once('s'))
            .is_some_and(|(disk, slice)| {
                !disk.is_empty()
                    && !slice.is_empty()
                    && disk.bytes().all(|byte| byte.is_ascii_digit())
                    && slice.bytes().all(|byte| byte.is_ascii_digit())
            });
        if !valid_device {
            bail!("APFS volume device reference is invalid")
        }
        match command_request {
            ApfsVolumeCommand::Mount { .. } => {
                service_identity()?;
                if entry["MountPoint"].as_str().is_some() {
                    diskutil(&["enableOwnership".into(), device.into()])?;
                    grant_service_access(&volume.mount_path)?;
                    return Ok(volume);
                }
                let parent = root.join("apfs");
                if !parent.exists() {
                    fs::create_dir(&parent)?;
                }
                secure_directory(&parent)?;
                if !volume.mount_path.exists() {
                    fs::create_dir(&volume.mount_path)?;
                }
                secure_directory(&volume.mount_path)?;
                diskutil(&[
                    "mount".into(),
                    "-mountPoint".into(),
                    volume.mount_path.to_string_lossy().into(),
                    device.into(),
                ])?;
                let after = inventory_for(volume.volume_uuid)?;
                if verify_managed_volume(&after, &volume)?["MountPoint"].as_str()
                    != volume.mount_path.to_str()
                {
                    bail!("APFS mount verification failed")
                }
                diskutil(&["enableOwnership".into(), device.into()])?;
                grant_service_access(&volume.mount_path)?;
            }
            ApfsVolumeCommand::Unmount { .. } => {
                if entry["MountPoint"].as_str().is_none() {
                    return Ok(volume);
                }
                diskutil(&["unmount".into(), device.into()])?;
                if verify_managed_volume(&inventory_for(volume.volume_uuid)?, &volume)?["MountPoint"]
                    .as_str()
                    .is_some()
                {
                    bail!("APFS unmount verification failed")
                }
            }
            ApfsVolumeCommand::Delete { .. } => {
                if entry["MountPoint"].as_str().is_some() {
                    bail!("unmount the managed APFS volume before deletion")
                }
                diskutil(&[
                    "apfs".into(),
                    "deleteVolume".into(),
                    volume.volume_uuid.to_string(),
                ])?;
                ledger.retain(|entry| entry.id != id);
                save_ledger(&ledger_path, &ledger)?;
            }
            ApfsVolumeCommand::Create { .. } => unreachable!("creation handled above"),
        }
        Ok(volume)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn volume() -> ManagedApfsVolume {
        ManagedApfsVolume {
            id: Uuid::new_v4(),
            volume_uuid: Uuid::new_v4(),
            container_uuid: Uuid::new_v4(),
            mount_path: "/Library/Application Support/HomeKhelper/apfs/test".into(),
            quota_bytes: 1024 * 1024,
            reserve_bytes: 0,
        }
    }
    fn inventory(volume: &ManagedApfsVolume) -> Value {
        json!({"Containers":[{"APFSContainerUUID":volume.container_uuid,"Volumes":[{
            "APFSVolumeUUID":volume.volume_uuid,"Name":format!("hkh-{}",volume.id),"Roles":[]
        }]}]})
    }
    #[test]
    fn refuses_system_roles_changed_names_and_foreign_mounts() {
        let managed = volume();
        let mut live = inventory(&managed);
        assert!(verify_managed_volume(&live, &managed).is_ok());
        for role in ["System", "Data", "Recovery", "Preboot", "VM"] {
            live["Containers"][0]["Volumes"][0]["Roles"] = json!([role]);
            assert!(verify_managed_volume(&live, &managed).is_err());
        }
        live["Containers"][0]["Volumes"][0]["Roles"] = json!([]);
        live["Containers"][0]["Volumes"][0]["MountPoint"] = json!("/");
        assert!(verify_managed_volume(&live, &managed).is_err());
        live = inventory(&managed);
        live["Containers"][0]["Volumes"][0]["Name"] = json!("Macintosh HD");
        assert!(verify_managed_volume(&live, &managed).is_err());
    }
    #[test]
    fn refuses_foreign_container_and_duplicate_volume_uuid() {
        let managed = volume();
        let mut live = inventory(&managed);
        live["Containers"][0]["APFSContainerUUID"] = json!(Uuid::new_v4());
        assert!(verify_managed_volume(&live, &managed).is_err());
        live = inventory(&managed);
        let duplicate = live["Containers"][0]["Volumes"][0].clone();
        live["Containers"][0]["Volumes"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        assert!(verify_managed_volume(&live, &managed).is_err());
    }
    #[test]
    fn enforces_quota_and_destructive_confirmation() {
        let id = Uuid::new_v4();
        assert!(
            ApfsVolumeCommand::Create {
                id,
                container: Uuid::new_v4(),
                quota_bytes: 1024 * 1024,
                reserve_bytes: 0
            }
            .validate()
            .is_ok()
        );
        assert!(
            ApfsVolumeCommand::Create {
                id,
                container: Uuid::new_v4(),
                quota_bytes: 1024 * 1024,
                reserve_bytes: 1024 * 1024 + 1
            }
            .validate()
            .is_err()
        );
        assert!(
            ApfsVolumeCommand::Delete {
                id,
                confirmation: "delete".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            ApfsVolumeCommand::Delete {
                id,
                confirmation: format!("delete-apfs:{id}")
            }
            .validate()
            .is_ok()
        );
    }
    #[test]
    fn mount_state_requires_explicit_identity_and_path() {
        let uuid = Uuid::new_v4();
        assert_eq!(
            verified_mount_point(&json!({"VolumeUUID":uuid,"MountPoint":""}), uuid).unwrap(),
            Value::Null
        );
        assert_eq!(
            verified_mount_point(&json!({"VolumeUUID":uuid,"MountPoint":"/managed"}), uuid)
                .unwrap(),
            json!("/managed")
        );
        assert!(verified_mount_point(&json!({"VolumeUUID":uuid}), uuid).is_err());
        assert!(
            verified_mount_point(
                &json!({"VolumeUUID":uuid,"MountPoint":"","Mounted":true}),
                uuid
            )
            .is_err()
        );
        assert!(
            verified_mount_point(&json!({"VolumeUUID":Uuid::new_v4(),"MountPoint":""}), uuid)
                .is_err()
        );
    }
}
