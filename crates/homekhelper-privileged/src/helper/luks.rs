//! Luks.

use super::*;

pub(crate) fn verify_luks_device_identity(device: &Path, expected: &str) -> Result<()> {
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

pub(crate) fn ensure_luks_device_has_no_holders(device: &Path) -> Result<()> {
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

pub(crate) fn write_luks_key(child: &mut std::process::Child, key: &[u8]) -> Result<()> {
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
pub(crate) fn test_luks_key(device: &Path, identity: &str, key: &[u8]) -> Result<bool> {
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
pub(crate) fn test_luks_key_slot(
    device: &Path,
    identity: &str,
    key: &[u8],
    slot: u8,
) -> Result<bool> {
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
pub(crate) fn classify_luks_keyslot_test(status: Option<i32>, stderr: &[u8]) -> Result<bool> {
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
pub(crate) fn luks2_keyslot_ids(device: &Path, identity: &str) -> Result<Vec<u8>> {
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
pub(crate) fn add_luks_key(
    device: &Path,
    identity: &str,
    old_key: &[u8],
    new_key: &[u8],
) -> Result<()> {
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
pub(crate) fn remove_luks_key(device: &Path, identity: &str, key: &[u8]) -> Result<()> {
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
pub(crate) fn remove_luks_key_slot(
    device: &Path,
    identity: &str,
    key: &[u8],
    slot: u8,
) -> Result<()> {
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
pub(crate) fn test_luks_key_in_slots(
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
pub(crate) fn remove_luks_recovery_key_slots(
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
pub(crate) fn recovery_keyslot_matches(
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
pub(crate) fn ensure_recovery_keyslot_sets_safe(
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
pub(crate) fn rotate_luks_recovery_key_slots(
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
pub(crate) fn linux_secret_pipe(secret: &[u8]) -> Result<std::os::fd::OwnedFd> {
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

pub(crate) fn luks_mapper_status(device: &Path, identity: &str, mapper: &str) -> Result<bool> {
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
pub(crate) fn verify_luks_filesystem_matches_mount(
    command: &LuksOpenAndMountCommand,
) -> Result<()> {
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

pub(crate) fn storage_mounts_present(value: &serde_json::Value) -> Result<bool> {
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
