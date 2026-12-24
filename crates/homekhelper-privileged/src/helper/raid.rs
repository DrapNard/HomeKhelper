//! Raid.

use super::*;

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MdRaidDeviceFacts {
    pub(crate) device_type: String,
    pub(crate) read_only: bool,
    pub(crate) has_children: bool,
    pub(crate) has_mounts: bool,
    pub(crate) filesystem: Option<String>,
    pub(crate) partition_table: Option<String>,
    pub(crate) has_holders: bool,
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_md_raid_member_facts(facts: &MdRaidDeviceFacts) -> Result<()> {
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
pub(crate) fn validate_md_raid_assembly_member_facts(facts: &MdRaidDeviceFacts) -> Result<()> {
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
pub(crate) fn live_md_raid_device_facts(device: &Path) -> Result<MdRaidDeviceFacts> {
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
pub(crate) fn inspect_md_raid_member(device: &Path) -> Result<MdRaidMemberIdentity> {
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
pub(crate) fn validate_md_raid_target_inactive(
    device_node_exists: bool,
    sysfs_array_exists: bool,
) -> Result<()> {
    if device_node_exists || sysfs_array_exists {
        bail!("RAID array target is already active or already allocated")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn assemble_linux_md_raid(command: &MdRaidAssembleCommand) -> Result<()> {
    with_md_raid_lock(|| assemble_linux_md_raid_locked(command))
}

#[cfg(target_os = "linux")]
pub(crate) fn assemble_linux_md_raid_locked(command: &MdRaidAssembleCommand) -> Result<()> {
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
pub(crate) fn with_md_raid_lock<T>(operation: impl FnOnce() -> Result<T>) -> Result<T> {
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
pub(crate) fn create_linux_md_raid(command: &MdRaidCreateCommand) -> Result<()> {
    with_md_raid_lock(|| create_linux_md_raid_locked(command))
}

#[cfg(target_os = "linux")]
pub(crate) fn create_linux_md_raid_locked(command: &MdRaidCreateCommand) -> Result<()> {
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
pub(crate) fn block_device_has_holders(device_number: u64) -> Result<bool> {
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
pub(crate) fn ensure_storage_device_is_unmounted(device: &Path) -> Result<()> {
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

pub(crate) fn ensure_storage_inventory_has_no_active_holders(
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
