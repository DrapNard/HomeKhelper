//! Raid types.

use super::*;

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

    pub(crate) fn from_metadata_name(value: &str) -> Result<Self> {
        match value {
            "raid0" | "0" => Ok(Self::Raid0),
            "raid1" | "1" => Ok(Self::Raid1),
            "raid5" | "5" => Ok(Self::Raid5),
            "raid6" | "6" => Ok(Self::Raid6),
            "raid10" | "10" => Ok(Self::Raid10),
            _ => bail!("md RAID member metadata has an unsupported level"),
        }
    }

    pub(crate) const fn minimum_members(self) -> usize {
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

pub(crate) fn validate_md_uuid(value: &str) -> Result<()> {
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

pub(crate) fn validate_md_array_device(device: &Path) -> Result<()> {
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

pub(crate) fn validate_md_member_device(device: &Path) -> Result<()> {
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
