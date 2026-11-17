use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationAuthorizationRequest, OperationKind, Plugin, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use homekhelper_privileged::{
    MdRaidAssembleCommand, MdRaidAssemblyMember, MdRaidCreateCommand, MdRaidLevel,
    PrivilegedRequest, PrivilegedResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RaidArray {
    pub id: String,
    pub state: String,
    pub members: Vec<String>,
    pub expected_members: Option<u32>,
    pub healthy_members: Option<u32>,
}

const HELPER_TIMEOUT: Duration = Duration::from_secs(130);

#[async_trait]
pub trait RaidManager: Send + Sync {
    async fn create(&self, command: MdRaidCreateCommand) -> Result<()>;
    async fn assemble(&self, command: MdRaidAssembleCommand) -> Result<()>;
}

pub struct UnixSocketRaidManager {
    socket: PathBuf,
}

impl UnixSocketRaidManager {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

#[async_trait]
impl RaidManager for UnixSocketRaidManager {
    async fn create(&self, command: MdRaidCreateCommand) -> Result<()> {
        command.validate()?;
        let request = serde_json::to_vec(&PrivilegedRequest::CreateMdRaid {
            command: command.clone(),
        })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("RAID creation request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .context("connect to privileged RAID helper")?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("privileged RAID response exceeds its limit")
            }
            match serde_json::from_slice::<PrivilegedResponse>(&response)
                .context("decode privileged RAID response")?
            {
                PrivilegedResponse::MdRaidCreated {
                    array_device,
                    level,
                    members,
                } if array_device == command.array_device
                    && level == command.level
                    && members == command.members =>
                {
                    Ok(())
                }
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged RAID creation rejected: {message}")
                }
                _ => bail!("privileged helper returned an unexpected RAID response"),
            }
        })
        .await
        .context("privileged RAID helper timed out")?
    }

    async fn assemble(&self, command: MdRaidAssembleCommand) -> Result<()> {
        command.validate()?;
        let request = serde_json::to_vec(&PrivilegedRequest::AssembleMdRaid {
            command: command.clone(),
        })?;
        if request.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
            bail!("RAID assembly request exceeds the privileged helper limit")
        }
        tokio::time::timeout(HELPER_TIMEOUT, async {
            let mut stream = tokio::net::UnixStream::connect(&self.socket)
                .await
                .context("connect to privileged RAID helper")?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                bail!("privileged RAID response exceeds its limit")
            }
            match serde_json::from_slice::<PrivilegedResponse>(&response)
                .context("decode privileged RAID response")?
            {
                PrivilegedResponse::MdRaidAssembled {
                    array_device,
                    level,
                    array_uuid,
                    members,
                } if array_device == command.array_device
                    && level == command.level
                    && array_uuid.eq_ignore_ascii_case(&command.array_uuid)
                    && members == command.members =>
                {
                    Ok(())
                }
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged RAID assembly rejected: {message}")
                }
                _ => bail!("privileged helper returned an unexpected RAID response"),
            }
        })
        .await
        .context("privileged RAID helper timed out")?
    }
}

pub struct RaidPlugin {
    manager: Option<Arc<dyn RaidManager>>,
}

impl RaidPlugin {
    pub fn new(socket: Option<PathBuf>) -> Self {
        Self {
            manager: socket
                .map(|socket| Arc::new(UnixSocketRaidManager::new(socket)) as Arc<dyn RaidManager>),
        }
    }

    pub fn with_manager(manager: Arc<dyn RaidManager>) -> Self {
        Self {
            manager: Some(manager),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateArrayInput {
    array_device: PathBuf,
    level: MdRaidLevel,
    members: Vec<PathBuf>,
    confirmation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssembleArrayInput {
    array_device: PathBuf,
    level: MdRaidLevel,
    array_uuid: String,
    members: Vec<MdRaidAssemblyMember>,
    confirmation: String,
}

fn create_command(input: Value) -> Result<MdRaidCreateCommand> {
    let input: CreateArrayInput =
        serde_json::from_value(input).context("invalid RAID creation input")?;
    let mut command = MdRaidCreateCommand {
        array_device: input.array_device,
        level: input.level,
        members: input.members,
        confirmation: input.confirmation,
    };
    command.members.sort();
    command.validate()?;
    Ok(command)
}

fn assemble_command(input: Value) -> Result<MdRaidAssembleCommand> {
    let input: AssembleArrayInput =
        serde_json::from_value(input).context("invalid RAID assembly input")?;
    let mut command = MdRaidAssembleCommand {
        array_device: input.array_device,
        level: input.level,
        array_uuid: input.array_uuid,
        members: input.members,
        confirmation: input.confirmation,
    };
    command
        .members
        .sort_by(|left, right| left.device.cmp(&right.device));
    command.validate()?;
    Ok(command)
}

#[cfg(any(target_os = "macos", test))]
const MAX_APPLE_RAID_VOLUMES: usize = 128;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(target_os = "linux")]
fn member_name(token: &str) -> Option<&str> {
    let candidate = token.split_once('[')?.0;
    portable_identifier(candidate).then_some(candidate)
}

#[cfg(target_os = "linux")]
fn member_counts(line: &str) -> Option<(u32, u32)> {
    let marker = line
        .split_whitespace()
        .find(|field| field.starts_with('[') && field.ends_with(']') && field.contains('/'))?;
    let inner = marker.strip_prefix('[')?.strip_suffix(']')?;
    let (expected, healthy) = inner.split_once('/')?;
    Some((expected.parse().ok()?, healthy.parse().ok()?))
}

/// Parse Linux's stable `/proc/mdstat` reporting format without invoking `mdadm`. Unknown lines
/// are ignored, while a malformed array declaration is rejected rather than represented falsely.
#[cfg(target_os = "linux")]
fn parse_mdstat(input: &str) -> Result<Vec<RaidArray>> {
    let mut arrays = Vec::new();
    let mut current: Option<usize> = None;
    for line in input.lines() {
        if line.trim().is_empty() {
            current = None;
            continue;
        }
        if !line.chars().next().is_some_and(char::is_whitespace) {
            let Some((id, detail)) = line.split_once(" : ") else {
                current = None;
                continue;
            };
            if !id.starts_with("md") || !portable_identifier(id) {
                current = None;
                continue;
            }
            let mut fields = detail.split_whitespace();
            let state = fields
                .next()
                .filter(|state| portable_identifier(state))
                .ok_or_else(|| anyhow::anyhow!("mdstat array has no valid state"))?;
            let members = fields.filter_map(member_name).map(str::to_owned).collect();
            arrays.push(RaidArray {
                id: id.into(),
                state: state.into(),
                members,
                expected_members: None,
                healthy_members: None,
            });
            current = Some(arrays.len() - 1);
            continue;
        }
        if let (Some(index), Some((expected, healthy))) = (current, member_counts(line)) {
            if healthy > expected {
                bail!("mdstat healthy member count exceeds expected count")
            }
            arrays[index].expected_members = Some(expected);
            arrays[index].healthy_members = Some(healthy);
        }
    }
    arrays.sort_by(|left, right| left.id.cmp(&right.id));
    if arrays.windows(2).any(|pair| pair[0].id == pair[1].id) {
        bail!("mdstat contains duplicate arrays")
    }
    Ok(arrays)
}

#[cfg(target_os = "linux")]
fn inventory() -> Result<Vec<RaidArray>> {
    match std::fs::read_to_string("/proc/mdstat") {
        Ok(contents) => parse_mdstat(&contents),
        // A lean Linux kernel need not load the md RAID subsystem.  Its procfs entry is then
        // absent, which means there are no arrays to show—not that this read-only inventory
        // operation failed.  Other I/O errors remain visible to the caller.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os = "macos")]
fn macos_inventory() -> Result<Vec<RaidArray>> {
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + Duration::from_secs(30);
    let disks = homekhelper_module_storage::diskutil_json(&["list", "-plist"])?;
    let all_disks = disks["AllDisksAndPartitions"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("diskutil inventory is missing its disk list"))?;
    let mut array_details = BTreeMap::new();
    let mut volume_count = 0;
    for disk in all_disks {
        for entry in
            std::iter::once(disk).chain(disk["Partitions"].as_array().into_iter().flatten())
        {
            if entry["Content"].as_str() != Some("Apple_RAID") {
                continue;
            }
            volume_count += 1;
            if volume_count > MAX_APPLE_RAID_VOLUMES {
                bail!("AppleRAID inventory exceeds the volume limit")
            }
            if Instant::now() >= deadline {
                bail!("AppleRAID inventory exceeded thirty seconds")
            }
            let device = entry["DeviceIdentifier"]
                .as_str()
                .filter(|value| portable_identifier(value))
                .ok_or_else(|| anyhow::anyhow!("AppleRAID device identifier is invalid"))?;
            let details = homekhelper_module_storage::diskutil_json(&["info", "-plist", device])?;
            if Instant::now() >= deadline {
                bail!("AppleRAID inventory exceeded thirty seconds")
            }
            array_details.insert(device.to_owned(), details);
        }
    }
    parse_apple_raid_inventory(&disks, &array_details)
}

/// Convert diskutil's documented plist inventory and per-device AppleRAID properties into a
/// read-only view. macOS does not provide the same health counters as Linux mdstat through these
/// properties, so an absent status remains explicitly unavailable instead of being guessed.
#[cfg(any(target_os = "macos", test))]
fn parse_apple_raid_inventory(
    disks: &Value,
    details: &std::collections::BTreeMap<String, Value>,
) -> Result<Vec<RaidArray>> {
    let all_disks = disks["AllDisksAndPartitions"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("diskutil inventory is missing its disk list"))?;
    let mut arrays = std::collections::BTreeMap::<String, RaidArray>::new();
    let mut volume_count = 0;
    for disk in all_disks {
        for entry in
            std::iter::once(disk).chain(disk["Partitions"].as_array().into_iter().flatten())
        {
            if entry["Content"].as_str() != Some("Apple_RAID") {
                continue;
            }
            volume_count += 1;
            if volume_count > MAX_APPLE_RAID_VOLUMES {
                bail!("AppleRAID inventory exceeds the volume limit")
            }
            let device = entry["DeviceIdentifier"]
                .as_str()
                .filter(|value| portable_identifier(value))
                .ok_or_else(|| anyhow::anyhow!("AppleRAID device identifier is invalid"))?;
            let detail = details
                .get(device)
                .ok_or_else(|| anyhow::anyhow!("AppleRAID device details are missing"))?;
            let id = detail["RAIDSetUUID"]
                .as_str()
                .filter(|value| portable_identifier(value))
                .ok_or_else(|| anyhow::anyhow!("AppleRAID set UUID is missing or invalid"))?;
            let members = detail["RAIDSetMembers"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("AppleRAID member list is missing"))?
                .iter()
                .map(|member| {
                    member
                        .as_str()
                        .filter(|value| portable_identifier(value))
                        .map(str::to_owned)
                        .ok_or_else(|| anyhow::anyhow!("AppleRAID member UUID is invalid"))
                })
                .collect::<Result<Vec<_>>>()?;
            let array = arrays.entry(id.to_owned()).or_insert_with(|| RaidArray {
                id: id.to_owned(),
                state: "status_unavailable".into(),
                members: Vec::new(),
                expected_members: None,
                healthy_members: None,
            });
            array.members.extend(members);
        }
    }
    let mut result = arrays.into_values().collect::<Vec<_>>();
    for array in &mut result {
        array.members.sort();
        array.members.dedup();
    }
    Ok(result)
}

#[async_trait]
impl Plugin for RaidPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.raid".into(),
            name: "RAID storage".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec![
                "linux".into(),
                #[cfg(target_os = "macos")]
                "macos".into(),
            ],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/storage/raid".into(),
            title: "RAID".into(),
            icon: "drive".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        let mut operations = vec![PluginOperation {
            id: "list_arrays".into(),
            title: "List RAID arrays".into(),
            description: "Read Linux md or AppleRAID inventory on demand.".into(),
            kind: OperationKind::Query,
            capability: "storage.raid.view".into(),
            input_example: serde_json::json!({}),
        }];
        #[cfg(target_os = "linux")]
        if self.manager.is_some() {
            operations.push(PluginOperation {
                id: "create_array".into(),
                title: "Create RAID array".into(),
                description: "Create a Linux md array from unused whole disks. This permanently overwrites metadata on every selected member; the helper requires a fresh administrator elevation and exact typed confirmation.".into(),
                kind: OperationKind::Command,
                capability: "storage.raid.create".into(),
                input_example: serde_json::json!({
                    "array_device": "/dev/md0",
                    "level": "raid1",
                    "members": ["/dev/sdb", "/dev/sdc"],
                    "confirmation": "CREATE MD RAID1 /dev/md0 FROM /dev/sdb,/dev/sdc"
                }),
            });
            operations.push(PluginOperation {
                id: "assemble_array".into(),
                title: "Assemble existing RAID array".into(),
                description: "Start a stopped Linux md array only after every selected disk's array UUID, RAID level, member UUID, and slot identity match the request. Mounted, held, ambiguous, partial, or already-active arrays are refused; metadata is not created or updated.".into(),
                kind: OperationKind::Command,
                capability: "storage.raid.assemble".into(),
                input_example: serde_json::json!({
                    "array_device": "/dev/md0",
                    "level": "raid1",
                    "array_uuid": "01234567:89abcdef:01234567:89abcdef",
                    "members": [
                        {"device":"/dev/sdb", "member_uuid":"00000000:00000000:00000000:00000001"},
                        {"device":"/dev/sdc", "member_uuid":"00000000:00000000:00000000:00000002"}
                    ],
                    "confirmation": "ASSEMBLE MD RAID1 /dev/md0 UUID 01234567:89abcdef:01234567:89abcdef FROM /dev/sdb=00000000:00000000:00000000:00000001,/dev/sdc=00000000:00000000:00000000:00000002"
                }),
            });
        }
        operations
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list_arrays" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:storage.raid".into())
        } else if operation == "create_array" {
            let command = create_command(input.clone())?;
            Ok(format!("storage-array:{}", command.array_device.display()))
        } else if operation == "assemble_array" {
            let command = assemble_command(input.clone())?;
            Ok(format!("storage-array:{}", command.array_device.display()))
        } else {
            bail!("unknown RAID operation or invalid input")
        }
    }

    async fn authorization_requirements(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> Result<Vec<InvocationAuthorizationRequest>> {
        if operation == "assemble_array" {
            let command = assemble_command(input.clone())?;
            return Ok(command
                .members
                .iter()
                .map(|member| InvocationAuthorizationRequest {
                    resource: format!("storage-device:{}", member.device.display()),
                    action: "storage.raid.assemble".into(),
                })
                .collect());
        }
        if operation != "create_array" {
            return Ok(Vec::new());
        }
        let command = create_command(input.clone())?;
        Ok(command
            .members
            .iter()
            .map(|member| InvocationAuthorizationRequest {
                resource: format!("storage-device:{}", member.display()),
                action: "storage.format".into(),
            })
            .collect())
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let resource = self.operation_resource(operation, &input)?;
        if operation == "create_array" {
            if !resource.starts_with("storage-array:/dev/md") {
                bail!("invalid RAID array resource")
            }
            let manager = self
                .manager
                .as_ref()
                .ok_or_else(|| anyhow!("privileged RAID helper is not configured"))?;
            let command = create_command(input)?;
            manager.create(command.clone()).await?;
            return Ok(serde_json::json!({
                "array_device": command.array_device,
                "level": command.level,
                "members": command.members,
                "state": "creating"
            }));
        }
        if operation == "assemble_array" {
            let command = assemble_command(input)?;
            let manager = self
                .manager
                .as_ref()
                .ok_or_else(|| anyhow!("privileged RAID helper is not configured"))?;
            manager.assemble(command.clone()).await?;
            return Ok(serde_json::json!({
                "array_device": command.array_device,
                "level": command.level,
                "array_uuid": command.array_uuid,
                "members": command.members,
                "state": "active"
            }));
        }
        #[cfg(target_os = "linux")]
        {
            Ok(serde_json::to_value(inventory()?)?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            #[cfg(target_os = "macos")]
            {
                let arrays = tokio::task::spawn_blocking(macos_inventory)
                    .await
                    .map_err(|_| anyhow::anyhow!("AppleRAID inventory worker failed"))??;
                Ok(serde_json::to_value(arrays)?)
            }
            #[cfg(not(target_os = "macos"))]
            {
                bail!("RAID inventory is not implemented on this platform")
            }
        }
    }
}

#[cfg(test)]
mod apple_raid_tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    #[test]
    fn parses_read_only_appleraid_inventory_and_marks_missing_health_unknown() {
        let disks = json!({
            "AllDisksAndPartitions": [{
                "DeviceIdentifier": "disk8",
                "Content": "Apple_RAID"
            }]
        });
        let details = BTreeMap::from([(
            "disk8".to_owned(),
            json!({
                "RAIDSetUUID": "A50AAB2A-D2DE-44DD-BAF0-7577072C5937",
                "RAIDSetMembers": ["3BF8BC8C-CE09-447C-8A86-ED51E8515C3E", "A117C08C-B375-469C-A654-EAA902E5A317"]
            }),
        )]);

        let arrays = super::parse_apple_raid_inventory(&disks, &details).unwrap();
        assert_eq!(arrays.len(), 1);
        assert_eq!(arrays[0].state, "status_unavailable");
        assert_eq!(arrays[0].expected_members, None);
        assert_eq!(arrays[0].healthy_members, None);
        assert_eq!(arrays[0].members.len(), 2);
    }

    #[test]
    fn rejects_an_appleraid_volume_without_member_identity() {
        let disks = json!({
            "AllDisksAndPartitions": [{
                "DeviceIdentifier": "disk8",
                "Content": "Apple_RAID"
            }]
        });
        let details = BTreeMap::from([(
            "disk8".to_owned(),
            json!({ "RAIDSetUUID": "A50AAB2A-D2DE-44DD-BAF0-7577072C5937" }),
        )]);

        assert!(super::parse_apple_raid_inventory(&disks, &details).is_err());
    }

    #[test]
    fn combines_multiple_diskutil_entries_for_the_same_set() {
        let disks = json!({
            "AllDisksAndPartitions": [
                {"DeviceIdentifier": "disk8", "Content": "Apple_RAID"},
                {"DeviceIdentifier": "disk9", "Content": "Apple_RAID"}
            ]
        });
        let details = BTreeMap::from([
            (
                "disk8".to_owned(),
                json!({
                    "RAIDSetUUID": "A50AAB2A-D2DE-44DD-BAF0-7577072C5937",
                    "RAIDSetMembers": ["3BF8BC8C-CE09-447C-8A86-ED51E8515C3E"]
                }),
            ),
            (
                "disk9".to_owned(),
                json!({
                    "RAIDSetUUID": "A50AAB2A-D2DE-44DD-BAF0-7577072C5937",
                    "RAIDSetMembers": ["A117C08C-B375-469C-A654-EAA902E5A317"]
                }),
            ),
        ]);

        let arrays = super::parse_apple_raid_inventory(&disks, &details).unwrap();
        assert_eq!(arrays.len(), 1);
        assert_eq!(arrays[0].members.len(), 2);
        assert_eq!(arrays[0].state, "status_unavailable");
    }

    #[test]
    fn rejects_unbounded_appleraid_inventory() {
        let disks = json!({
            "AllDisksAndPartitions": (0..=super::MAX_APPLE_RAID_VOLUMES)
                .map(|index| json!({
                    "DeviceIdentifier": format!("disk{index}"),
                    "Content": "Apple_RAID"
                }))
                .collect::<Vec<_>>()
        });
        let details = (0..=super::MAX_APPLE_RAID_VOLUMES)
            .map(|index| {
                (
                    format!("disk{index}"),
                    json!({
                        "RAIDSetUUID": format!("set-{index}"),
                        "RAIDSetMembers": [format!("member-{index}")]
                    }),
                )
            })
            .collect::<BTreeMap<_, _>>();

        assert!(super::parse_apple_raid_inventory(&disks, &details).is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use serde_json::json;

    use super::{Plugin, RaidPlugin};

    #[test]
    fn absent_mdstat_is_an_empty_inventory() {
        let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
        let inventory = match Err::<String, _>(missing) {
            Ok(contents) => super::parse_mdstat(&contents),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
        .unwrap();
        assert!(inventory.is_empty());
    }

    #[test]
    fn mdstat_is_parsed_without_reading_or_mutating_disks() {
        let arrays = super::parse_mdstat(
            "Personalities : [raid1]\nmd1 : active raid1 sdb1[1] sda1[0]\n      1024 blocks [2/2] [UU]\n\nunused devices: <none>\n",
        )
        .unwrap();
        assert_eq!(arrays.len(), 1);
        assert_eq!(arrays[0].id, "md1");
        assert_eq!(arrays[0].members, vec!["sdb1", "sda1"]);
        assert_eq!(arrays[0].expected_members, Some(2));
        assert_eq!(arrays[0].healthy_members, Some(2));
    }

    #[test]
    fn malformed_or_inconsistent_arrays_are_rejected() {
        assert!(super::parse_mdstat("md0 : active raid1 sda[0]\n  [1/2]\n").is_err());
        assert!(super::parse_mdstat("md0 : active raid1 sda[0]\n  [2/1]\n").is_ok());
        assert!(
            super::parse_mdstat("md0 : active raid1 sda[0]\n\nmd0 : active raid1 sdb[0]\n")
                .is_err()
        );
    }

    #[tokio::test]
    async fn create_array_requires_format_permission_for_every_member() {
        let plugin = RaidPlugin::new(None);
        let input = json!({
            "array_device": "/dev/md0",
            "level": "raid1",
            "members": ["/dev/sdb", "/dev/sdc"],
            "confirmation": "CREATE MD RAID1 /dev/md0 FROM /dev/sdb,/dev/sdc"
        });
        let requirements = plugin
            .authorization_requirements("create_array", &input)
            .await
            .unwrap();
        assert_eq!(requirements.len(), 2);
        assert_eq!(requirements[0].resource, "storage-device:/dev/sdb");
        assert_eq!(requirements[1].resource, "storage-device:/dev/sdc");
        assert!(
            requirements
                .iter()
                .all(|item| item.action == "storage.format")
        );
    }

    #[tokio::test]
    async fn create_array_requirements_reject_mismatched_confirmation() {
        let plugin = RaidPlugin::new(None);
        let input = json!({
            "array_device": "/dev/md0",
            "level": "raid1",
            "members": ["/dev/sdb", "/dev/sdc"],
            "confirmation": "CREATE MD RAID1 /dev/md0 FROM /dev/sdb"
        });
        assert!(
            plugin
                .authorization_requirements("create_array", &input)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn assemble_array_requires_permission_for_every_member() {
        let plugin = RaidPlugin::new(None);
        let input = json!({
            "array_device": "/dev/md3",
            "level": "raid1",
            "array_uuid": "01234567:89abcdef:01234567:89abcdef",
            "members": [
                {"device":"/dev/sdb", "member_uuid":"00000000:00000000:00000000:00000001"},
                {"device":"/dev/sdc", "member_uuid":"00000000:00000000:00000000:00000002"}
            ],
            "confirmation": "ASSEMBLE MD RAID1 /dev/md3 UUID 01234567:89abcdef:01234567:89abcdef FROM /dev/sdb=00000000:00000000:00000000:00000001,/dev/sdc=00000000:00000000:00000000:00000002"
        });
        let requirements = plugin
            .authorization_requirements("assemble_array", &input)
            .await
            .unwrap();
        assert_eq!(requirements.len(), 2);
        assert_eq!(requirements[0].resource, "storage-device:/dev/sdb");
        assert_eq!(requirements[1].resource, "storage-device:/dev/sdc");
        assert!(
            requirements
                .iter()
                .all(|item| item.action == "storage.raid.assemble")
        );
    }

    #[tokio::test]
    async fn assemble_array_rejects_wrong_uuid_or_confirmation() {
        let plugin = RaidPlugin::new(None);
        let input = json!({
            "array_device": "/dev/md3",
            "level": "raid1",
            "array_uuid": "01234567:89abcdef:01234567:89abcdef",
            "members": [
                {"device":"/dev/sdb", "member_uuid":"00000000:00000000:00000000:00000001"},
                {"device":"/dev/sdc", "member_uuid":"00000000:00000000:00000000:00000002"}
            ],
            "confirmation": "ASSEMBLE MD RAID1 /dev/md3 UUID fedcba98:76543210:fedcba98:76543210 FROM /dev/sdb=00000000:00000000:00000000:00000001,/dev/sdc=00000000:00000000:00000000:00000002"
        });
        assert!(
            plugin
                .authorization_requirements("assemble_array", &input)
                .await
                .is_err()
        );
    }
}
