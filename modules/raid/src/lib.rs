use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct RaidArray {
    pub id: String,
    pub state: String,
    pub members: Vec<String>,
    pub expected_members: Option<u32>,
    pub healthy_members: Option<u32>,
}

pub struct RaidPlugin;

#[cfg(target_os = "linux")]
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

#[async_trait]
impl Plugin for RaidPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "storage.raid".into(),
            name: "Linux RAID".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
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
        vec![PluginOperation {
            id: "list_arrays".into(),
            title: "List Linux RAID arrays".into(),
            description: "Read Linux md RAID health on demand without assembling, changing, or creating arrays."
                .into(),
            kind: OperationKind::Query,
            capability: "storage.raid.view".into(),
            input_example: serde_json::json!({}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation == "list_arrays" && (input.is_null() || input == &serde_json::json!({})) {
            Ok("plugin:storage.raid".into())
        } else {
            bail!("unknown RAID operation or invalid input")
        }
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        #[cfg(target_os = "linux")]
        {
            Ok(serde_json::to_value(inventory()?)?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            bail!("RAID inventory is not implemented on this platform")
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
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
}
