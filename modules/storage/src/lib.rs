use anyhow::{Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use serde::Serialize;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct StorageDevice {
    pub id: String,
    pub size_bytes: u64,
    pub rotational: Option<bool>,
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
    pub note: String,
}

/// Read-only, on-demand device inventory. Storage mutation, pools, RAID, and ZFS remain
/// separate privileged provider plugins; the core daemon never treats persisted metadata as
/// evidence that a device is currently attached.
pub struct StoragePlugin;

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
        devices.push(StorageDevice {
            id,
            size_bytes,
            rotational,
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
        if before.len() < 5 || after.len() < 2 {
            continue;
        }
        let filesystem_type = after[0];
        let (support, managed_workloads, snapshots, subvolumes, note) =
            filesystem_support(filesystem_type);
        filesystems.push(StorageFilesystem {
            source: unescape_mount_field(after[1]),
            mount_path: unescape_mount_field(before[4]),
            filesystem_type: filesystem_type.into(),
            support: support.into(),
            managed_workloads,
            snapshots,
            subvolumes,
            note: note.into(),
        });
    }
    filesystems.sort_by(|left, right| left.mount_path.cmp(&right.mount_path));
    filesystems
}

#[cfg(target_os = "linux")]
fn filesystem_inventory() -> Result<Vec<StorageFilesystem>> {
    Ok(filesystem_inventory_from_mountinfo(
        &std::fs::read_to_string("/proc/self/mountinfo")?,
    ))
}

#[cfg(not(target_os = "linux"))]
fn inventory() -> Result<Vec<StorageDevice>> {
    bail!("storage inventory is not implemented on this platform")
}

#[cfg(not(target_os = "linux"))]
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
            platforms: vec!["linux".into()],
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
        match inventory() {
            Ok(devices) => serde_json::json!({"state":"healthy","devices":devices.len()}),
            Err(_) => serde_json::json!({"state":"unsupported"}),
        }
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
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
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if input.is_null() || input == &serde_json::json!({}) {
            return match operation {
                "list" => Ok("plugin:storage.core".into()),
                "list_filesystems" => Ok("plugin:storage.core/filesystems".into()),
                _ => bail!("unknown storage operation or invalid input"),
            };
        }
        bail!("unknown storage operation or invalid input")
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.operation_resource(operation, &input)?;
        match operation {
            "list" => Ok(serde_json::to_value(inventory()?)?),
            "list_filesystems" => Ok(serde_json::to_value(filesystem_inventory()?)?),
            _ => bail!("unknown storage operation or invalid input"),
        }
    }
}

#[cfg(test)]
mod tests {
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
            "31 22 0:28 / /srv/homekhelper rw,relatime - btrfs /dev/vdb rw\n\
             32 22 0:29 / /media/exchange rw,relatime - ntfs3 /dev/sdc1 rw\n\
             33 22 0:30 / /var/lib/data rw,relatime - ext4 /dev/vda2 rw\n",
        );
        assert_eq!(inventory.len(), 3);
        let btrfs = inventory
            .iter()
            .find(|filesystem| filesystem.filesystem_type == "btrfs")
            .unwrap();
        assert_eq!(btrfs.support, "recommended");
        assert!(btrfs.managed_workloads && btrfs.snapshots && btrfs.subvolumes);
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
    }
}
