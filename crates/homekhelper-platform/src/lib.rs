use anyhow::Result;
use async_trait::async_trait;
use serde::Serialize;
use std::{process::Command, sync::Arc};

#[derive(Clone, Debug, Serialize)]
pub struct PlatformInfo {
    pub os: String,
    pub architecture: String,
    pub snapshot_fs: &'static str,
    pub secret_store: &'static str,
}

#[async_trait]
pub trait Platform: Send + Sync {
    fn info(&self) -> PlatformInfo;
    async fn hostname(&self) -> Result<String>;
}

struct HostPlatform {
    info: PlatformInfo,
}
#[async_trait]
impl Platform for HostPlatform {
    fn info(&self) -> PlatformInfo {
        self.info.clone()
    }
    async fn hostname(&self) -> Result<String> {
        Ok(std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_else(|_| "homekhelper".into()))
    }
}

pub fn current() -> Arc<dyn Platform> {
    Arc::new(HostPlatform {
        info: PlatformInfo {
            os: std::env::consts::OS.into(),
            architecture: std::env::consts::ARCH.into(),
            snapshot_fs: detect_snapshot_fs(),
            secret_store: detect_secret_store(),
        },
    })
}

#[cfg(target_os = "linux")]
fn detect_snapshot_fs() -> &'static str {
    let Ok(output) = Command::new("stat").args(["-f", "-c", "%T", "/"]).output() else {
        return "unsupported";
    };
    if !output.status.success() {
        return "unsupported";
    }
    snapshot_fs_from_stat_type(String::from_utf8_lossy(&output.stdout).trim())
}

#[cfg(target_os = "linux")]
fn snapshot_fs_from_stat_type(filesystem: &str) -> &'static str {
    if filesystem == "btrfs" {
        "btrfs"
    } else {
        "unsupported"
    }
}

#[cfg(target_os = "macos")]
fn detect_snapshot_fs() -> &'static str {
    let Ok(output) = Command::new("diskutil").args(["info", "/"]).output() else {
        return "unsupported";
    };
    if output.status.success() && String::from_utf8_lossy(&output.stdout).contains("APFS") {
        "apfs"
    } else {
        "unsupported"
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_snapshot_fs() -> &'static str {
    "unsupported"
}

#[cfg(target_os = "macos")]
fn detect_secret_store() -> &'static str {
    "keychain"
}

#[cfg(target_os = "linux")]
fn detect_secret_store() -> &'static str {
    "tpm2-or-encrypted-vault"
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_secret_store() -> &'static str {
    "unsupported"
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_snapshot_detection_refuses_non_btrfs_roots() {
        assert_eq!(super::snapshot_fs_from_stat_type("btrfs"), "btrfs");
        assert_eq!(
            super::snapshot_fs_from_stat_type("ext2/ext3"),
            "unsupported"
        );
    }
}
