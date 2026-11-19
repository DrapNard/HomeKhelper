use anyhow::Result;
use async_trait::async_trait;
use serde::Serialize;
use std::{process::Command, sync::Arc};

#[cfg(target_os = "linux")]
use std::path::Path;

#[derive(Clone, Debug, Serialize)]
pub struct PlatformInfo {
    pub os: String,
    pub architecture: String,
    pub support_level: PlatformSupportLevel,
    pub snapshot_fs: &'static str,
    pub secret_store: &'static str,
    /// A capability is true only when this build has a reviewed implementation. This lets the
    /// UI hide platform-specific modules rather than showing an action that will fail later.
    pub capabilities: PlatformCapabilities,
}

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlatformSupportLevel {
    Experimental,
    Future,
    Unsupported,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct PlatformCapabilities {
    pub snapshot_fs: bool,
    pub platform_secret_store: bool,
    pub privileged_helper: bool,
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
            support_level: support_level(),
            snapshot_fs: detect_snapshot_fs(),
            secret_store: detect_secret_store(),
            capabilities: PlatformCapabilities {
                snapshot_fs: detect_snapshot_fs() != "unsupported",
                platform_secret_store: platform_secret_store_available(),
                privileged_helper: privileged_helper_available(),
            },
        },
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const fn support_level() -> PlatformSupportLevel {
    PlatformSupportLevel::Experimental
}

/// Windows deliberately reports a future target until its service, VSS, storage, and secret
/// integrations are implemented and tested. Generic Rust code remains portable, but no caller
/// may confuse that with host-management support.
#[cfg(target_os = "windows")]
const fn support_level() -> PlatformSupportLevel {
    PlatformSupportLevel::Future
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
const fn support_level() -> PlatformSupportLevel {
    PlatformSupportLevel::Unsupported
}

#[cfg(target_os = "linux")]
fn detect_snapshot_fs() -> &'static str {
    snapshot_fs_at(Path::new(MANAGED_STATE_DIRECTORY))
}

#[cfg(target_os = "linux")]
const MANAGED_STATE_DIRECTORY: &str = "/var/lib/homekhelper";

#[cfg(target_os = "linux")]
fn snapshot_fs_at(path: &Path) -> &'static str {
    let Ok(output) = Command::new("stat")
        .args(["-f", "-c", "%T", "--"])
        .arg(path)
        .output()
    else {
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
    if output.status.success()
        && snapshot_fs_from_diskutil_info(&String::from_utf8_lossy(&output.stdout)) == "apfs"
    {
        "apfs"
    } else {
        "unsupported"
    }
}

/// Match the documented `diskutil info` field instead of accepting any incidental occurrence of
/// "APFS" in a volume name or diagnostic. This parser is platform-independent so fixture tests
/// can run on Linux CI too.
#[cfg(any(target_os = "macos", test))]
fn snapshot_fs_from_diskutil_info(info: &str) -> &'static str {
    let is_apfs = info.lines().any(|line| {
        line.split_once(':').is_some_and(|(label, value)| {
            label.trim() == "File System Personality" && value.trim().eq_ignore_ascii_case("APFS")
        })
    });
    if is_apfs { "apfs" } else { "unsupported" }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_snapshot_fs() -> &'static str {
    "unsupported"
}

#[cfg(target_os = "macos")]
fn detect_secret_store() -> &'static str {
    match std::env::var("HOMEKHELPER_SECRET_BACKEND") {
        Ok(value) => macos_secret_backend(Some(&value)),
        Err(std::env::VarError::NotPresent) => macos_secret_backend(None),
        Err(std::env::VarError::NotUnicode(_)) => "unsupported",
    }
}

#[cfg(any(target_os = "macos", test))]
fn macos_secret_backend(selection: Option<&str>) -> &'static str {
    match selection {
        None | Some("keychain") => "keychain",
        Some("encrypted-vault") => "encrypted-vault",
        Some(_) => "unsupported",
    }
}

#[cfg(target_os = "linux")]
fn detect_secret_store() -> &'static str {
    "tpm2-or-encrypted-vault"
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn detect_secret_store() -> &'static str {
    "unsupported"
}

#[cfg(target_os = "macos")]
fn platform_secret_store_available() -> bool {
    // This capability describes the selected native facility. A local encrypted vault is
    // available as a fallback, but does not provide Keychain or hardware-backed protection.
    detect_secret_store() == "keychain"
}

#[cfg(not(target_os = "macos"))]
const fn platform_secret_store_available() -> bool {
    false
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const fn privileged_helper_available() -> bool {
    true
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const fn privileged_helper_available() -> bool {
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn macos_secret_backend_reporting_matches_explicit_selection() {
        assert_eq!(super::macos_secret_backend(None), "keychain");
        assert_eq!(super::macos_secret_backend(Some("keychain")), "keychain");
        assert_eq!(
            super::macos_secret_backend(Some("encrypted-vault")),
            "encrypted-vault"
        );
        assert_eq!(
            super::macos_secret_backend(Some("plaintext")),
            "unsupported"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_snapshot_detection_refuses_non_btrfs_roots() {
        assert_eq!(super::snapshot_fs_from_stat_type("btrfs"), "btrfs");
        assert_eq!(
            super::snapshot_fs_from_stat_type("ext2/ext3"),
            "unsupported"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_snapshot_detection_uses_the_managed_state_directory() {
        assert_eq!(
            super::MANAGED_STATE_DIRECTORY,
            "/var/lib/homekhelper",
            "snapshot capability must describe the managed state filesystem, not the root filesystem"
        );
        assert_eq!(
            super::detect_snapshot_fs(),
            super::snapshot_fs_at(std::path::Path::new(super::MANAGED_STATE_DIRECTORY))
        );
    }

    #[test]
    fn current_platform_never_advertises_an_unsupported_snapshot_backend() {
        let info = super::current().info();
        assert_eq!(
            info.capabilities.snapshot_fs,
            info.snapshot_fs != "unsupported"
        );
    }

    #[test]
    fn macos_snapshot_detection_uses_diskutil_filesystem_field() {
        assert_eq!(
            super::snapshot_fs_from_diskutil_info(
                "Volume Name: APFS backup\nFile System Personality: APFS\n"
            ),
            "apfs"
        );
        assert_eq!(
            super::snapshot_fs_from_diskutil_info(
                "Volume Name: APFS in the name only\nFile System Personality: HFS+\n"
            ),
            "unsupported"
        );
    }
}
