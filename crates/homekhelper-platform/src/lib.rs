use anyhow::Result;
use async_trait::async_trait;
use serde::Serialize;
use std::sync::Arc;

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

struct HostPlatform;
#[async_trait]
impl Platform for HostPlatform {
    fn info(&self) -> PlatformInfo {
        #[cfg(target_os = "macos")]
        {
            PlatformInfo {
                os: "macos".into(),
                architecture: std::env::consts::ARCH.into(),
                snapshot_fs: "apfs",
                secret_store: "keychain",
            }
        }
        #[cfg(target_os = "linux")]
        {
            PlatformInfo {
                os: "linux".into(),
                architecture: std::env::consts::ARCH.into(),
                snapshot_fs: "btrfs",
                secret_store: "tpm2-or-encrypted-vault",
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            PlatformInfo {
                os: std::env::consts::OS.into(),
                architecture: std::env::consts::ARCH.into(),
                snapshot_fs: "unsupported",
                secret_store: "unsupported",
            }
        }
    }
    async fn hostname(&self) -> Result<String> {
        Ok(std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_else(|_| "homekhelper".into()))
    }
}

pub fn current() -> Arc<dyn Platform> {
    Arc::new(HostPlatform)
}
