use anyhow::{bail, Result};
use async_trait::async_trait;
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub enum SecretBackendKind { MacOsKeychain, LinuxTpm2Vault, EncryptedVault, Unavailable }

#[async_trait]
pub trait SecretStore: Send + Sync {
    fn kind(&self) -> SecretBackendKind;
    async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()>;
    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>>;
    async fn delete(&self, namespace: &str, key: &str) -> Result<()>;
}

pub struct UnavailableSecretStore;
#[async_trait]
impl SecretStore for UnavailableSecretStore {
    fn kind(&self) -> SecretBackendKind { SecretBackendKind::Unavailable }
    async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> { bail!("secret backend not configured") }
    async fn get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>> { bail!("secret backend not configured") }
    async fn delete(&self, _: &str, _: &str) -> Result<()> { bail!("secret backend not configured") }
}

/// Selects the platform-appropriate backend. The production Keychain/TPM implementations
/// intentionally remain behind this interface until their persistence and recovery formats
/// are specified and reviewed in an RFC.
pub fn platform_default() -> Box<dyn SecretStore> { Box::new(UnavailableSecretStore) }
