use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::Serialize;
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Clone, Debug, Serialize)]
pub enum SecretBackendKind {
    MacOsKeychain,
    LinuxTpm2Vault,
    EncryptedVault,
    Unavailable,
}
#[async_trait]
pub trait SecretStore: Send + Sync {
    fn kind(&self) -> SecretBackendKind;
    async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()>;
    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>>;
    async fn delete(&self, namespace: &str, key: &str) -> Result<()>;
}
fn safe_component(v: &str) -> Result<()> {
    if v.is_empty()
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("invalid secret identifier")
    }
    Ok(())
}

pub struct MacOsKeychainStore {
    service_prefix: String,
}
impl MacOsKeychainStore {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            service_prefix: prefix.into(),
        }
    }
    fn service(&self, ns: &str) -> String {
        format!("{}.{}", self.service_prefix, ns)
    }
}
#[async_trait]
impl SecretStore for MacOsKeychainStore {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::MacOsKeychain
    }
    async fn put(&self, ns: &str, key: &str, secret: &[u8]) -> Result<()> {
        safe_component(ns)?;
        safe_component(key)?;
        let value = String::from_utf8(secret.to_vec())
            .context("Keychain backend currently accepts UTF-8 secrets")?;
        let status = Command::new("security")
            .args([
                "add-generic-password",
                "-U",
                "-s",
                &self.service(ns),
                "-a",
                key,
                "-w",
                &value,
            ])
            .status()?;
        if !status.success() {
            bail!("security add-generic-password failed")
        };
        Ok(())
    }
    async fn get(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
        safe_component(ns)?;
        safe_component(key)?;
        let out = Command::new("security")
            .args([
                "find-generic-password",
                "-s",
                &self.service(ns),
                "-a",
                key,
                "-w",
            ])
            .output()?;
        if out.status.success() {
            let mut v = out.stdout;
            if v.last() == Some(&b'\n') {
                v.pop();
            }
            Ok(Some(v))
        } else {
            Ok(None)
        }
    }
    async fn delete(&self, ns: &str, key: &str) -> Result<()> {
        safe_component(ns)?;
        safe_component(key)?;
        let out = Command::new("security")
            .args([
                "delete-generic-password",
                "-s",
                &self.service(ns),
                "-a",
                key,
            ])
            .output()?;
        if !out.status.success()
            && !String::from_utf8_lossy(&out.stderr).contains("could not be found")
        {
            bail!("security delete-generic-password failed")
        };
        Ok(())
    }
}

/// Linux store backed by systemd-creds. With TPM2 available, ciphertext is sealed to
/// the TPM; otherwise `with_key=host` gives an encrypted machine-bound fallback.
pub struct SystemdCredentialsStore {
    root: PathBuf,
    with_key: &'static str,
    kind: SecretBackendKind,
}
impl SystemdCredentialsStore {
    pub fn tpm2(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            with_key: "tpm2",
            kind: SecretBackendKind::LinuxTpm2Vault,
        }
    }
    pub fn host_encrypted(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            with_key: "host",
            kind: SecretBackendKind::EncryptedVault,
        }
    }
    fn path(&self, ns: &str, key: &str) -> Result<PathBuf> {
        safe_component(ns)?;
        safe_component(key)?;
        Ok(self.root.join(ns).join(format!("{key}.cred")))
    }
    fn command(&self) -> Command {
        let mut c = Command::new("systemd-creds");
        c.env("SYSTEMD_CREDENTIAL_SECRET", "auto");
        c
    }
}
#[async_trait]
impl SecretStore for SystemdCredentialsStore {
    fn kind(&self) -> SecretBackendKind {
        self.kind.clone()
    }
    async fn put(&self, ns: &str, key: &str, secret: &[u8]) -> Result<()> {
        let path = self.path(ns, key)?;
        std::fs::create_dir_all(path.parent().unwrap())?;
        let tmp = path.with_extension("tmp");
        let mut child = self
            .command()
            .args([
                "encrypt",
                "--with-key",
                self.with_key,
                "-",
                tmp.to_str().context("path")?,
            ])
            .stdin(Stdio::piped())
            .spawn()?;
        child.stdin.as_mut().context("stdin")?.write_all(secret)?;
        let status = child.wait()?;
        if !status.success() {
            let _ = std::fs::remove_file(&tmp);
            bail!("systemd-creds encrypt failed")
        };
        std::fs::rename(tmp, path)?;
        Ok(())
    }
    async fn get(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
        let path = self.path(ns, key)?;
        if !path.exists() {
            return Ok(None);
        };
        let out = self
            .command()
            .args(["decrypt", path.to_str().context("path")?, "-"])
            .output()?;
        if !out.status.success() {
            bail!("systemd-creds decrypt failed")
        };
        Ok(Some(out.stdout))
    }
    async fn delete(&self, ns: &str, key: &str) -> Result<()> {
        let path = self.path(ns, key)?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

pub struct UnavailableSecretStore;
#[async_trait]
impl SecretStore for UnavailableSecretStore {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::Unavailable
    }
    async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
        bail!("secret backend unavailable")
    }
    async fn get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>> {
        bail!("secret backend unavailable")
    }
    async fn delete(&self, _: &str, _: &str) -> Result<()> {
        bail!("secret backend unavailable")
    }
}

pub fn platform_default(root: impl AsRef<Path>) -> Box<dyn SecretStore> {
    #[cfg(target_os = "macos")]
    {
        let _ = root;
        Box::new(MacOsKeychainStore::new("app.homekhelper"))
    }
    #[cfg(target_os = "linux")]
    {
        let root = root.as_ref().to_owned();
        let tpm = Path::new("/sys/class/tpm/tpm0").exists()
            && Command::new("systemd-creds")
                .arg("--version")
                .output()
                .map(|x| x.status.success())
                .unwrap_or(false);
        if tpm {
            Box::new(SystemdCredentialsStore::tpm2(root))
        } else {
            Box::new(SystemdCredentialsStore::host_encrypted(root))
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = root;
        Box::new(UnavailableSecretStore)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_identifiers_reject_path_and_shell_injection_characters() {
        for value in [
            "",
            "../secret",
            "with/slash",
            "with space",
            "semi;colon",
            "dollar$",
        ] {
            assert!(safe_component(value).is_err(), "{value:?} must be rejected");
        }
    }

    #[test]
    fn secret_identifiers_accept_safe_components() {
        for value in ["oidc", "plugin.api_key", "backup-1", "UPPER_case"] {
            assert!(safe_component(value).is_ok(), "{value:?} must be accepted");
        }
    }

    #[tokio::test]
    async fn unavailable_store_fails_closed() {
        let store = UnavailableSecretStore;
        assert!(store.put("x", "y", b"secret").await.is_err());
        assert!(store.get("x", "y").await.is_err());
        assert!(store.delete("x", "y").await.is_err());
    }
}
