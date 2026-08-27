use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use serde::Serialize;
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[cfg(target_os = "macos")]
mod macos_keychain {
    use anyhow::{Context, Result, bail};
    use std::{ffi::CString, os::raw::c_char, ptr};

    type CfTypeRef = *const std::ffi::c_void;
    type CfStringRef = CfTypeRef;
    type CfDataRef = CfTypeRef;
    type CfDictionaryRef = CfTypeRef;
    type CfMutableDictionaryRef = *mut std::ffi::c_void;
    type OsStatus = i32;

    const ERR_SEC_DUPLICATE_ITEM: OsStatus = -25299;
    const ERR_SEC_ITEM_NOT_FOUND: OsStatus = -25300;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[link(name = "Security", kind = "framework")]
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFBooleanTrue: CfTypeRef;
        static kSecClass: CfTypeRef;
        static kSecClassGenericPassword: CfTypeRef;
        static kSecAttrService: CfTypeRef;
        static kSecAttrAccount: CfTypeRef;
        static kSecValueData: CfTypeRef;
        static kSecReturnData: CfTypeRef;
        static kSecMatchLimit: CfTypeRef;
        static kSecMatchLimitOne: CfTypeRef;

        fn CFStringCreateWithCString(
            allocator: CfTypeRef,
            c_str: *const c_char,
            encoding: u32,
        ) -> CfStringRef;
        fn CFDataCreate(allocator: CfTypeRef, bytes: *const u8, length: isize) -> CfDataRef;
        fn CFDataGetLength(data: CfDataRef) -> isize;
        fn CFDataGetBytePtr(data: CfDataRef) -> *const u8;
        fn CFDictionaryCreateMutable(
            allocator: CfTypeRef,
            capacity: isize,
            key_callbacks: *const std::ffi::c_void,
            value_callbacks: *const std::ffi::c_void,
        ) -> CfMutableDictionaryRef;
        fn CFDictionarySetValue(
            dictionary: CfMutableDictionaryRef,
            key: *const std::ffi::c_void,
            value: *const std::ffi::c_void,
        );
        fn CFRelease(value: CfTypeRef);
        fn SecItemAdd(attributes: CfDictionaryRef, result: *mut CfTypeRef) -> OsStatus;
        fn SecItemCopyMatching(query: CfDictionaryRef, result: *mut CfTypeRef) -> OsStatus;
        fn SecItemUpdate(query: CfDictionaryRef, attributes_to_update: CfDictionaryRef)
        -> OsStatus;
        fn SecItemDelete(query: CfDictionaryRef) -> OsStatus;
    }

    struct CfOwned(CfTypeRef);

    impl CfOwned {
        fn new(value: CfTypeRef, what: &str) -> Result<Self> {
            if value.is_null() {
                bail!("{what} returned null")
            }
            Ok(Self(value))
        }

        fn as_ref(&self) -> CfTypeRef {
            self.0
        }
    }

    impl Drop for CfOwned {
        fn drop(&mut self) {
            // Invariant: CfOwned is created only from CoreFoundation objects returned with
            // ownership by the APIs above, so exactly one CFRelease balances that ownership.
            unsafe { CFRelease(self.0) };
        }
    }

    fn status(operation: &str, value: OsStatus) -> Result<()> {
        if value == 0 {
            Ok(())
        } else {
            bail!("{operation} failed with OSStatus {value}")
        }
    }

    fn cf_string(value: &str) -> Result<CfOwned> {
        let value = CString::new(value).context("Keychain identifier contains a NUL byte")?;
        // The CString is valid UTF-8 input and CoreFoundation copies it before this call returns.
        let raw = unsafe {
            CFStringCreateWithCString(ptr::null(), value.as_ptr(), K_CF_STRING_ENCODING_UTF8)
        };
        CfOwned::new(raw, "CFStringCreateWithCString")
    }

    fn cf_data(value: &[u8]) -> Result<CfOwned> {
        let length = isize::try_from(value.len()).context("secret is too large for Keychain")?;
        // The byte slice stays alive for the duration of the call; CFDataCreate copies its bytes.
        let raw = unsafe { CFDataCreate(ptr::null(), value.as_ptr(), length) };
        CfOwned::new(raw, "CFDataCreate")
    }

    fn dictionary() -> Result<CfOwned> {
        // No-retain callbacks are safe here: each referenced CF value is held by a local CfOwned
        // for the entire synchronous Security.framework call that consumes this dictionary.
        let raw = unsafe { CFDictionaryCreateMutable(ptr::null(), 0, ptr::null(), ptr::null()) };
        CfOwned::new(raw, "CFDictionaryCreateMutable")
    }

    fn set(dictionary: &CfOwned, key: CfTypeRef, value: CfTypeRef) {
        // All pointers are valid CoreFoundation values for this synchronous dictionary mutation.
        unsafe { CFDictionarySetValue(dictionary.as_ref() as _, key, value) };
    }

    fn query(service: &str, account: &str) -> Result<(CfOwned, CfOwned, CfOwned)> {
        let service = cf_string(service)?;
        let account = cf_string(account)?;
        let query = dictionary()?;
        // Security.framework constants are immutable process-lifetime CF objects.
        unsafe {
            set(&query, kSecClass, kSecClassGenericPassword);
            set(&query, kSecAttrService, service.as_ref());
            set(&query, kSecAttrAccount, account.as_ref());
        }
        Ok((query, service, account))
    }

    pub fn put(service: &str, account: &str, secret: &[u8]) -> Result<()> {
        let (query, _service, _account) = query(service, account)?;
        let secret = cf_data(secret)?;
        let updates = dictionary()?;
        // kSecValueData is the documented binary Keychain value field.
        unsafe { set(&updates, kSecValueData, secret.as_ref()) };
        let updated = unsafe { SecItemUpdate(query.as_ref(), updates.as_ref()) };
        if updated == 0 {
            return Ok(());
        }
        if updated != ERR_SEC_ITEM_NOT_FOUND {
            return status("SecItemUpdate", updated);
        }

        let attributes = dictionary()?;
        unsafe {
            set(&attributes, kSecClass, kSecClassGenericPassword);
            set(&attributes, kSecAttrService, _service.as_ref());
            set(&attributes, kSecAttrAccount, _account.as_ref());
            set(&attributes, kSecValueData, secret.as_ref());
        }
        let added = unsafe { SecItemAdd(attributes.as_ref(), ptr::null_mut()) };
        if added == ERR_SEC_DUPLICATE_ITEM {
            // A concurrent writer created the item between update and add; update it once.
            return status("SecItemUpdate after concurrent add", unsafe {
                SecItemUpdate(query.as_ref(), updates.as_ref())
            });
        }
        status("SecItemAdd", added)
    }

    pub fn get(service: &str, account: &str) -> Result<Option<Vec<u8>>> {
        let (query, _service, _account) = query(service, account)?;
        unsafe {
            set(&query, kSecReturnData, kCFBooleanTrue);
            set(&query, kSecMatchLimit, kSecMatchLimitOne);
        }
        let mut result = ptr::null();
        let found = unsafe { SecItemCopyMatching(query.as_ref(), &mut result) };
        if found == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        status("SecItemCopyMatching", found)?;
        let data = CfOwned::new(result, "SecItemCopyMatching result")?;
        let length = unsafe { CFDataGetLength(data.as_ref()) };
        if length < 0 {
            bail!("Keychain returned a negative data length")
        }
        let bytes = unsafe { CFDataGetBytePtr(data.as_ref()) };
        if bytes.is_null() && length != 0 {
            bail!("Keychain returned null data")
        }
        // CFData remains owned by `data` until the copied Vec has been constructed.
        let value = unsafe { std::slice::from_raw_parts(bytes, length as usize) }.to_vec();
        Ok(Some(value))
    }

    pub fn delete(service: &str, account: &str) -> Result<()> {
        let (query, _service, _account) = query(service, account)?;
        let deleted = unsafe { SecItemDelete(query.as_ref()) };
        if deleted == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(());
        }
        status("SecItemDelete", deleted)
    }
}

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
        macos_put(&self.service(ns), key, secret)
    }
    async fn get(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
        safe_component(ns)?;
        safe_component(key)?;
        macos_get(&self.service(ns), key)
    }
    async fn delete(&self, ns: &str, key: &str) -> Result<()> {
        safe_component(ns)?;
        safe_component(key)?;
        macos_delete(&self.service(ns), key)
    }
}

#[cfg(target_os = "macos")]
fn macos_put(service: &str, account: &str, secret: &[u8]) -> Result<()> {
    macos_keychain::put(service, account, secret)
}

#[cfg(not(target_os = "macos"))]
fn macos_put(_: &str, _: &str, _: &[u8]) -> Result<()> {
    bail!("macOS Keychain is unavailable on this platform")
}

#[cfg(target_os = "macos")]
fn macos_get(service: &str, account: &str) -> Result<Option<Vec<u8>>> {
    macos_keychain::get(service, account)
}

#[cfg(not(target_os = "macos"))]
fn macos_get(_: &str, _: &str) -> Result<Option<Vec<u8>>> {
    bail!("macOS Keychain is unavailable on this platform")
}

#[cfg(target_os = "macos")]
fn macos_delete(service: &str, account: &str) -> Result<()> {
    macos_keychain::delete(service, account)
}

#[cfg(not(target_os = "macos"))]
fn macos_delete(_: &str, _: &str) -> Result<()> {
    bail!("macOS Keychain is unavailable on this platform")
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

    #[cfg(not(target_os = "macos"))]
    #[tokio::test]
    async fn macos_keychain_fails_closed_when_not_on_macos() {
        let store = MacOsKeychainStore::new("app.homekhelper");
        assert!(
            store
                .put("plugin", "token", b"binary\0secret")
                .await
                .is_err()
        );
        assert!(store.get("plugin", "token").await.is_err());
        assert!(store.delete("plugin", "token").await.is_err());
    }
}
