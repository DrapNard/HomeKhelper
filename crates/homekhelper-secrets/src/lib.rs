use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use getrandom::fill as random_fill;
use serde::Serialize;
use std::{
    io::{Read, Write},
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

    // Security exports the Keychain symbols while CoreFoundation owns the CF value APIs.  Both
    // frameworks must be linked for this one FFI declaration; Clippy's duplicate-attribute lint
    // does not model framework linkage on Darwin.
    #[allow(clippy::duplicated_attributes)]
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
    /// Replace a secret atomically. Backends may later use this hook for hardware-backed key
    /// rotation; callers never need to read a previous plaintext value to rotate it.
    async fn rotate(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
        self.put(namespace, key, secret).await
    }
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
        // `systemd-creds` is a fixed helper, never a caller-supplied command. Avoid inheriting
        // PATH, loader settings, credential variables, or locale from the daemon environment.
        c.env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LANG", "C")
            .env("SYSTEMD_CREDENTIAL_SECRET", "auto");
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
        create_private_directory(&self.root)?;
        let parent = path.parent().context("credential has no parent")?;
        create_private_directory(parent)?;
        reject_symlink(&path)?;
        let tmp = private_temporary_path(&path, "cred.tmp")?;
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
            // The caller receives a bounded, non-secret error below.  Do not let a platform
            // helper write implementation-specific TPM diagnostics into the daemon journal.
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        child.stdin.as_mut().context("stdin")?.write_all(secret)?;
        let status = child.wait()?;
        if !status.success() {
            let _ = std::fs::remove_file(&tmp);
            bail!("systemd-creds encrypt failed")
        };
        reject_symlink(&tmp)?;
        restrict_file_permissions(&tmp)?;
        require_private_file(&tmp)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }
    async fn get(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
        let path = self.path(ns, key)?;
        if !path.exists() {
            return Ok(None);
        };
        reject_symlink(&path)?;
        require_private_file(&path)?;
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
        if path.exists() {
            reject_symlink(&path)?;
            require_private_file(&path)?;
        }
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

/// Prefer a platform credential backend, but retain an encrypted local vault when the platform
/// helper exists yet is unusable for the daemon account. This occurs in minimal environments
/// where the systemd credential executable is present but host-key access is denied. The
/// fallback never writes plaintext and is kept outside the SQLite state database.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct FallbackSecretStore {
    primary: Box<dyn SecretStore>,
    fallback: EncryptedVaultStore,
    kind: SecretBackendKind,
}

#[async_trait]
impl SecretStore for FallbackSecretStore {
    fn kind(&self) -> SecretBackendKind {
        self.kind.clone()
    }

    async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
        match self.primary.put(namespace, key, secret).await {
            // A previous fallback write shadows the primary on reads. Remove that shadow only
            // after the primary accepted this exact replacement, otherwise a recovered primary
            // could resurrect an older value.
            Ok(()) => self.fallback.delete(namespace, key).await.context(
                "primary secret was updated, but an older fallback copy could not be removed",
            ),
            Err(_) => self.fallback.put(namespace, key, secret).await,
        }
    }

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        // A fallback value is necessarily newer than any primary value: successful primary
        // writes remove it above. Prefer it even after the primary comes back online.
        if let Some(value) = self.fallback.get(namespace, key).await? {
            return Ok(Some(value));
        }
        self.primary.get(namespace, key).await
    }

    async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        let primary = self.primary.delete(namespace, key).await;
        let fallback = self.fallback.delete(namespace, key).await;
        match (primary, fallback) {
            (Ok(()), Ok(())) => Ok(()),
            // Reporting success after a partial deletion would be unsafe: if the unavailable
            // backend later recovers, its stale copy could silently resurrect a revoked secret.
            (Err(primary_error), Err(fallback_error)) => Err(primary_error.context(format!(
                "fallback secret deletion also failed: {fallback_error:#}"
            ))),
            (Err(error), Ok(())) => Err(error.context(
                "fallback secret was deleted, but primary deletion failed; retry before treating the secret as revoked",
            )),
            (Ok(()), Err(error)) => Err(error.context(
                "primary secret was deleted, but fallback deletion failed; retry before treating the secret as revoked",
            )),
        }
    }
}

/// Encrypted local vault used only when platform facilities cannot protect a secret. Its master
/// key is generated once with the operating system RNG and restricted to the local account that
/// runs HomeKhelper. Each secret is independently XChaCha20-Poly1305 authenticated and encrypted.
///
/// This is intentionally a fallback, not a substitute for a TPM-backed store or macOS Keychain.
pub struct EncryptedVaultStore {
    root: PathBuf,
    master_key: [u8; 32],
}

impl EncryptedVaultStore {
    const MASTER_KEY_FILE: &'static str = ".homekhelper-vault-key";
    const RECOVERY_FILE: &'static str = ".homekhelper-vault-recovery";
    const NONCE_LENGTH: usize = 24;
    const RECOVERY_AAD: &'static [u8] = b"homekhelper-vault-recovery-v1";

    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        create_private_directory(&root)?;
        let master_key = load_or_create_master_key(&root.join(Self::MASTER_KEY_FILE))?;
        Ok(Self { root, master_key })
    }

    fn path(&self, namespace: &str, key: &str) -> Result<PathBuf> {
        safe_component(namespace)?;
        safe_component(key)?;
        Ok(self.root.join(namespace).join(format!("{key}.secret")))
    }

    fn associated_data(namespace: &str, key: &str) -> Vec<u8> {
        format!("homekhelper-secret-v1\0{namespace}\0{key}").into_bytes()
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305> {
        XChaCha20Poly1305::new_from_slice(&self.master_key)
            .map_err(|_| anyhow::anyhow!("initialize encrypted vault"))
    }

    /// Store an encrypted recovery copy of this vault's master key. `recovery_key` must be a
    /// high-entropy 32-byte value stored independently of this host (for example in an offline
    /// password manager). It is never persisted by HomeKhelper.
    pub fn configure_recovery_key(&self, recovery_key: &[u8; 32]) -> Result<()> {
        let recovery_path = self.root.join(Self::RECOVERY_FILE);
        let cipher = XChaCha20Poly1305::new_from_slice(recovery_key)
            .map_err(|_| anyhow::anyhow!("initialize recovery vault cipher"))?;
        let mut nonce = [0_u8; Self::NONCE_LENGTH];
        random_fill(&mut nonce).map_err(|_| anyhow::anyhow!("generate vault recovery nonce"))?;
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &self.master_key,
                    aad: Self::RECOVERY_AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypt vault recovery material"))?;
        let mut stored = nonce.to_vec();
        stored.extend(ciphertext);
        atomic_private_write(&recovery_path, &stored)
    }

    /// Recreate a missing local vault master key from independently held recovery material.
    /// This deliberately refuses to overwrite an existing key, preventing a recovery operation
    /// from silently replacing a still-valid vault on a live host.
    pub fn recover(root: impl Into<PathBuf>, recovery_key: &[u8; 32]) -> Result<Self> {
        let root = root.into();
        create_private_directory(&root)?;
        let master_path = root.join(Self::MASTER_KEY_FILE);
        if master_path.exists() {
            bail!("encrypted vault master key already exists; refusing recovery overwrite")
        }
        let recovery_path = root.join(Self::RECOVERY_FILE);
        reject_symlink(&recovery_path)?;
        require_private_file(&recovery_path)?;
        let stored = std::fs::read(&recovery_path).context("read vault recovery material")?;
        if stored.len() <= Self::NONCE_LENGTH {
            bail!("vault recovery material is malformed")
        }
        let (nonce, ciphertext) = stored.split_at(Self::NONCE_LENGTH);
        let cipher = XChaCha20Poly1305::new_from_slice(recovery_key)
            .map_err(|_| anyhow::anyhow!("initialize recovery vault cipher"))?;
        let master_key = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: Self::RECOVERY_AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("vault recovery material authentication failed"))?;
        let master_key: [u8; 32] = master_key
            .try_into()
            .map_err(|_| anyhow::anyhow!("vault recovery material has an invalid key length"))?;
        private_create_new(&master_path, &master_key)
            .context("restore encrypted vault master key")?;
        Ok(Self { root, master_key })
    }
}

#[async_trait]
impl SecretStore for EncryptedVaultStore {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::EncryptedVault
    }

    async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
        let path = self.path(namespace, key)?;
        let parent = path
            .parent()
            .context("encrypted vault secret has no parent")?;
        create_private_directory(parent)?;
        let mut nonce = [0_u8; Self::NONCE_LENGTH];
        random_fill(&mut nonce).map_err(|_| anyhow::anyhow!("generate encrypted vault nonce"))?;
        let ciphertext = self
            .cipher()?
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: secret,
                    aad: &Self::associated_data(namespace, key),
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypt encrypted vault secret"))?;
        let mut stored = nonce.to_vec();
        stored.extend(ciphertext);
        atomic_private_write(&path, &stored)
    }

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        let path = self.path(namespace, key)?;
        if !path.exists() {
            return Ok(None);
        }
        reject_symlink(&path)?;
        require_private_file(&path)?;
        let mut stored = Vec::new();
        std::fs::File::open(&path)
            .context("open encrypted vault secret")?
            .read_to_end(&mut stored)
            .context("read encrypted vault secret")?;
        if stored.len() <= Self::NONCE_LENGTH {
            bail!("encrypted vault ciphertext is malformed")
        }
        let (nonce, ciphertext) = stored.split_at(Self::NONCE_LENGTH);
        self.cipher()?
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &Self::associated_data(namespace, key),
                },
            )
            .map(Some)
            .map_err(|_| anyhow::anyhow!("encrypted vault ciphertext authentication failed"))
    }

    async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        let path = self.path(namespace, key)?;
        if !path.exists() {
            return Ok(());
        }
        reject_symlink(&path)?;
        std::fs::remove_file(path).context("delete encrypted vault secret")?;
        Ok(())
    }
}

fn reject_symlink(path: &Path) -> Result<()> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("inspect {path:?}")),
    };
    if metadata.file_type().is_symlink() {
        bail!("encrypted vault path must not be a symbolic link")
    }
    Ok(())
}

fn create_private_directory(path: &Path) -> Result<()> {
    if !path.exists() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(path)
            .with_context(|| format!("create private secret directory {}", path.display()))?;
    }
    reject_symlink(path)?;
    let metadata = std::fs::metadata(path).with_context(|| format!("inspect {path:?}"))?;
    if !metadata.is_dir() {
        bail!("encrypted vault path must be a directory")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("encrypted vault directory permissions are too broad")
        }
    }
    Ok(())
}

fn require_private_file(path: &Path) -> Result<()> {
    let metadata = std::fs::metadata(path).with_context(|| format!("inspect {path:?}"))?;
    if !metadata.is_file() {
        bail!("encrypted vault secret must be a regular file")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("encrypted vault secret permissions are too broad")
        }
    }
    Ok(())
}

fn restrict_file_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restrict secret file permissions for {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn load_or_create_master_key(path: &Path) -> Result<[u8; 32]> {
    if path.exists() {
        reject_symlink(path)?;
        require_private_file(path)?;
        let mut key = [0_u8; 32];
        let mut file = std::fs::File::open(path).context("open encrypted vault master key")?;
        file.read_exact(&mut key)
            .context("read encrypted vault master key")?;
        if file.read(&mut [0_u8; 1])? != 0 {
            bail!("encrypted vault master key has an invalid length")
        }
        return Ok(key);
    }
    let mut key = [0_u8; 32];
    random_fill(&mut key).map_err(|_| anyhow::anyhow!("generate encrypted vault master key"))?;
    match private_create_new(path, &key) {
        Ok(()) => Ok(key),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            load_or_create_master_key(path)
        }
        Err(error) => Err(error).context("write encrypted vault master key"),
    }
}

fn private_create_new(path: &Path, value: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(value)?;
    file.sync_all()
}

fn atomic_private_write(path: &Path, value: &[u8]) -> Result<()> {
    let temporary = private_temporary_path(path, "secret.tmp")?;
    private_create_new(&temporary, value).context("write encrypted vault temporary secret")?;
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).context("activate encrypted vault secret");
    }
    Ok(())
}

fn private_temporary_path(path: &Path, extension: &str) -> Result<PathBuf> {
    let mut random = [0_u8; 16];
    random_fill(&mut random).map_err(|_| anyhow::anyhow!("generate secret temporary name"))?;
    let suffix = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(path.with_extension(format!("{extension}-{suffix}")))
}

/// Explicit macOS backend selection for unattended launchd accounts. Login Keychains may
/// require interaction which a system daemon cannot provide. Selection never falls back
/// after a Keychain error: an operator must deliberately configure the encrypted vault.
#[cfg(any(target_os = "macos", test))]
fn configured_macos_store(root: &Path, backend: Option<&str>) -> Box<dyn SecretStore> {
    match backend {
        None | Some("keychain") => Box::new(MacOsKeychainStore::new("app.homekhelper")),
        Some("encrypted-vault") => match EncryptedVaultStore::new(root) {
            Ok(store) => Box::new(store),
            Err(_) => Box::new(UnavailableSecretStore),
        },
        Some(_) => Box::new(UnavailableSecretStore),
    }
}

pub fn platform_default(root: impl AsRef<Path>) -> Box<dyn SecretStore> {
    #[cfg(target_os = "macos")]
    {
        let backend = match std::env::var("HOMEKHELPER_SECRET_BACKEND") {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => return Box::new(UnavailableSecretStore),
        };
        configured_macos_store(root.as_ref(), backend.as_deref())
    }
    #[cfg(target_os = "linux")]
    {
        let root = root.as_ref().to_owned();
        let systemd_creds = Command::new("systemd-creds")
            .arg("--version")
            .output()
            .map(|x| x.status.success())
            .unwrap_or(false);
        if systemd_creds && Path::new("/sys/class/tpm/tpm0").exists() {
            let primary = SystemdCredentialsStore::tpm2(root.clone());
            match EncryptedVaultStore::new(root) {
                Ok(fallback) => Box::new(FallbackSecretStore {
                    kind: primary.kind(),
                    primary: Box::new(primary),
                    fallback,
                }),
                Err(_) => Box::new(primary),
            }
        } else if systemd_creds {
            let primary = SystemdCredentialsStore::host_encrypted(root.clone());
            match EncryptedVaultStore::new(root) {
                Ok(fallback) => Box::new(FallbackSecretStore {
                    kind: primary.kind(),
                    primary: Box::new(primary),
                    fallback,
                }),
                Err(_) => Box::new(primary),
            }
        } else {
            match EncryptedVaultStore::new(root) {
                Ok(store) => Box::new(store),
                Err(_) => Box::new(UnavailableSecretStore),
            }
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

    fn temporary_vault_root() -> PathBuf {
        let mut suffix = [0_u8; 16];
        random_fill(&mut suffix).expect("random temporary vault suffix");
        std::env::temp_dir().join(format!(
            "homekhelper-secrets-test-{}",
            suffix
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ))
    }

    #[tokio::test]
    async fn unattended_macos_vault_requires_explicit_selection_and_persists_ciphertext() {
        let root = temporary_vault_root();
        assert!(matches!(
            configured_macos_store(&root, None).kind(),
            SecretBackendKind::MacOsKeychain
        ));
        assert!(!root.exists());
        let store = configured_macos_store(&root, Some("encrypted-vault"));
        assert!(matches!(store.kind(), SecretBackendKind::EncryptedVault));
        store
            .put("nodes", "identity", b"headless-secret-material")
            .await
            .unwrap();
        let payload = std::fs::read(root.join("nodes/identity.secret")).unwrap();
        assert!(
            !payload
                .windows(b"headless-secret-material".len())
                .any(|window| window == b"headless-secret-material")
        );
        drop(store);
        let reopened = configured_macos_store(&root, Some("encrypted-vault"));
        assert_eq!(
            reopened.get("nodes", "identity").await.unwrap().unwrap(),
            b"headless-secret-material"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn invalid_macos_backend_selection_does_not_create_or_downgrade_storage() {
        let root = temporary_vault_root();
        let store = configured_macos_store(&root, Some("plaintext"));
        assert!(store.put("nodes", "identity", b"secret").await.is_err());
        assert!(!root.exists());
    }

    struct FailingSecretStore;

    #[async_trait]
    impl SecretStore for FailingSecretStore {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::Unavailable
        }

        async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
            bail!("intentional primary-store failure")
        }

        async fn get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>> {
            bail!("intentional primary-store failure")
        }

        async fn delete(&self, _: &str, _: &str) -> Result<()> {
            bail!("intentional primary-store failure")
        }
    }

    struct StalePrimaryStore;

    #[async_trait]
    impl SecretStore for StalePrimaryStore {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::Unavailable
        }

        async fn put(&self, _: &str, _: &str, _: &[u8]) -> Result<()> {
            bail!("primary write is unavailable")
        }

        async fn get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>> {
            Ok(Some(b"stale primary secret".to_vec()))
        }

        async fn delete(&self, _: &str, _: &str) -> Result<()> {
            bail!("primary deletion is unavailable")
        }
    }

    struct RecoveringPrimaryStore(std::sync::Mutex<Option<Vec<u8>>>);

    #[async_trait]
    impl SecretStore for RecoveringPrimaryStore {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::EncryptedVault
        }

        async fn put(&self, _: &str, _: &str, secret: &[u8]) -> Result<()> {
            *self.0.lock().expect("recovering primary lock poisoned") = Some(secret.to_vec());
            Ok(())
        }

        async fn get(&self, _: &str, _: &str) -> Result<Option<Vec<u8>>> {
            Ok(self
                .0
                .lock()
                .expect("recovering primary lock poisoned")
                .clone())
        }

        async fn delete(&self, _: &str, _: &str) -> Result<()> {
            *self.0.lock().expect("recovering primary lock poisoned") = None;
            Ok(())
        }
    }

    #[tokio::test]
    async fn unavailable_platform_backend_uses_the_encrypted_vault_fallback() {
        let root = temporary_vault_root();
        let fallback = EncryptedVaultStore::new(&root).unwrap();
        let store = FallbackSecretStore {
            primary: Box::new(FailingSecretStore),
            fallback,
            kind: SecretBackendKind::EncryptedVault,
        };
        store
            .put("integration", "credential", b"not plaintext")
            .await
            .unwrap();
        assert_eq!(
            store.get("integration", "credential").await.unwrap(),
            Some(b"not plaintext".to_vec())
        );
        let stored = std::fs::read(root.join("integration/credential.secret")).unwrap();
        assert!(
            !stored
                .windows(b"not plaintext".len())
                .any(|part| part == b"not plaintext")
        );
        assert!(store.delete("integration", "credential").await.is_err());
        assert!(!root.join("integration/credential.secret").exists());
        assert!(store.get("integration", "credential").await.is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn fallback_copy_shadows_a_recovered_stale_primary_secret() {
        let root = temporary_vault_root();
        let fallback = EncryptedVaultStore::new(&root).unwrap();
        fallback
            .put("oidc", "client", b"new fallback secret")
            .await
            .unwrap();
        let store = FallbackSecretStore {
            primary: Box::new(StalePrimaryStore),
            fallback,
            kind: SecretBackendKind::EncryptedVault,
        };
        assert_eq!(
            store.get("oidc", "client").await.unwrap(),
            Some(b"new fallback secret".to_vec())
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn primary_recovery_removes_an_obsolete_fallback_shadow() {
        let root = temporary_vault_root();
        let fallback = EncryptedVaultStore::new(&root).unwrap();
        fallback
            .put("oidc", "client", b"old fallback")
            .await
            .unwrap();
        let store = FallbackSecretStore {
            primary: Box::new(RecoveringPrimaryStore(std::sync::Mutex::new(Some(
                b"stale primary".to_vec(),
            )))),
            fallback,
            kind: SecretBackendKind::EncryptedVault,
        };
        store.put("oidc", "client", b"new primary").await.unwrap();
        assert_eq!(
            store.get("oidc", "client").await.unwrap(),
            Some(b"new primary".to_vec())
        );
        assert!(!root.join("oidc/client.secret").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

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

    #[test]
    fn systemd_credentials_commands_use_a_fixed_minimal_environment() {
        let command =
            SystemdCredentialsStore::host_encrypted("/tmp/homekhelper-secrets-test").command();
        let environment: Vec<_> = command
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            environment,
            vec![
                ("LANG".into(), Some("C".into())),
                ("PATH".into(), Some("/usr/sbin:/usr/bin:/sbin:/bin".into())),
                ("SYSTEMD_CREDENTIAL_SECRET".into(), Some("auto".into())),
            ]
        );
    }

    #[tokio::test]
    async fn unavailable_store_fails_closed() {
        let store = UnavailableSecretStore;
        assert!(store.put("x", "y", b"secret").await.is_err());
        assert!(store.get("x", "y").await.is_err());
        assert!(store.delete("x", "y").await.is_err());
    }

    #[tokio::test]
    async fn encrypted_vault_round_trips_and_rejects_tampering() {
        let root = temporary_vault_root();
        let store = EncryptedVaultStore::new(&root).unwrap();
        store.put("oidc", "client", b"secret value").await.unwrap();
        assert_eq!(
            store.get("oidc", "client").await.unwrap(),
            Some(b"secret value".to_vec())
        );
        let path = root.join("oidc/client.secret");
        let mut ciphertext = std::fs::read(&path).unwrap();
        *ciphertext.last_mut().unwrap() ^= 1;
        std::fs::write(path, ciphertext).unwrap();
        assert!(store.get("oidc", "client").await.is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn encrypted_vault_rotates_a_secret_without_exposing_its_previous_value() {
        let root = temporary_vault_root();
        let store = EncryptedVaultStore::new(&root).unwrap();
        store.put("oidc", "client", b"old secret").await.unwrap();
        store.rotate("oidc", "client", b"new secret").await.unwrap();
        assert_eq!(
            store.get("oidc", "client").await.unwrap(),
            Some(b"new secret".to_vec())
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn encrypted_vault_recovers_a_missing_master_key_from_external_material() {
        let root = temporary_vault_root();
        let recovery_key = [9_u8; 32];
        let store = EncryptedVaultStore::new(&root).unwrap();
        store
            .put("oidc", "client", b"recoverable secret")
            .await
            .unwrap();
        store.configure_recovery_key(&recovery_key).unwrap();
        let recovery = std::fs::read(root.join(EncryptedVaultStore::RECOVERY_FILE)).unwrap();
        assert!(
            !recovery
                .windows(store.master_key.len())
                .any(|candidate| candidate == store.master_key)
        );
        std::fs::remove_file(root.join(EncryptedVaultStore::MASTER_KEY_FILE)).unwrap();

        let recovered = EncryptedVaultStore::recover(&root, &recovery_key).unwrap();
        assert_eq!(
            recovered.get("oidc", "client").await.unwrap(),
            Some(b"recoverable secret".to_vec())
        );
        assert!(EncryptedVaultStore::recover(&root, &recovery_key).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn encrypted_vault_recovery_rejects_tampered_material() {
        let root = temporary_vault_root();
        let recovery_key = [9_u8; 32];
        let store = EncryptedVaultStore::new(&root).unwrap();
        store.configure_recovery_key(&recovery_key).unwrap();
        let recovery = root.join(EncryptedVaultStore::RECOVERY_FILE);
        let mut ciphertext = std::fs::read(&recovery).unwrap();
        *ciphertext.last_mut().unwrap() ^= 1;
        std::fs::write(recovery, ciphertext).unwrap();
        std::fs::remove_file(root.join(EncryptedVaultStore::MASTER_KEY_FILE)).unwrap();
        assert!(EncryptedVaultStore::recover(&root, &recovery_key).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn encrypted_vault_rejects_unsafe_identifiers() {
        let root = temporary_vault_root();
        let store = EncryptedVaultStore::new(&root).unwrap();
        assert!(store.put("../oidc", "client", b"secret").await.is_err());
        assert!(store.put("oidc", "client/name", b"secret").await.is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn encrypted_vault_refuses_broad_secret_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let root = temporary_vault_root();
        let store = EncryptedVaultStore::new(&root).unwrap();
        store.put("oidc", "client", b"secret").await.unwrap();
        let path = root.join("oidc/client.secret");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(store.get("oidc", "client").await.is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn encrypted_vault_refuses_broad_directory_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let root = temporary_vault_root();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(EncryptedVaultStore::new(&root).is_err());
        std::fs::remove_dir_all(root).unwrap();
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
