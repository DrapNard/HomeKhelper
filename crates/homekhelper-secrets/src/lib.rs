use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use getrandom::fill as random_fill;
use homekhelper_privileged::TpmCredentialClient;
use serde::Serialize;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

/// Copy bytes exposed by an owned foreign data object.
///
/// # Safety
/// If `bytes` is non-null and `length` is positive, it must point to at least `length` initialized
/// bytes that remain alive for the duration of this call. Null pointers and non-positive lengths
/// are checked and rejected or handled without dereferencing them.
#[cfg(any(target_os = "macos", test))]
unsafe fn copy_foreign_bytes(bytes: *const u8, length: isize) -> Result<Vec<u8>> {
    if length < 0 {
        bail!("foreign data returned a negative byte length")
    }
    let length =
        usize::try_from(length).context("foreign data length does not fit this platform")?;
    if length == 0 {
        return Ok(Vec::new());
    }
    if bytes.is_null() {
        bail!("foreign data returned a null byte pointer")
    }
    // SAFETY: the caller guarantees the non-null pointer covers `length` initialized bytes and
    // remains valid until this immediate copy completes.
    Ok(unsafe { std::slice::from_raw_parts(bytes, length) }.to_vec())
}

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
            // SAFETY: the ownership invariant above guarantees `self.0` is a live owned CF value.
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
        // SAFETY: the CString is NUL-terminated and remains alive while CoreFoundation copies it.
        let raw = unsafe {
            CFStringCreateWithCString(ptr::null(), value.as_ptr(), K_CF_STRING_ENCODING_UTF8)
        };
        CfOwned::new(raw, "CFStringCreateWithCString")
    }

    fn cf_data(value: &[u8]) -> Result<CfOwned> {
        let length = isize::try_from(value.len()).context("secret is too large for Keychain")?;
        // SAFETY: the slice pointer is valid for `length` bytes; CFDataCreate copies it synchronously.
        let raw = unsafe { CFDataCreate(ptr::null(), value.as_ptr(), length) };
        CfOwned::new(raw, "CFDataCreate")
    }

    fn dictionary() -> Result<CfOwned> {
        // SAFETY: null callbacks select CoreFoundation's standard callbacks, and the dictionary
        // only receives values kept alive by `CfOwned` until the synchronous call completes.
        let raw = unsafe { CFDictionaryCreateMutable(ptr::null(), 0, ptr::null(), ptr::null()) };
        CfOwned::new(raw, "CFDictionaryCreateMutable")
    }

    fn set(dictionary: &CfOwned, key: CfTypeRef, value: CfTypeRef) {
        // SAFETY: the dictionary, key and value are live CF objects for this synchronous mutation.
        unsafe { CFDictionarySetValue(dictionary.as_ref() as _, key, value) };
    }

    fn query(service: &str, account: &str) -> Result<(CfOwned, CfOwned, CfOwned)> {
        let service = cf_string(service)?;
        let account = cf_string(account)?;
        let query = dictionary()?;
        // SAFETY: the constants are process-lifetime CF objects; both values remain owned until
        // this synchronous dictionary mutation has completed.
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
        // SAFETY: `updates` and `secret` own the dictionary and value for the full call.
        unsafe { set(&updates, kSecValueData, secret.as_ref()) };
        // SAFETY: the query and update dictionaries remain alive and contain valid CF values.
        let updated = unsafe { SecItemUpdate(query.as_ref(), updates.as_ref()) };
        if updated == 0 {
            return Ok(());
        }
        if updated != ERR_SEC_ITEM_NOT_FOUND {
            return status("SecItemUpdate", updated);
        }

        let attributes = dictionary()?;
        // SAFETY: each referenced constant or CF value remains alive through the synchronous add.
        unsafe {
            set(&attributes, kSecClass, kSecClassGenericPassword);
            set(&attributes, kSecAttrService, _service.as_ref());
            set(&attributes, kSecAttrAccount, _account.as_ref());
            set(&attributes, kSecValueData, secret.as_ref());
        }
        // SAFETY: `attributes` owns a valid query dictionary; a null result pointer requests no
        // returned item and is permitted by SecItemAdd.
        let added = unsafe { SecItemAdd(attributes.as_ref(), ptr::null_mut()) };
        if added == ERR_SEC_DUPLICATE_ITEM {
            // A concurrent writer created the item between update and add; update it once.
            // SAFETY: both dictionaries remain alive and valid for this synchronous retry.
            return status("SecItemUpdate after concurrent add", unsafe {
                SecItemUpdate(query.as_ref(), updates.as_ref())
            });
        }
        status("SecItemAdd", added)
    }

    pub fn get(service: &str, account: &str) -> Result<Option<Vec<u8>>> {
        let (query, _service, _account) = query(service, account)?;
        // SAFETY: both constants are immutable process-lifetime CoreFoundation objects and
        // `query` remains alive throughout the mutations and subsequent Security.framework call.
        unsafe {
            set(&query, kSecReturnData, kCFBooleanTrue);
            set(&query, kSecMatchLimit, kSecMatchLimitOne);
        }
        let mut result = ptr::null();
        // SAFETY: `query` is a valid live dictionary and `result` points to writable storage for
        // the returned CF object reference.
        let found = unsafe { SecItemCopyMatching(query.as_ref(), &mut result) };
        if found == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(None);
        }
        status("SecItemCopyMatching", found)?;
        let data = CfOwned::new(result, "SecItemCopyMatching result")?;
        // SAFETY: successful SecItemCopyMatching with kSecReturnData returns a CFData object.
        let length = unsafe { CFDataGetLength(data.as_ref()) };
        if length < 0 {
            bail!("Keychain returned a negative data length")
        }
        // SAFETY: `data` is a live CFData object owned until the bytes are copied below.
        let bytes = unsafe { CFDataGetBytePtr(data.as_ref()) };
        // SAFETY: CFData remains owned by `data`; CoreFoundation guarantees the returned byte
        // pointer covers the reported positive length. The helper handles the zero-length case.
        let value = unsafe { super::copy_foreign_bytes(bytes, length) }?;
        Ok(Some(value))
    }

    pub fn delete(service: &str, account: &str) -> Result<()> {
        let (query, _service, _account) = query(service, account)?;
        // SAFETY: `query` owns a valid dictionary whose values remain alive for this call.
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
    LinuxRecoverableTpmVault,
    EncryptedVault,
    Unavailable,
}

/// Narrow TPM credential bridge supplied by the root-owned privileged helper. It accepts only
/// transient bytes and returns ciphertext/plaintext; it has no filesystem or command surface.
pub trait TpmCredentialProvider: Send + Sync {
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>>;
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>>;
}

#[cfg(target_os = "linux")]
struct UnixSocketTpmCredentialProvider(TpmCredentialClient);

#[cfg(target_os = "linux")]
impl TpmCredentialProvider for UnixSocketTpmCredentialProvider {
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.0.encrypt(plaintext)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.0.decrypt(ciphertext)
    }
}

fn default_tpm_credential_provider() -> Option<Arc<dyn TpmCredentialProvider>> {
    #[cfg(target_os = "linux")]
    {
        Some(Arc::new(UnixSocketTpmCredentialProvider(
            TpmCredentialClient::new("/run/homekhelper/privileged.sock"),
        )))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Return whether Linux backend selection would choose TPM-backed systemd credentials.
/// Keep import/recovery preflights on the same check as [`platform_default`].
pub fn linux_tpm_credentials_backend_detected() -> bool {
    #[cfg(target_os = "linux")]
    {
        // Backend selection only needs to know whether the packaged helper is present. Executing
        // it here used to make the unprivileged daemon probe `systemd-creds --version`, which
        // both crossed the SELinux execute boundary and duplicated work: actual TPM operations
        // are delegated to the privileged helper. Inspect the fixed distro paths instead.
        let systemd_creds_available = [
            Path::new("/usr/bin/systemd-creds"),
            Path::new("/bin/systemd-creds"),
        ]
        .into_iter()
        .any(is_executable_file);
        systemd_creds_available && Path::new("/sys/class/tpm/tpm0").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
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
        || v == "."
        || v == ".."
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
#[derive(Clone)]
pub struct SystemdCredentialsStore {
    root: PathBuf,
    with_key: &'static str,
    kind: SecretBackendKind,
    tpm_provider: Option<Arc<dyn TpmCredentialProvider>>,
}
impl SystemdCredentialsStore {
    const MAX_PLAINTEXT_BYTES: usize = 128 * 1024;
    const MAX_CIPHERTEXT_BYTES: u64 = 256 * 1024;
    pub fn tpm2(root: impl Into<PathBuf>) -> Self {
        Self::tpm2_with_provider(root, default_tpm_credential_provider())
    }

    pub fn tpm2_with_provider(
        root: impl Into<PathBuf>,
        provider: Option<Arc<dyn TpmCredentialProvider>>,
    ) -> Self {
        Self {
            root: root.into(),
            with_key: "tpm2",
            kind: SecretBackendKind::LinuxTpm2Vault,
            tpm_provider: provider,
        }
    }
    pub fn host_encrypted(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            with_key: "host",
            kind: SecretBackendKind::EncryptedVault,
            tpm_provider: None,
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

    fn put_blocking(&self, ns: &str, key: &str, secret: &[u8]) -> Result<()> {
        if secret.len() > Self::MAX_PLAINTEXT_BYTES {
            bail!("secret exceeds the TPM credential size limit")
        }
        let path = self.path(ns, key)?;
        create_private_directory(&self.root)?;
        let parent = path.parent().context("credential has no parent")?;
        create_private_directory(parent)?;
        reject_symlink(&path)?;
        let tmp = private_temporary_path(&path, "cred.tmp")?;
        if let Some(provider) = &self.tpm_provider {
            let mut encrypted = provider.encrypt(secret)?;
            if encrypted.len() as u64 > Self::MAX_CIPHERTEXT_BYTES {
                encrypted.zeroize();
                bail!("TPM credential ciphertext exceeds its size limit")
            }
            private_create_new(&tmp, &encrypted)?;
            encrypted.zeroize();
            restrict_file_permissions(&tmp)?;
            require_private_file(&tmp)?;
            std::fs::rename(tmp, path)?;
            return Ok(());
        }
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
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        if let Err(error) = encrypt_systemd_credential(&mut child, secret) {
            let _ = std::fs::remove_file(&tmp);
            return Err(error);
        }
        reject_symlink(&tmp)?;
        restrict_file_permissions(&tmp)?;
        require_private_file(&tmp)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    fn get_blocking(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
        let path = self.path(ns, key)?;
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(self.decrypt_credential_file(&path)?))
    }

    /// Export all decryptable machine credentials and encrypted-vault fallback records into an
    /// explicitly requested recovery package. A decryptor is injectable internally so tests never
    /// invoke systemd-creds or touch the host TPM.
    pub fn export_recovery_package(
        &self,
        destination: impl AsRef<Path>,
        recovery_key: &[u8; 32],
    ) -> Result<usize> {
        export_recovery_package_with(&self.root, destination.as_ref(), recovery_key, |path| {
            self.decrypt_credential_file(path)
        })
    }

    fn decrypt_credential_file(&self, path: &Path) -> Result<Vec<u8>> {
        reject_symlink(path)?;
        require_private_file(path)?;
        if let Some(provider) = &self.tpm_provider {
            let mut ciphertext = read_private_bounded(path, Self::MAX_CIPHERTEXT_BYTES)?;
            let plaintext = provider.decrypt(&ciphertext);
            ciphertext.zeroize();
            return plaintext;
        }
        let child = self
            .command()
            .args([
                "decrypt",
                path.to_str().context("credential path is not UTF-8")?,
                "-",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("start systemd-creds decrypt")?;
        read_bounded_decrypt_output(child, MAX_RECOVERY_RECORD_BYTES)
    }
}

/// Linux vault whose data-encryption key is wrapped independently by the local TPM and by an
/// operator-held recovery key. This is an explicit backend; legacy `.cred` stores are never
/// converted implicitly.
pub struct RecoverableTpmVaultStore {
    vault: EncryptedVaultStore,
}

impl RecoverableTpmVaultStore {
    const DIRECTORY: &'static str = ".homekhelper-recoverable-v1";
    const HOST_STORE: &'static str = "host";
    const HOST_NAMESPACE: &'static str = "vault";
    const HOST_KEY: &'static str = "data-key";
    const RECOVERY_FILE: &'static str = "recovery.key";
    const FORMAT_FILE: &'static str = "format";
    const FORMAT: &'static [u8] = b"homekhelper-recoverable-tpm-v1\n";
    const RECOVERY_AAD: &'static [u8] = b"homekhelper-recoverable-tpm-key-v1";

    pub fn is_recoverable_root(root: impl AsRef<Path>) -> bool {
        match std::fs::symlink_metadata(root.as_ref().join(Self::DIRECTORY)) {
            // Do not follow the format marker: even a dangling symlink means the recoverable
            // format was selected or tampered with and must make backend selection fail closed.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Ok(_) | Err(_) => true,
        }
    }

    /// Create an empty recoverable vault. The destination must be absent; the key itself is
    /// generated in memory and published only through its TPM and recovery wrappers.
    pub fn initialize(destination: impl AsRef<Path>, recovery_key: &[u8; 32]) -> Result<Self> {
        Self::initialize_with_tpm_provider(
            destination,
            recovery_key,
            default_tpm_credential_provider(),
        )
    }

    pub fn initialize_with_tpm_provider(
        destination: impl AsRef<Path>,
        recovery_key: &[u8; 32],
        tpm_provider: Option<Arc<dyn TpmCredentialProvider>>,
    ) -> Result<Self> {
        let write_provider = tpm_provider.clone();
        let verify_provider = tpm_provider.clone();
        Self::initialize_with_host_wrapper(
            destination,
            recovery_key,
            |wrapper_root, key| {
                SystemdCredentialsStore::tpm2_with_provider(wrapper_root, write_provider)
                    .put_blocking(Self::HOST_NAMESPACE, Self::HOST_KEY, key)
            },
            |root, key| {
                Self::verify_recovery_wrapper_with_tpm_provider(root, key, verify_provider.clone())
            },
        )
    }

    fn initialize_with_host_wrapper<F>(
        destination: impl AsRef<Path>,
        recovery_key: &[u8; 32],
        write_host_wrapper: F,
        verify_wrappers: impl Fn(&Path, &[u8; 32]) -> Result<()>,
    ) -> Result<Self>
    where
        F: FnOnce(&Path, &[u8; 32]) -> Result<()>,
    {
        let destination = destination.as_ref();
        reject_symlink(destination)?;
        if destination.exists() {
            bail!("recoverable vault destination already exists")
        }
        let parent = destination
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.is_dir() {
            bail!("recoverable vault parent directory does not exist")
        }
        let stage = unique_sibling_path(destination, "recoverable-vault")?;
        create_private_staging_directory(&stage)?;
        let mut master_key = Zeroizing::new([0_u8; 32]);
        random_fill(&mut master_key[..])
            .map_err(|_| anyhow::anyhow!("generate recoverable vault data key"))?;
        let result =
            Self::write_wrappers_with(&stage, &master_key, recovery_key, write_host_wrapper)
                .and_then(|()| verify_wrappers(&stage, recovery_key))
                .and_then(|()| sync_directory_tree(&stage));
        if let Err(error) = result {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(error).context("initialize recoverable TPM vault");
        }
        if let Err(error) = publish_directory_noreplace(&stage, destination) {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(error).context("publish recoverable TPM vault");
        }
        sync_parent_directory(destination)?;
        Ok(Self {
            vault: EncryptedVaultStore::from_master_key(destination.to_owned(), &master_key),
        })
    }

    /// Open by unwrapping the data key with this machine's TPM. Recovery material is not needed
    /// during normal operation; a missing or invalid host wrapper fails closed.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        Self::open_with_tpm_provider(root, default_tpm_credential_provider())
    }

    pub fn open_with_tpm_provider(
        root: impl Into<PathBuf>,
        tpm_provider: Option<Arc<dyn TpmCredentialProvider>>,
    ) -> Result<Self> {
        let root = root.into();
        Self::verify_format(&root)?;
        let wrapper_root = root.join(Self::DIRECTORY).join(Self::HOST_STORE);
        let host = SystemdCredentialsStore::tpm2_with_provider(&wrapper_root, tpm_provider.clone());
        let host_key_bytes = Zeroizing::new(
            host.decrypt_credential_file(
                &wrapper_root
                    .join(Self::HOST_NAMESPACE)
                    .join(format!("{}.cred", Self::HOST_KEY)),
            )?,
        );
        let master_key: [u8; 32] = host_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("TPM-wrapped vault key has an invalid length"))?;
        let master_key = Zeroizing::new(master_key);
        let store = Self {
            vault: EncryptedVaultStore::from_master_key(root, &master_key),
        };
        Ok(store)
    }

    /// Open after loss of the source TPM using independent recovery material. This does not
    /// create a replacement TPM wrapper; use `restore_from_package` on the replacement host to
    /// stage and publish a new TPM-bound store.
    pub fn open_with_recovery_key(
        root: impl Into<PathBuf>,
        recovery_key: &[u8; 32],
    ) -> Result<Self> {
        let root = root.into();
        Self::verify_recovery_format(&root)?;
        let wrapper = Self::read_recovery_wrapper(&root)?;
        let master_key = Self::unwrap_recovery_key(&wrapper, recovery_key)?;
        Ok(Self {
            vault: EncryptedVaultStore::from_master_key(root, &master_key),
        })
    }

    /// Export a portable encrypted snapshot. The supplied key must unwrap the live recovery
    /// wrapper, preventing an accidental export under unrelated or mistyped recovery material.
    pub fn export_recovery_package(
        &self,
        destination: impl AsRef<Path>,
        recovery_key: &[u8; 32],
    ) -> Result<usize> {
        let wrapper = Self::read_recovery_wrapper(&self.vault.root)?;
        let unwrapped = Self::unwrap_recovery_key(&wrapper, recovery_key)?;
        if unwrapped[..] != self.vault.master_key[..] {
            bail!("recovery key does not match the configured recoverable vault")
        }
        self.vault
            .export_recovery_package(destination, recovery_key)
    }

    /// Restore an encrypted package into a fresh vault and wrap its DEK to the replacement
    /// machine's TPM before publication. Existing destinations and source packages are preserved.
    pub fn restore_from_package(
        package: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        recovery_key: &[u8; 32],
    ) -> Result<usize> {
        Self::restore_from_package_with_tpm_provider(
            package,
            destination,
            recovery_key,
            default_tpm_credential_provider(),
        )
    }

    pub fn restore_from_package_with_tpm_provider(
        package: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        recovery_key: &[u8; 32],
        tpm_provider: Option<Arc<dyn TpmCredentialProvider>>,
    ) -> Result<usize> {
        let write_provider = tpm_provider.clone();
        let verify_provider = tpm_provider;
        Self::restore_from_package_with(
            package,
            destination,
            recovery_key,
            |wrapper_root, key| {
                SystemdCredentialsStore::tpm2_with_provider(wrapper_root, write_provider)
                    .put_blocking(Self::HOST_NAMESPACE, Self::HOST_KEY, key)
            },
            |root, key| {
                Self::verify_recovery_wrapper_with_tpm_provider(root, key, verify_provider.clone())
            },
        )
    }

    fn restore_from_package_with<F>(
        package: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        recovery_key: &[u8; 32],
        write_host_wrapper: F,
        verify_wrappers: impl Fn(&Path, &[u8; 32]) -> Result<()>,
    ) -> Result<usize>
    where
        F: FnOnce(&Path, &[u8; 32]) -> Result<()>,
    {
        let package = package.as_ref();
        let destination = destination.as_ref();
        let (master_key, records) =
            EncryptedVaultStore::verify_recovery_package(package, recovery_key)?;
        reject_symlink(destination)?;
        if destination.exists() {
            bail!("recoverable vault destination already exists; refusing overwrite")
        }
        let parent = destination
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.is_dir() {
            bail!("recoverable vault parent directory does not exist")
        }
        let stage = unique_sibling_path(destination, "recoverable-restore")?;
        create_private_staging_directory(&stage)?;
        let result = (|| -> Result<()> {
            Self::write_wrappers_with(&stage, &master_key, recovery_key, write_host_wrapper)?;
            verify_wrappers(&stage, recovery_key)?;
            for record in &records {
                let source = package
                    .join(&record.namespace)
                    .join(format!("{}.secret", record.key));
                let bytes = read_private_bounded(&source, record.ciphertext_len)?;
                if bytes.len() as u64 != record.ciphertext_len {
                    bail!("recovery package record length does not match its manifest")
                }
                let directory = stage.join(&record.namespace);
                create_private_directory(&directory)?;
                private_create_new(&directory.join(format!("{}.secret", record.key)), &bytes)?;
            }
            let staged = EncryptedVaultStore::from_master_key(stage.clone(), &master_key);
            for record in &records {
                let mut value = staged
                    .get_sync(&record.namespace, &record.key)?
                    .context("recovered vault record is missing")?;
                value.zeroize();
            }
            sync_directory_tree(&stage)
        })();
        if let Err(error) = result {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(error).context("stage recoverable TPM vault restore");
        }
        if let Err(error) = publish_directory_noreplace(&stage, destination) {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(error).context("publish recoverable TPM vault restore");
        }
        sync_parent_directory(destination)?;
        Ok(records.len())
    }

    /// Change the recovery wrapper after validating the current key. The host TPM wrapper and
    /// encrypted secret records do not change; atomic replacement means either key remains valid
    /// if interrupted.
    pub fn rotate_recovery_key(
        root: impl AsRef<Path>,
        old_key: &[u8; 32],
        new_key: &[u8; 32],
    ) -> Result<()> {
        if old_key == new_key {
            bail!("new recovery key must differ from the old recovery key")
        }
        let root = root.as_ref();
        // Rotation must remain possible after the source TPM is lost. The authenticated recovery
        // wrapper is sufficient to prove the old key and preserve the DEK; requiring the host
        // wrapper here would make the recovery path depend on the failed TPM.
        Self::verify_recovery_format(root)?;
        let wrapper = Self::read_recovery_wrapper(root)?;
        let master_key = Self::unwrap_recovery_key(&wrapper, old_key)?;
        let replacement = recovery_envelope_with_aad(&master_key, new_key, Self::RECOVERY_AAD)?;
        let verified_replacement = Self::unwrap_recovery_key(&replacement, new_key)?;
        if verified_replacement[..] != master_key[..] {
            bail!("replacement recovery wrapper does not preserve the vault key")
        }
        let path = root.join(Self::DIRECTORY).join(Self::RECOVERY_FILE);
        atomic_private_write(&path, &replacement)?;
        let published = Self::read_recovery_wrapper(root)?;
        let published_key = Self::unwrap_recovery_key(&published, new_key)?;
        if published_key[..] != master_key[..] {
            bail!("published recovery wrapper does not preserve the vault key")
        }
        Ok(())
    }

    /// Rebind the existing vault DEK to the current machine's TPM after a TPM loss or host
    /// replacement. The authenticated recovery wrapper remains usable throughout; secret
    /// records and the recovery wrapper are not rewritten.
    pub fn rebind_tpm_wrapper(root: impl AsRef<Path>, recovery_key: &[u8; 32]) -> Result<()> {
        Self::rebind_tpm_wrapper_with_provider(
            root,
            recovery_key,
            default_tpm_credential_provider(),
        )
    }

    pub fn rebind_tpm_wrapper_with_provider(
        root: impl AsRef<Path>,
        recovery_key: &[u8; 32],
        tpm_provider: Option<Arc<dyn TpmCredentialProvider>>,
    ) -> Result<()> {
        let root = root.as_ref();
        Self::verify_recovery_format(root)?;
        let recovery_wrapper = Self::read_recovery_wrapper(root)?;
        let master_key = Self::unwrap_recovery_key(&recovery_wrapper, recovery_key)?;

        let host_root = root.join(Self::DIRECTORY).join(Self::HOST_STORE);
        // Keep transient files outside the exact-entry-checked format directory. A crash during
        // staging must not make the still-recoverable vault fail its format check.
        let stage = unique_sibling_path(root, "tpm-rebind")?;
        create_private_staging_directory(&stage)?;
        let staged = (|| -> Result<Vec<u8>> {
            let host = SystemdCredentialsStore::tpm2_with_provider(&stage, tpm_provider.clone());
            host.put_blocking(Self::HOST_NAMESPACE, Self::HOST_KEY, master_key.as_slice())?;
            let staged_path = stage
                .join(Self::HOST_NAMESPACE)
                .join(format!("{}.cred", Self::HOST_KEY));
            let staged_key = Zeroizing::new(host.decrypt_credential_file(&staged_path)?);
            if staged_key.as_slice() != master_key.as_slice() {
                bail!("new TPM wrapper does not preserve the recoverable vault key")
            }
            read_private_bounded(&staged_path, SystemdCredentialsStore::MAX_CIPHERTEXT_BYTES)
        })();
        let _ = std::fs::remove_dir_all(&stage);
        let ciphertext = staged?;

        let destination = host_root
            .join(Self::HOST_NAMESPACE)
            .join(format!("{}.cred", Self::HOST_KEY));
        let previous_wrapper = match std::fs::symlink_metadata(&destination) {
            Ok(_) => Some(read_private_bounded(
                &destination,
                SystemdCredentialsStore::MAX_CIPHERTEXT_BYTES,
            )?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error).context("inspect existing TPM wrapper"),
        };
        create_private_directory(destination.parent().context("TPM wrapper has no parent")?)?;
        if let Err(publish_error) = atomic_private_write(&destination, &ciphertext) {
            if let Err(rollback_error) =
                restore_previous_tpm_wrapper(&destination, previous_wrapper.as_deref())
            {
                return Err(publish_error).context(format!(
                    "publish replacement TPM wrapper failed and rollback also failed: {rollback_error:#}"
                ));
            }
            return Err(publish_error).context("publish replacement TPM wrapper");
        }

        // Verify the published wrapper against both the new TPM and the independent recovery
        // wrapper. If verification fails, restore the previous wrapper rather than discarding a
        // still-usable TPM binding. Recovery-key access remains available either way.
        if let Err(verify_error) =
            Self::verify_recovery_wrapper_with_tpm_provider(root, recovery_key, tpm_provider)
        {
            if let Err(rollback_error) =
                restore_previous_tpm_wrapper(&destination, previous_wrapper.as_deref())
            {
                return Err(verify_error).context(format!(
                    "verify rebound TPM and recovery wrappers failed and rollback also failed: {rollback_error:#}"
                ));
            }
            return Err(verify_error).context("verify rebound TPM and recovery wrappers");
        }
        Ok(())
    }

    pub fn verify_recovery_wrapper(root: impl AsRef<Path>, recovery_key: &[u8; 32]) -> Result<()> {
        Self::verify_recovery_wrapper_with_tpm_provider(
            root,
            recovery_key,
            default_tpm_credential_provider(),
        )
    }

    pub fn verify_recovery_wrapper_with_tpm_provider(
        root: impl AsRef<Path>,
        recovery_key: &[u8; 32],
        tpm_provider: Option<Arc<dyn TpmCredentialProvider>>,
    ) -> Result<()> {
        let root = root.as_ref();
        Self::verify_format(root)?;
        let wrapper = Self::read_recovery_wrapper(root)?;
        let recovery_key_bytes = Self::unwrap_recovery_key(&wrapper, recovery_key)?;
        let host_root = root.join(Self::DIRECTORY).join(Self::HOST_STORE);
        let host = SystemdCredentialsStore::tpm2_with_provider(&host_root, tpm_provider);
        let host_key_bytes = Zeroizing::new(
            host.decrypt_credential_file(
                &host_root
                    .join(Self::HOST_NAMESPACE)
                    .join(format!("{}.cred", Self::HOST_KEY)),
            )?,
        );
        let host_key: [u8; 32] = host_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("TPM-wrapped vault key has an invalid length"))?;
        let host_key = Zeroizing::new(host_key);
        if recovery_key_bytes[..] != host_key[..] {
            bail!("TPM and recovery wrappers do not contain the same vault key")
        }
        Ok(())
    }

    fn write_wrappers_with<F>(
        root: &Path,
        master_key: &[u8; 32],
        recovery_key: &[u8; 32],
        write_host_wrapper: F,
    ) -> Result<()>
    where
        F: FnOnce(&Path, &[u8; 32]) -> Result<()>,
    {
        let wrapper_root = root.join(Self::DIRECTORY).join(Self::HOST_STORE);
        create_private_directory(&wrapper_root)?;
        write_host_wrapper(&wrapper_root, master_key)?;
        let recovery_path = root.join(Self::DIRECTORY).join(Self::RECOVERY_FILE);
        let recovery = recovery_envelope_with_aad(master_key, recovery_key, Self::RECOVERY_AAD)?;
        atomic_private_write(&recovery_path, &recovery)?;
        private_create_new(
            &root.join(Self::DIRECTORY).join(Self::FORMAT_FILE),
            Self::FORMAT,
        )?;
        Ok(())
    }

    fn verify_format(root: &Path) -> Result<()> {
        Self::verify_format_inner(root, false)
    }

    fn verify_recovery_format(root: &Path) -> Result<()> {
        Self::verify_format_inner(root, true)
    }

    fn verify_format_inner(root: &Path, allow_missing_host_wrapper: bool) -> Result<()> {
        reject_symlink(root)?;
        require_private_directory(root)?;
        let directory = root.join(Self::DIRECTORY);
        reject_symlink(&directory)?;
        require_private_directory(&directory)?;
        require_exact_entries(
            &directory,
            &[Self::HOST_STORE, Self::RECOVERY_FILE, Self::FORMAT_FILE],
        )?;
        let host_root = directory.join(Self::HOST_STORE);
        let namespace = host_root.join(Self::HOST_NAMESPACE);
        if host_root.exists() {
            require_private_directory(&host_root)?;
            require_exact_entries(&host_root, &[Self::HOST_NAMESPACE])?;
            if namespace.exists() {
                require_private_directory(&namespace)?;
                let host_key_path = namespace.join(format!("{}.cred", Self::HOST_KEY));
                if host_key_path.exists() {
                    require_exact_entries(&namespace, &["data-key.cred"])?;
                    require_private_file(&host_key_path)?;
                } else if allow_missing_host_wrapper {
                    require_exact_entries(&namespace, &[])?;
                } else {
                    bail!("recoverable vault TPM wrapper is missing")
                }
            } else if allow_missing_host_wrapper {
                require_exact_entries(&host_root, &[])?;
            } else {
                bail!("recoverable vault TPM wrapper namespace is missing")
            }
        } else if !allow_missing_host_wrapper {
            bail!("recoverable vault TPM wrapper directory is missing")
        }
        require_private_file(&directory.join(Self::RECOVERY_FILE))?;
        let format = read_private_bounded(&directory.join(Self::FORMAT_FILE), 128)?;
        if format != Self::FORMAT {
            bail!("recoverable vault format is unsupported or malformed")
        }
        Ok(())
    }

    fn read_recovery_wrapper(root: &Path) -> Result<Vec<u8>> {
        let path = root.join(Self::DIRECTORY).join(Self::RECOVERY_FILE);
        read_private_bounded(&path, 4096)
    }

    fn unwrap_recovery_key(wrapper: &[u8], recovery_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let plaintext = open_recovery_data_with_aad(wrapper, recovery_key, Self::RECOVERY_AAD)?;
        let key: [u8; 32] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("recoverable vault key has an invalid length"))?;
        Ok(Zeroizing::new(key))
    }
}

fn require_exact_entries(directory: &Path, expected: &[&str]) -> Result<()> {
    let mut actual = std::fs::read_dir(directory)
        .with_context(|| format!("list recoverable vault directory {directory:?}"))?
        .map(|entry| {
            let entry = entry?;
            let metadata = std::fs::symlink_metadata(entry.path())?;
            if metadata.file_type().is_symlink() {
                bail!("recoverable vault paths must not be symbolic links")
            }
            entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("recoverable vault path is not UTF-8"))
        })
        .collect::<Result<Vec<_>>>()?;
    actual.sort_unstable();
    let mut expected = expected
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<Vec<_>>();
    expected.sort_unstable();
    if actual != expected {
        bail!("recoverable vault directory contains missing or unsupported entries")
    }
    Ok(())
}

#[async_trait]
impl SecretStore for RecoverableTpmVaultStore {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::LinuxRecoverableTpmVault
    }
    async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
        self.vault.put(namespace, key, secret).await
    }
    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        self.vault.get(namespace, key).await
    }
    async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        self.vault.delete(namespace, key).await
    }
}
#[async_trait]
impl SecretStore for SystemdCredentialsStore {
    fn kind(&self) -> SecretBackendKind {
        self.kind.clone()
    }
    async fn put(&self, ns: &str, key: &str, secret: &[u8]) -> Result<()> {
        let permit = credential_worker_semaphore()
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("SecretStore worker capacity is unavailable"))?;
        let store = self.clone();
        let namespace = ns.to_owned();
        let key = key.to_owned();
        let secret = Zeroizing::new(secret.to_vec());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.put_blocking(&namespace, &key, &secret)
        })
        .await
        .context("systemd-creds encryption worker terminated unexpectedly")?
    }
    async fn get(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
        let permit = credential_worker_semaphore()
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("SecretStore worker capacity is unavailable"))?;
        let store = self.clone();
        let namespace = ns.to_owned();
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            store.get_blocking(&namespace, &key)
        })
        .await
        .context("systemd-creds decryption worker terminated unexpectedly")?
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
#[cfg(test)]
struct FallbackSecretStore {
    primary: Box<dyn SecretStore>,
    fallback: EncryptedVaultStore,
    kind: SecretBackendKind,
}

#[cfg(test)]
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
    // The vault key lives for the store's lifetime and is erased when the store is dropped.
    // It must never be serialized or exposed through SecretStore's public interface.
    master_key: Zeroizing<[u8; 32]>,
}

impl EncryptedVaultStore {
    const MASTER_KEY_FILE: &'static str = ".homekhelper-vault-key";
    const RECOVERY_FILE: &'static str = ".homekhelper-vault-recovery";
    const NONCE_LENGTH: usize = 24;
    const RECOVERY_AAD: &'static [u8] = b"homekhelper-vault-recovery-v1";
    const PACKAGE_MANIFEST: &'static str = ".homekhelper-vault-manifest";
    const PACKAGE_AAD: &'static [u8] = b"homekhelper-vault-recovery-package-v1";

    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        create_private_directory(&root)?;
        let master_key = load_or_create_master_key(&root, &root.join(Self::MASTER_KEY_FILE))?;
        Ok(Self { root, master_key })
    }

    fn from_master_key(root: PathBuf, master_key: &[u8; 32]) -> Self {
        Self {
            root,
            master_key: Zeroizing::new(*master_key),
        }
    }

    fn new_ephemeral(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        create_private_staging_directory(&root)?;
        let mut master_key = Zeroizing::new([0_u8; 32]);
        random_fill(&mut master_key[..])
            .map_err(|_| anyhow::anyhow!("generate ephemeral recovery vault key"))?;
        Ok(Self { root, master_key })
    }

    /// Open an existing vault without creating a directory or master key. This is used by the
    /// explicit recovery export command so a typo cannot silently initialize a different vault.
    pub fn open_existing(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        reject_symlink(&root)?;
        let metadata = std::fs::metadata(&root).context("inspect encrypted vault directory")?;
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
        let master_path = root.join(Self::MASTER_KEY_FILE);
        // Recovery/export must never initialize a missing or concurrently removed key. The
        // normal constructor is allowed to create one; opening an existing vault is read-only.
        let master_key = load_existing_master_key(&master_path)?;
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
        XChaCha20Poly1305::new_from_slice(&self.master_key[..])
            .map_err(|_| anyhow::anyhow!("initialize encrypted vault"))
    }

    fn put_sync(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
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

    fn get_sync(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        let path = self.path(namespace, key)?;
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("encrypted vault path must not be a symbolic link")
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("inspect encrypted vault secret"),
        }
        let stored = read_private_bounded(&path, MAX_RECOVERY_RECORD_BYTES)?;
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
                    msg: &self.master_key[..],
                    aad: Self::RECOVERY_AAD,
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypt vault recovery material"))?;
        let mut stored = nonce.to_vec();
        stored.extend(ciphertext);
        atomic_private_write(&recovery_path, &stored)
    }

    /// Export only encrypted-vault `.secret` records into a new private recovery package. TPM
    /// `.cred` files and the local plaintext master-key file are never included. The manifest is
    /// authenticated by the external recovery key and makes omissions detectable during import.
    pub fn export_recovery_package(
        &self,
        destination: impl AsRef<Path>,
        recovery_key: &[u8; 32],
    ) -> Result<usize> {
        let destination = destination.as_ref();
        reject_symlink(destination)?;
        if destination.exists() {
            bail!("recovery package destination already exists")
        }
        let entries = collect_vault_records(&self.root)?;
        if entries.is_empty() {
            bail!("encrypted vault contains no exportable secret records")
        }
        validate_recovery_record_total(&entries)?;
        let parent = destination
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.is_dir() {
            bail!("recovery package parent directory does not exist")
        }
        let temp = unique_sibling_path(destination, "recovery-export")?;
        create_private_staging_directory(&temp)?;
        let export_result = (|| -> Result<()> {
            let manifest = encode_manifest(&entries)?;
            let sealed_manifest = seal_recovery_data(recovery_key, Self::PACKAGE_AAD, &manifest)?;
            private_create_new(
                &temp.join(Self::RECOVERY_FILE),
                &recovery_envelope(&self.master_key, recovery_key)?,
            )
            .context("write recovery key envelope")?;
            private_create_new(&temp.join(Self::PACKAGE_MANIFEST), &sealed_manifest)
                .context("write authenticated recovery manifest")?;
            for entry in &entries {
                let source = self
                    .root
                    .join(&entry.namespace)
                    .join(format!("{}.secret", entry.key));
                let record = read_private_bounded(&source, entry.ciphertext_len)?;
                if record.len() as u64 != entry.ciphertext_len {
                    bail!("encrypted vault record changed during recovery export")
                }
                let target_dir = temp.join(&entry.namespace);
                create_private_directory(&target_dir)?;
                private_create_new(&target_dir.join(format!("{}.secret", entry.key)), &record)
                    .context("copy encrypted vault record into recovery package")?;
            }
            Ok(())
        })();
        if let Err(error) = export_result {
            let _ = std::fs::remove_dir_all(&temp);
            return Err(error);
        }
        if destination.exists() {
            let _ = std::fs::remove_dir_all(&temp);
            bail!("recovery package destination appeared during export")
        }
        if let Err(error) = sync_directory_tree(&temp) {
            let _ = std::fs::remove_dir_all(&temp);
            return Err(error).context("sync encrypted recovery package");
        }
        if let Err(error) = publish_directory_noreplace(&temp, destination) {
            let _ = std::fs::remove_dir_all(&temp);
            return Err(error).context("publish encrypted recovery package");
        }
        sync_parent_directory(destination)?;
        Ok(entries.len())
    }

    /// Rewrap a package's data key without changing its encrypted records. The source package is
    /// left untouched so callers can verify the new package before retiring the old key.
    pub fn rotate_recovery_package(
        source: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        old_recovery_key: &[u8; 32],
        new_recovery_key: &[u8; 32],
    ) -> Result<usize> {
        if old_recovery_key == new_recovery_key {
            bail!("new recovery key must differ from the old recovery key")
        }
        let source = source.as_ref();
        let destination = destination.as_ref();
        let (master_key, entries) = Self::verify_recovery_package(source, old_recovery_key)?;
        reject_symlink(destination)?;
        if destination.exists() {
            bail!("recovery package destination already exists")
        }
        let parent = destination
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.is_dir() {
            bail!("recovery package parent directory does not exist")
        }
        let stage = unique_sibling_path(destination, "recovery-rotate")?;
        create_private_staging_directory(&stage)?;
        let result = (|| -> Result<()> {
            private_create_new(
                &stage.join(Self::RECOVERY_FILE),
                &recovery_envelope(&master_key, new_recovery_key)?,
            )
            .context("write replacement recovery envelope")?;
            let manifest = seal_recovery_data(
                new_recovery_key,
                Self::PACKAGE_AAD,
                &encode_manifest(&entries)?,
            )?;
            private_create_new(&stage.join(Self::PACKAGE_MANIFEST), &manifest)
                .context("write replacement recovery manifest")?;
            for entry in &entries {
                let target_dir = stage.join(&entry.namespace);
                create_private_directory(&target_dir)?;
                let record = read_private_bounded(
                    &source
                        .join(&entry.namespace)
                        .join(format!("{}.secret", entry.key)),
                    entry.ciphertext_len,
                )?;
                private_create_new(&target_dir.join(format!("{}.secret", entry.key)), &record)
                    .context("copy encrypted record into rotated recovery package")?;
            }
            let (verified_key, verified_entries) =
                Self::verify_recovery_package(&stage, new_recovery_key)?;
            if verified_key != master_key || verified_entries != entries {
                bail!("rotated recovery package did not preserve its vault key and records")
            }
            Ok(())
        })();
        if let Err(error) = result {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(error);
        }
        if let Err(error) = sync_directory_tree(&stage) {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(error).context("sync rotated recovery package");
        }
        if let Err(error) = publish_directory_noreplace(&stage, destination) {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(error).context("publish rotated recovery package");
        }
        sync_parent_directory(destination)?;
        Ok(entries.len())
    }

    /// Restore an encrypted recovery package into a new vault directory. Existing destinations
    /// are never overwritten. Every record and the authenticated package manifest are verified
    /// before the staged vault is published.
    pub fn recover_from_package(
        package: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        recovery_key: &[u8; 32],
    ) -> Result<usize> {
        let package = package.as_ref();
        let destination = destination.as_ref();
        reject_symlink(package)?;
        let package_metadata = std::fs::metadata(package).context("inspect recovery package")?;
        if !package_metadata.is_dir() {
            bail!("recovery package must be a directory")
        }
        require_private_directory(package)?;
        reject_symlink(destination)?;
        if destination.exists() {
            bail!("recovery destination already exists; refusing overwrite")
        }
        let (master_key, entries) = Self::verify_recovery_package(package, recovery_key)?;
        let envelope = read_private_bounded(&package.join(Self::RECOVERY_FILE), 4096)?;

        let parent = destination
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.is_dir() {
            bail!("recovery destination parent directory does not exist")
        }
        let stage = unique_sibling_path(destination, "recovery-import")?;
        create_private_staging_directory(&stage)?;
        let result = (|| -> Result<()> {
            private_create_new(&stage.join(Self::MASTER_KEY_FILE), &master_key[..])
                .context("stage recovered vault master key")?;
            private_create_new(&stage.join(Self::RECOVERY_FILE), &envelope)
                .context("stage vault recovery envelope")?;
            for entry in &entries {
                let dir = stage.join(&entry.namespace);
                create_private_directory(&dir)?;
                let bytes = read_private_bounded(
                    &package
                        .join(&entry.namespace)
                        .join(format!("{}.secret", entry.key)),
                    entry.ciphertext_len,
                )?;
                if bytes.len() as u64 != entry.ciphertext_len {
                    bail!("recovery package record length does not match its manifest")
                }
                private_create_new(&dir.join(format!("{}.secret", entry.key)), &bytes)
                    .context("stage encrypted vault record")?;
            }
            let restored = Self::open_existing(&stage)?;
            for entry in &entries {
                let mut plaintext = restored
                    .get_sync(&entry.namespace, &entry.key)?
                    .context("recovery package record is missing")?;
                plaintext.fill(0);
            }
            Ok(())
        })();
        if let Err(error) = result {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(error);
        }
        if destination.exists() {
            let _ = std::fs::remove_dir_all(&stage);
            bail!("recovery destination appeared during restore; refusing overwrite")
        }
        if let Err(error) = sync_directory_tree(&stage) {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(error).context("sync restored encrypted vault");
        }
        if let Err(error) = publish_directory_noreplace(&stage, destination) {
            let _ = std::fs::remove_dir_all(&stage);
            return Err(error).context("publish restored encrypted vault");
        }
        sync_parent_directory(destination)?;
        Ok(entries.len())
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
        let decrypted = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: Self::RECOVERY_AAD,
                    },
                )
                .map_err(|_| anyhow::anyhow!("vault recovery material authentication failed"))?,
        );
        let master_key: [u8; 32] = decrypted
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("vault recovery material has an invalid key length"))?;
        let master_key = Zeroizing::new(master_key);
        private_create_new(&master_path, &master_key[..])
            .context("restore encrypted vault master key")?;
        // The key is not recoverable from secret records if this directory entry disappears
        // after a successful return. Persist the new name before reporting recovery complete.
        sync_parent_directory(&master_path).context("persist recovered vault master key")?;
        Ok(Self { root, master_key })
    }

    fn verify_recovery_package(
        package: &Path,
        recovery_key: &[u8; 32],
    ) -> Result<(Zeroizing<[u8; 32]>, Vec<RecoveryRecord>)> {
        reject_symlink(package)?;
        require_private_directory(package)?;
        let envelope = read_private_bounded(&package.join(Self::RECOVERY_FILE), 4096)?;
        let master_key = open_recovery_envelope(&envelope, recovery_key)?;
        let sealed_manifest = read_private_bounded(
            &package.join(Self::PACKAGE_MANIFEST),
            MAX_RECOVERY_MANIFEST_BYTES as u64 + 64,
        )?;
        let manifest = open_recovery_data(recovery_key, Self::PACKAGE_AAD, &sealed_manifest)?;
        let entries = decode_manifest(&manifest)?;
        verify_package_tree(package, &entries)?;
        let vault = Self {
            root: package.to_owned(),
            master_key: Zeroizing::new(*master_key),
        };
        for entry in &entries {
            let mut plaintext = vault
                .get_sync(&entry.namespace, &entry.key)?
                .context("recovery package record is missing")?;
            plaintext.fill(0);
        }
        Ok((master_key, entries))
    }

    /// Verify a recovery package without importing it or creating any destination files. This is
    /// useful after an interrupted export/rotation whose publication result was uncertain.
    pub fn verify_recovery_package_integrity(
        package: impl AsRef<Path>,
        recovery_key: &[u8; 32],
    ) -> Result<usize> {
        let (_, records) = Self::verify_recovery_package(package.as_ref(), recovery_key)?;
        Ok(records.len())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RecoveryRecord {
    namespace: String,
    key: String,
    ciphertext_len: u64,
}

fn export_recovery_package_with<F>(
    root: &Path,
    destination: &Path,
    recovery_key: &[u8; 32],
    mut decrypt_credential: F,
) -> Result<usize>
where
    F: FnMut(&Path) -> Result<Vec<u8>>,
{
    reject_symlink(root)?;
    require_private_directory(root)?;
    reject_symlink(destination)?;
    if destination.exists() {
        bail!("recovery package destination already exists")
    }
    let credentials = collect_systemd_credentials(root)?;
    let fallback_records = collect_vault_records(root)?;
    let combined_records = credentials
        .iter()
        .chain(&fallback_records)
        .cloned()
        .collect::<Vec<_>>();
    validate_recovery_record_total(&combined_records)?;
    let fallback_store = if root.join(EncryptedVaultStore::MASTER_KEY_FILE).exists() {
        Some(EncryptedVaultStore::open_existing(root)?)
    } else {
        if !fallback_records.is_empty() {
            bail!("encrypted vault records exist but their master key is missing")
        }
        None
    };
    let fallback_names = fallback_records
        .iter()
        .map(|record| (record.namespace.as_str(), record.key.as_str()))
        .collect::<std::collections::BTreeSet<_>>();
    if credentials.is_empty() && fallback_records.is_empty() {
        bail!("SecretStore contains no exportable records")
    }
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        bail!("recovery package parent directory does not exist")
    }
    let temp = unique_sibling_path(destination, "credential-export")?;
    let ephemeral = EncryptedVaultStore::new_ephemeral(&temp)?;
    let result = (|| -> Result<usize> {
        let mut encrypted_record_bytes = 0_u64;
        for record in &credentials {
            if fallback_names.contains(&(record.namespace.as_str(), record.key.as_str())) {
                continue;
            }
            let mut plaintext = decrypt_credential(
                &root
                    .join(&record.namespace)
                    .join(format!("{}.cred", record.key)),
            )?;
            if plaintext.len() as u64 > MAX_RECOVERY_RECORD_BYTES {
                plaintext.fill(0);
                bail!("decrypted machine credential exceeds its recovery size limit")
            }
            let stored =
                match account_recovery_record_size(&mut encrypted_record_bytes, plaintext.len()) {
                    Ok(()) => ephemeral.put_sync(&record.namespace, &record.key, &plaintext),
                    Err(error) => Err(error),
                };
            plaintext.fill(0);
            stored?;
        }
        if let Some(fallback) = &fallback_store {
            for record in &fallback_records {
                let mut plaintext = fallback
                    .get_sync(&record.namespace, &record.key)?
                    .context("encrypted vault record disappeared during recovery export")?;
                let stored = match account_recovery_record_size(
                    &mut encrypted_record_bytes,
                    plaintext.len(),
                ) {
                    Ok(()) => ephemeral.put_sync(&record.namespace, &record.key, &plaintext),
                    Err(error) => Err(error),
                };
                plaintext.fill(0);
                stored?;
            }
        }
        ephemeral.export_recovery_package(destination, recovery_key)
    })();
    let cleanup = std::fs::remove_dir_all(&temp);
    match (result, cleanup) {
        (Ok(count), Ok(())) => Ok(count),
        (Ok(_), Err(error)) => Err(error).context("remove temporary encrypted export vault"),
        (Err(error), _) => Err(error),
    }
}

fn collect_systemd_credentials(root: &Path) -> Result<Vec<RecoveryRecord>> {
    let mut records = Vec::new();
    for namespace_entry in std::fs::read_dir(root).context("list machine credentials")? {
        let namespace_entry = namespace_entry?;
        let namespace_path = namespace_entry.path();
        let name = namespace_entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("machine credentials contain a non-UTF-8 path"))?;
        let metadata = std::fs::symlink_metadata(&namespace_path)?;
        if metadata.file_type().is_symlink() {
            bail!("machine credential path must not be a symbolic link")
        }
        if !metadata.is_dir() {
            if name == EncryptedVaultStore::MASTER_KEY_FILE
                || name == EncryptedVaultStore::RECOVERY_FILE
            {
                continue;
            }
            if name.ends_with(".cred") {
                bail!("machine credential must be stored inside a namespace directory")
            }
            continue;
        }
        safe_component(&name)?;
        require_private_directory(&namespace_path)?;
        if name == RecoverableTpmVaultStore::DIRECTORY {
            continue;
        }
        for entry in std::fs::read_dir(&namespace_path)? {
            let entry = entry?;
            let path = entry.path();
            let filename = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("machine credential name is not UTF-8"))?;
            let metadata = std::fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() {
                bail!("machine credential path must not be a symbolic link")
            }
            if filename.ends_with(".secret") {
                continue;
            }
            // `SystemdCredentialsStore::put` encrypts to a random sibling and atomically
            // renames it over the committed `.cred` only after encryption succeeds. After a
            // process crash, this exact temporary filename is an uncommitted write; ignore it
            // during export so the previous committed credential remains recoverable.
            if is_abandoned_credential_temp(&filename) {
                require_private_file(&path)?;
                if metadata.len() > MAX_RECOVERY_RECORD_BYTES {
                    bail!("temporary machine credential exceeds its size limit")
                }
                continue;
            }
            let key = filename
                .strip_suffix(".cred")
                .context("SecretStore contains an unsupported namespace file")?;
            safe_component(key)?;
            require_private_file(&path)?;
            if metadata.len() > MAX_RECOVERY_RECORD_BYTES {
                bail!("machine credential exceeds its recovery package size limit")
            }
            records.push(RecoveryRecord {
                namespace: name.clone(),
                key: key.to_owned(),
                ciphertext_len: metadata.len(),
            });
            if records.len() > MAX_RECOVERY_RECORDS {
                bail!("SecretStore contains too many machine credentials")
            }
        }
    }
    records
        .sort_by(|left, right| (&left.namespace, &left.key).cmp(&(&right.namespace, &right.key)));
    validate_recovery_record_total(&records)?;
    Ok(records)
}

fn is_abandoned_credential_temp(filename: &str) -> bool {
    let Some((key, random_suffix)) = filename.rsplit_once(".cred.tmp-") else {
        return false;
    };
    !key.is_empty()
        && safe_component(key).is_ok()
        && random_suffix.len() == 32
        && random_suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_recovery_record_total(records: &[RecoveryRecord]) -> Result<()> {
    let total = records.iter().try_fold(0_u64, |total, record| {
        total
            .checked_add(record.ciphertext_len)
            .context("recovery package total size overflow")
    })?;
    if total > MAX_RECOVERY_PACKAGE_BYTES {
        bail!("recovery package exceeds its total size limit")
    }
    Ok(())
}

const MAX_RECOVERY_RECORDS: usize = 100_000;
const MAX_RECOVERY_RECORD_BYTES: u64 = 256 * 1024 * 1024;
const MAX_RECOVERY_PACKAGE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_RECOVERY_MANIFEST_BYTES: usize = 64 * 1024 * 1024;
const SYSTEMD_CREDS_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const SYSTEMD_CREDS_WORKER_LIMIT: usize = 2;

fn credential_worker_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEMAPHORE: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(SYSTEMD_CREDS_WORKER_LIMIT)))
}

fn wait_for_child_with_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
    operation: &str,
) -> Result<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("wait for {operation}"))?
        {
            return Ok(status);
        }

        let now = Instant::now();
        if now >= deadline {
            if let Err(kill_error) = child.kill()
                && child
                    .try_wait()
                    .with_context(|| format!("check {operation} after timeout"))?
                    .is_none()
            {
                return Err(kill_error).with_context(|| format!("terminate timed-out {operation}"));
            }
            child
                .wait()
                .with_context(|| format!("reap timed-out {operation}"))?;
            bail!(
                "{operation} timed out after {:.3} seconds",
                timeout.as_secs_f64()
            )
        }

        std::thread::sleep(Duration::from_millis(25).min(deadline.saturating_duration_since(now)));
    }
}

fn encrypt_systemd_credential(child: &mut std::process::Child, secret: &[u8]) -> Result<()> {
    encrypt_systemd_credential_with_timeout(child, secret, SYSTEMD_CREDS_COMMAND_TIMEOUT)
}

fn encrypt_systemd_credential_with_timeout(
    child: &mut std::process::Child,
    secret: &[u8],
    timeout: Duration,
) -> Result<()> {
    let stdin = child
        .stdin
        .take()
        .context("systemd-creds stdin is unavailable")?;
    let secret = Zeroizing::new(secret.to_vec());
    let writer = std::thread::spawn(move || {
        let mut stdin = stdin;
        stdin
            .write_all(&secret)
            .context("write secret to systemd-creds")
    });
    let status = wait_for_child_with_timeout(child, timeout, "systemd-creds encrypt");
    let write_result = writer
        .join()
        .map_err(|_| anyhow::anyhow!("systemd-creds input worker panicked"))?;
    let status = status?;
    write_result?;
    if !status.success() {
        bail!("systemd-creds encrypt failed")
    }
    Ok(())
}

fn read_bounded_decrypt_output(child: std::process::Child, maximum_bytes: u64) -> Result<Vec<u8>> {
    read_bounded_decrypt_output_with_timeout(child, maximum_bytes, SYSTEMD_CREDS_COMMAND_TIMEOUT)
}

fn read_bounded_decrypt_output_with_timeout(
    mut child: std::process::Child,
    maximum_bytes: u64,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        bail!("systemd-creds stdout is unavailable")
    };
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        let result = stdout
            .take(maximum_bytes.saturating_add(1))
            .read_to_end(&mut output);
        (result, output)
    });
    let status = wait_for_child_with_timeout(&mut child, timeout, "systemd-creds decrypt");
    if let Err(error) = status {
        let _ = child.kill();
        let _ = child.wait();
        if let Ok((_, mut output)) = reader.join() {
            output.fill(0);
        }
        return Err(error);
    }
    let status = status.expect("status was checked above");
    let (read_result, mut output) = reader
        .join()
        .map_err(|_| anyhow::anyhow!("systemd-creds output worker panicked"))?;
    if let Err(error) = read_result {
        output.fill(0);
        return Err(error).context("read decrypted systemd credential");
    }
    if output.len() as u64 > maximum_bytes {
        output.fill(0);
        bail!("decrypted systemd credential exceeds its recovery size limit")
    }
    if !status.success() {
        output.fill(0);
        bail!("systemd-creds decrypt failed")
    }
    Ok(output)
}

fn account_recovery_record_size(total: &mut u64, plaintext_len: usize) -> Result<()> {
    // XChaCha20-Poly1305 records add one 24-byte nonce and a 16-byte authentication tag.
    let encrypted_len = u64::try_from(plaintext_len)
        .context("recovery secret size does not fit this platform")?
        .checked_add(40)
        .context("recovery package record size overflow")?;
    let next = total
        .checked_add(encrypted_len)
        .context("recovery package total size overflow")?;
    if next > MAX_RECOVERY_PACKAGE_BYTES {
        bail!("recovery package exceeds its total size limit")
    }
    *total = next;
    Ok(())
}

fn recovery_envelope(master_key: &[u8; 32], recovery_key: &[u8; 32]) -> Result<Vec<u8>> {
    seal_recovery_data(recovery_key, EncryptedVaultStore::RECOVERY_AAD, master_key)
}

fn recovery_envelope_with_aad(
    master_key: &[u8; 32],
    recovery_key: &[u8; 32],
    aad: &[u8],
) -> Result<Vec<u8>> {
    seal_recovery_data(recovery_key, aad, master_key)
}

fn open_recovery_data_with_aad(
    envelope: &[u8],
    recovery_key: &[u8; 32],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    open_recovery_data(recovery_key, aad, envelope)
        .map(Zeroizing::new)
        .context("recoverable TPM key envelope authentication failed")
}

fn open_recovery_envelope(envelope: &[u8], recovery_key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let key = Zeroizing::new(
        open_recovery_data(recovery_key, EncryptedVaultStore::RECOVERY_AAD, envelope)
            .context("vault recovery material authentication failed")?,
    );
    let key: [u8; 32] = key
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("vault recovery material has an invalid key length"))?;
    Ok(Zeroizing::new(key))
}

fn seal_recovery_data(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("initialize recovery package cipher"))?;
    let mut nonce = [0_u8; EncryptedVaultStore::NONCE_LENGTH];
    random_fill(&mut nonce).map_err(|_| anyhow::anyhow!("generate recovery package nonce"))?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("encrypt recovery package metadata"))?;
    let mut output = nonce.to_vec();
    output.extend(ciphertext);
    Ok(output)
}

fn open_recovery_data(key: &[u8; 32], aad: &[u8], input: &[u8]) -> Result<Vec<u8>> {
    if input.len() <= EncryptedVaultStore::NONCE_LENGTH {
        bail!("recovery package data is malformed")
    }
    let (nonce, ciphertext) = input.split_at(EncryptedVaultStore::NONCE_LENGTH);
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("initialize recovery package cipher"))?;
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("recovery package authentication failed"))
}

fn encode_manifest(records: &[RecoveryRecord]) -> Result<Vec<u8>> {
    if records.len() > MAX_RECOVERY_RECORDS {
        bail!("encrypted vault contains too many recovery records")
    }
    let mut output = b"HKRVPKG1".to_vec();
    output.extend((records.len() as u32).to_be_bytes());
    for record in records {
        let namespace = record.namespace.as_bytes();
        let key = record.key.as_bytes();
        let namespace_len = u16::try_from(namespace.len()).context("namespace is too long")?;
        let key_len = u16::try_from(key.len()).context("secret key is too long")?;
        output.extend(namespace_len.to_be_bytes());
        output.extend(key_len.to_be_bytes());
        output.extend(record.ciphertext_len.to_be_bytes());
        output.extend(namespace);
        output.extend(key);
        if output.len() > MAX_RECOVERY_MANIFEST_BYTES {
            bail!("recovery package manifest exceeds its size limit")
        }
    }
    Ok(output)
}

fn decode_manifest(input: &[u8]) -> Result<Vec<RecoveryRecord>> {
    let mut cursor = 0;
    if take_manifest_bytes(input, &mut cursor, 8)? != b"HKRVPKG1" {
        bail!("recovery package manifest has an unsupported format")
    }
    let count = u32::from_be_bytes(
        take_manifest_bytes(input, &mut cursor, 4)?
            .try_into()
            .expect("four manifest bytes"),
    ) as usize;
    if count == 0 || count > MAX_RECOVERY_RECORDS {
        bail!("recovery package manifest record count is invalid")
    }
    let mut records = Vec::with_capacity(count);
    let mut seen = std::collections::BTreeSet::new();
    let mut total_bytes = 0_u64;
    for _ in 0..count {
        let namespace_len = u16::from_be_bytes(
            take_manifest_bytes(input, &mut cursor, 2)?
                .try_into()
                .expect("two manifest bytes"),
        ) as usize;
        let key_len = u16::from_be_bytes(
            take_manifest_bytes(input, &mut cursor, 2)?
                .try_into()
                .expect("two manifest bytes"),
        ) as usize;
        let ciphertext_len = u64::from_be_bytes(
            take_manifest_bytes(input, &mut cursor, 8)?
                .try_into()
                .expect("eight manifest bytes"),
        );
        if ciphertext_len > MAX_RECOVERY_RECORD_BYTES {
            bail!("recovery package record exceeds its size limit")
        }
        total_bytes = total_bytes
            .checked_add(ciphertext_len)
            .context("recovery package total size overflow")?;
        if total_bytes > MAX_RECOVERY_PACKAGE_BYTES {
            bail!("recovery package exceeds its total size limit")
        }
        let namespace =
            std::str::from_utf8(take_manifest_bytes(input, &mut cursor, namespace_len)?)?
                .to_owned();
        let key =
            std::str::from_utf8(take_manifest_bytes(input, &mut cursor, key_len)?)?.to_owned();
        safe_component(&namespace)?;
        safe_component(&key)?;
        if !seen.insert((namespace.clone(), key.clone())) {
            bail!("recovery package manifest contains a duplicate record")
        }
        records.push(RecoveryRecord {
            namespace,
            key,
            ciphertext_len,
        });
    }
    if cursor != input.len() {
        bail!("recovery package manifest has trailing data")
    }
    Ok(records)
}

fn take_manifest_bytes<'a>(input: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8]> {
    let end = cursor
        .checked_add(length)
        .context("recovery package manifest length overflow")?;
    let bytes = input
        .get(*cursor..end)
        .context("recovery package manifest is truncated")?;
    *cursor = end;
    Ok(bytes)
}

fn collect_vault_records(root: &Path) -> Result<Vec<RecoveryRecord>> {
    let mut records = Vec::new();
    for namespace_entry in std::fs::read_dir(root).context("list encrypted vault records")? {
        let namespace_entry = namespace_entry?;
        let path = namespace_entry.path();
        let name = namespace_entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("encrypted vault contains a non-UTF-8 path"))?;
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            bail!("encrypted vault path must not be a symbolic link")
        }
        if name == EncryptedVaultStore::MASTER_KEY_FILE
            || name == EncryptedVaultStore::RECOVERY_FILE
        {
            continue;
        }
        if name == RecoverableTpmVaultStore::DIRECTORY {
            require_private_directory(&path)?;
            continue;
        }
        if !metadata.is_dir() {
            // TPM credentials are explicitly outside this encrypted-vault export format.
            if name.ends_with(".cred") {
                continue;
            }
            bail!("encrypted vault contains an unsupported top-level file")
        }
        safe_component(&name)?;
        require_private_directory(&path)?;
        for record_entry in std::fs::read_dir(&path)? {
            let record_entry = record_entry?;
            let record_path = record_entry.path();
            let filename = record_entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("encrypted vault contains a non-UTF-8 record name"))?;
            let metadata = std::fs::symlink_metadata(&record_path)?;
            if metadata.file_type().is_symlink() {
                bail!("encrypted vault path must not be a symbolic link")
            }
            if filename.ends_with(".cred") {
                continue;
            }
            // The encrypted-vault scan shares a root with the optional systemd-creds backend.
            // Ignore only a well-formed, private abandoned systemd credential write; arbitrary
            // unknown files remain a hard error.
            if is_abandoned_credential_temp(&filename) {
                require_private_file(&record_path)?;
                if metadata.len() > MAX_RECOVERY_RECORD_BYTES {
                    bail!("temporary machine credential exceeds its size limit")
                }
                continue;
            }
            let key = filename
                .strip_suffix(".secret")
                .context("encrypted vault contains an unsupported record file")?;
            safe_component(key)?;
            require_private_file(&record_path)?;
            if metadata.len() > MAX_RECOVERY_RECORD_BYTES {
                bail!("encrypted vault record exceeds the recovery export size limit")
            }
            records.push(RecoveryRecord {
                namespace: name.clone(),
                key: key.to_owned(),
                ciphertext_len: metadata.len(),
            });
            if records.len() > MAX_RECOVERY_RECORDS {
                bail!("encrypted vault contains too many recovery records")
            }
        }
    }
    records
        .sort_by(|left, right| (&left.namespace, &left.key).cmp(&(&right.namespace, &right.key)));
    Ok(records)
}

fn verify_package_tree(package: &Path, records: &[RecoveryRecord]) -> Result<()> {
    let mut expected_names = std::collections::BTreeSet::from([
        EncryptedVaultStore::RECOVERY_FILE.to_owned(),
        EncryptedVaultStore::PACKAGE_MANIFEST.to_owned(),
    ]);
    let mut by_namespace = std::collections::BTreeMap::<&str, Vec<&RecoveryRecord>>::new();
    for record in records {
        expected_names.insert(record.namespace.clone());
        by_namespace
            .entry(&record.namespace)
            .or_default()
            .push(record);
    }
    let actual_names = std::fs::read_dir(package)?
        .map(|entry| {
            let entry = entry?;
            let metadata = std::fs::symlink_metadata(entry.path())?;
            if metadata.file_type().is_symlink() {
                bail!("recovery package path must not be a symbolic link")
            }
            entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("recovery package contains a non-UTF-8 path"))
        })
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    if actual_names != expected_names {
        bail!("recovery package files do not match the authenticated manifest")
    }
    for (namespace, expected_records) in by_namespace {
        let namespace_path = package.join(namespace);
        require_private_directory(&namespace_path)?;
        let expected_files = expected_records
            .iter()
            .map(|record| format!("{}.secret", record.key))
            .collect::<std::collections::BTreeSet<_>>();
        let actual_files = std::fs::read_dir(namespace_path)?
            .map(|entry| {
                let entry = entry?;
                let metadata = std::fs::symlink_metadata(entry.path())?;
                if metadata.file_type().is_symlink() {
                    bail!("recovery package path must not be a symbolic link")
                }
                require_private_file(&entry.path())?;
                entry.file_name().into_string().map_err(|_| {
                    anyhow::anyhow!("recovery package contains a non-UTF-8 record name")
                })
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        if actual_files != expected_files {
            bail!("recovery package records do not match the authenticated manifest")
        }
    }
    require_private_file(&package.join(EncryptedVaultStore::RECOVERY_FILE))?;
    require_private_file(&package.join(EncryptedVaultStore::PACKAGE_MANIFEST))?;
    Ok(())
}

fn require_private_directory(path: &Path) -> Result<()> {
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

fn create_private_staging_directory(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).with_context(|| {
        format!(
            "create private recovery staging directory {}",
            path.display()
        )
    })?;
    require_private_directory(path)
}

fn sync_directory_tree(path: &Path) -> Result<()> {
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let child = entry.path();
        let metadata = std::fs::symlink_metadata(&child)?;
        if metadata.file_type().is_symlink() {
            bail!("recovery staging path must not be a symbolic link")
        }
        if metadata.is_dir() {
            sync_directory_tree(&child)?;
        }
    }
    std::fs::File::open(path)
        .with_context(|| format!("open recovery directory for sync {}", path.display()))?
        .sync_all()
        .with_context(|| format!("sync recovery directory {}", path.display()))
}

fn sync_parent_directory(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::File::open(parent)
        .with_context(|| format!("open recovery parent directory {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("sync recovery parent directory {}", parent.display()))
}

fn read_private_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    let file = open_private_regular_file(path)?;
    let metadata = file.metadata()?;
    if metadata.len() > maximum {
        bail!("recovery package file exceeds its size limit")
    }
    let capacity = usize::try_from(metadata.len()).context("recovery package file is too large")?;
    let mut bytes = Vec::with_capacity(capacity);
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        bail!("recovery package file grew beyond its size limit while being read")
    }
    if bytes.len() as u64 != metadata.len() {
        bail!("recovery package file changed while being read")
    }
    Ok(bytes)
}

fn unique_sibling_path(path: &Path, suffix: &str) -> Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut random = [0_u8; 16];
    random_fill(&mut random).map_err(|_| anyhow::anyhow!("generate recovery staging name"))?;
    let token = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(parent.join(format!(".homekhelper-{suffix}-{token}")))
}

#[cfg(target_os = "linux")]
fn publish_directory_noreplace(source: &Path, destination: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    unsafe extern "C" {
        fn renameat2(
            olddirfd: i32,
            oldpath: *const std::ffi::c_char,
            newdirfd: i32,
            newpath: *const std::ffi::c_char,
            flags: u32,
        ) -> i32;
    }
    let source = CString::new(source.as_os_str().as_bytes())
        .context("recovery staging path contains a NUL byte")?;
    let destination = CString::new(destination.as_os_str().as_bytes())
        .context("recovery destination path contains a NUL byte")?;
    const AT_FDCWD: i32 = -100;
    const RENAME_NOREPLACE: u32 = 1;
    // SAFETY: both C strings are NUL-terminated valid paths and remain alive for the call. The
    // kernel resolves each path from AT_FDCWD and RENAME_NOREPLACE refuses an existing target.
    let status = unsafe {
        renameat2(
            AT_FDCWD,
            source.as_ptr(),
            AT_FDCWD,
            destination.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error())
            .context("rename recovery directory without overwrite");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn publish_directory_noreplace(source: &Path, destination: &Path) -> Result<()> {
    if destination.exists() {
        bail!("recovery destination already exists; refusing overwrite")
    }
    std::fs::rename(source, destination).context("rename recovery directory")
}

#[async_trait]
impl SecretStore for EncryptedVaultStore {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::EncryptedVault
    }

    async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
        self.put_sync(namespace, key, secret)
    }

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        self.get_sync(namespace, key)
    }

    async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        let path = self.path(namespace, key)?;
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("encrypted vault path must not be a symbolic link")
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error).context("inspect encrypted vault secret"),
        }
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
    let file = open_private_regular_file(path)?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect {path:?}"))?;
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

/// Open a private regular file without following a final symbolic link. The file mode is checked
/// on the opened descriptor so a path replacement between inspection and open cannot redirect a
/// secret read to another file.
fn open_private_regular_file(path: &Path) -> Result<std::fs::File> {
    reject_symlink(path)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .with_context(|| format!("open private secret file {path:?}"))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect private secret file {path:?}"))?;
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
    Ok(file)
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

fn load_or_create_master_key(root: &Path, path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    if path.exists() {
        return load_existing_master_key(path);
    }
    if !collect_vault_records(root)?.is_empty() {
        bail!(
            "encrypted vault master key is missing while secret records remain; recover the vault before opening it"
        )
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    random_fill(&mut key[..])
        .map_err(|_| anyhow::anyhow!("generate encrypted vault master key"))?;
    match private_create_new(path, &key[..]) {
        Ok(()) => Ok(key),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            load_existing_master_key(path)
        }
        Err(error) => Err(error).context("write encrypted vault master key"),
    }
}

fn load_existing_master_key(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let mut file = open_private_regular_file(path).context("open encrypted vault master key")?;
    let mut key = Zeroizing::new([0_u8; 32]);
    file.read_exact(&mut key[..])
        .context("read encrypted vault master key")?;
    if file.read(&mut [0_u8; 1])? != 0 {
        bail!("encrypted vault master key has an invalid length")
    }
    Ok(key)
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
    // The file contents are synced before rename, but the rename itself is only durable
    // after syncing its containing directory. This matters for recovery-key rotation:
    // report success only once the new wrapper name is committed to the filesystem.
    sync_parent_directory(path).context("persist encrypted vault secret replacement")
}

fn restore_previous_tpm_wrapper(path: &Path, previous: Option<&[u8]>) -> Result<()> {
    if let Some(previous) = previous {
        return atomic_private_write(path, previous).context("restore previous TPM wrapper");
    }
    match std::fs::remove_file(path) {
        Ok(()) => sync_parent_directory(path).context("persist removal of unverified TPM wrapper"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("remove unverified TPM wrapper"),
    }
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
    platform_default_with_tpm_provider(root, default_tpm_credential_provider())
}

pub fn platform_default_with_tpm_provider(
    root: impl AsRef<Path>,
    tpm_provider: Option<Arc<dyn TpmCredentialProvider>>,
) -> Box<dyn SecretStore> {
    #[cfg(target_os = "macos")]
    {
        let _ = tpm_provider;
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
        if RecoverableTpmVaultStore::is_recoverable_root(&root) {
            return match RecoverableTpmVaultStore::open_with_tpm_provider(root, tpm_provider) {
                Ok(store) => Box::new(store),
                Err(_) => Box::new(UnavailableSecretStore),
            };
        }
        if linux_tpm_credentials_backend_detected() {
            if let Some(provider) = tpm_provider {
                Box::new(SystemdCredentialsStore::tpm2_with_provider(
                    root,
                    Some(provider),
                ))
            } else {
                // Never report a TPM backend while silently storing into a software vault. A
                // daemon must be given the authenticated helper bridge to select the TPM path.
                match EncryptedVaultStore::new(root) {
                    Ok(store) => Box::new(store),
                    Err(_) => Box::new(UnavailableSecretStore),
                }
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
        let _ = tpm_provider;
        Box::new(UnavailableSecretStore)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn executable_probe_checks_metadata_without_running_a_program() {
        assert!(is_executable_file(&std::env::current_exe().unwrap()));
        assert!(!is_executable_file(Path::new("/")));
        assert!(!is_executable_file(Path::new(
            "/homekhelper-missing-systemd-creds"
        )));
    }

    #[test]
    fn foreign_byte_copy_accepts_empty_data_with_a_null_pointer() {
        // SAFETY: a null pointer is explicitly allowed when the byte count is zero.
        let empty = unsafe { copy_foreign_bytes(std::ptr::null(), 0) }.unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn foreign_byte_copy_rejects_invalid_lengths_and_copies_valid_data() {
        // SAFETY: the helper checks a null pointer before dereferencing it.
        assert!(unsafe { copy_foreign_bytes(std::ptr::null(), 1) }.is_err());
        let source = [4_u8, 9];
        // SAFETY: `source` remains alive and contains exactly the two initialized bytes.
        let copied = unsafe { copy_foreign_bytes(source.as_ptr(), source.len() as isize) }.unwrap();
        assert_eq!(copied, source);
        // SAFETY: negative lengths are rejected before the pointer is inspected or dereferenced.
        assert!(unsafe { copy_foreign_bytes(std::ptr::null(), -1) }.is_err());
    }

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

    #[cfg(all(target_os = "linux", unix))]
    #[tokio::test]
    async fn dangling_recoverable_marker_fails_closed_without_creating_a_fallback_store() {
        use std::os::unix::fs::symlink;

        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        symlink(
            "missing-recoverable-vault",
            root.join(RecoverableTpmVaultStore::DIRECTORY),
        )
        .unwrap();

        assert!(RecoverableTpmVaultStore::is_recoverable_root(&root));
        let store = platform_default_with_tpm_provider(&root, None);
        assert!(matches!(store.kind(), SecretBackendKind::Unavailable));
        assert!(
            store
                .put("backup", "credential", b"must-not-downgrade")
                .await
                .is_err()
        );
        assert!(!root.join(EncryptedVaultStore::MASTER_KEY_FILE).exists());
        assert!(!root.join("backup").exists());

        std::fs::remove_file(root.join(RecoverableTpmVaultStore::DIRECTORY)).unwrap();
        std::fs::remove_dir_all(root).unwrap();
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
            ".",
            "..",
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

    #[test]
    fn systemd_credential_decrypt_output_is_bounded_and_zeroizes_rejected_bytes() {
        let child = Command::new("/bin/sh")
            .args(["-c", "printf 12345"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let error = read_bounded_decrypt_output(child, 4).unwrap_err();
        assert!(error.to_string().contains("size limit"));

        let child = Command::new("/bin/sh")
            .args(["-c", "printf safe"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(read_bounded_decrypt_output(child, 4).unwrap(), b"safe");
    }

    #[test]
    fn systemd_credential_encrypt_timeout_kills_and_reaps_the_child() {
        let mut child = Command::new("/bin/sleep")
            .arg("5")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let error = encrypt_systemd_credential_with_timeout(
            &mut child,
            b"secret",
            Duration::from_millis(75),
        )
        .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn systemd_credential_decrypt_timeout_kills_and_reaps_the_child() {
        let child = Command::new("/bin/sleep")
            .arg("5")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let error = read_bounded_decrypt_output_with_timeout(child, 32, Duration::from_millis(75))
            .unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn recovery_export_accounts_for_ciphertext_overhead_before_writing_records() {
        let mut total = MAX_RECOVERY_PACKAGE_BYTES - 40;
        account_recovery_record_size(&mut total, 0).unwrap();
        assert_eq!(total, MAX_RECOVERY_PACKAGE_BYTES);
        assert!(account_recovery_record_size(&mut total, 0).is_err());
        assert_eq!(total, MAX_RECOVERY_PACKAGE_BYTES);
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
    async fn missing_vault_master_key_fails_closed_until_recovery() {
        let root = temporary_vault_root();
        let recovery_key = [0x9a; 32];
        let store = EncryptedVaultStore::new(&root).unwrap();
        store
            .put("oidc", "client", b"still-recoverable-secret")
            .await
            .unwrap();
        store.configure_recovery_key(&recovery_key).unwrap();
        let master_path = root.join(EncryptedVaultStore::MASTER_KEY_FILE);
        drop(store);
        std::fs::remove_file(&master_path).unwrap();

        assert!(EncryptedVaultStore::open_existing(&root).is_err());
        assert!(!master_path.exists());
        assert!(EncryptedVaultStore::new(&root).is_err());
        assert!(!master_path.exists());
        assert!(root.join("oidc/client.secret").is_file());

        let recovered = EncryptedVaultStore::recover(&root, &recovery_key).unwrap();
        assert_eq!(
            recovered.get("oidc", "client").await.unwrap(),
            Some(b"still-recoverable-secret".to_vec())
        );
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
                .any(|candidate| candidate == store.master_key.as_slice())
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
        let master_path = root.join(EncryptedVaultStore::MASTER_KEY_FILE);
        std::fs::remove_file(&master_path).unwrap();
        assert!(EncryptedVaultStore::recover(&root, &[0xA7; 32]).is_err());
        assert!(
            !master_path.exists(),
            "a wrong recovery key must not publish a replacement master key"
        );
        let mut ciphertext = std::fs::read(&recovery).unwrap();
        *ciphertext.last_mut().unwrap() ^= 1;
        std::fs::write(recovery, ciphertext).unwrap();
        assert!(EncryptedVaultStore::recover(&root, &recovery_key).is_err());
        assert!(
            !master_path.exists(),
            "tampered recovery material must not publish a replacement master key"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recovery_publish_refuses_to_replace_an_existing_empty_directory() {
        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let stage = root.join("stage");
        let destination = root.join("destination");
        create_private_directory(&stage).unwrap();
        create_private_directory(&destination).unwrap();
        assert!(publish_directory_noreplace(&stage, &destination).is_err());
        assert!(stage.is_dir());
        assert!(destination.is_dir());
        assert_eq!(std::fs::read_dir(&destination).unwrap().count(), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recovery_package_round_trips_only_encrypted_vault_records() {
        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let source_path = root.join("source");
        let package = root.join("portable-package");
        let target = root.join("restored");
        let recovery_key = [0x5a; 32];
        let source = EncryptedVaultStore::new(&source_path).unwrap();
        source
            .put("backup", "remote", b"backup-secret")
            .await
            .unwrap();
        source.put("oidc", "client", b"oidc-secret").await.unwrap();
        private_create_new(
            &source_path.join("backup/ignored.cred"),
            b"machine-bound-tpm-credential",
        )
        .unwrap();

        assert_eq!(
            source
                .export_recovery_package(&package, &recovery_key)
                .unwrap(),
            2
        );
        assert_eq!(
            EncryptedVaultStore::verify_recovery_package_integrity(&package, &recovery_key)
                .unwrap(),
            2
        );
        assert!(
            EncryptedVaultStore::verify_recovery_package_integrity(&package, &[0x11; 32]).is_err()
        );
        let manifest_before =
            std::fs::read(package.join(EncryptedVaultStore::PACKAGE_MANIFEST)).unwrap();
        assert!(
            source
                .export_recovery_package(&package, &[0x11; 32])
                .is_err()
        );
        assert_eq!(
            std::fs::read(package.join(EncryptedVaultStore::PACKAGE_MANIFEST)).unwrap(),
            manifest_before
        );
        assert!(!package.join("backup/ignored.cred").exists());
        let count =
            EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).unwrap();
        assert_eq!(count, 2);
        let restored = EncryptedVaultStore::open_existing(&target).unwrap();
        assert_eq!(
            restored.get("backup", "remote").await.unwrap().unwrap(),
            b"backup-secret"
        );
        assert_eq!(
            restored.get("oidc", "client").await.unwrap().unwrap(),
            b"oidc-secret"
        );
        assert!(!target.join("backup/ignored.cred").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recoverable_vault_rebinds_a_replacement_tpm_without_exporting_secrets() {
        const TEST_HOST_KEY: [u8; 32] = [0x71; 32];
        #[derive(Clone)]
        struct TestTpmProvider;
        impl TpmCredentialProvider for TestTpmProvider {
            fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
                seal_recovery_data(&TEST_HOST_KEY, b"test-host-wrapper-v1", plaintext)
            }

            fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
                open_recovery_data(&TEST_HOST_KEY, b"test-host-wrapper-v1", ciphertext)
            }
        }

        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let live_root = root.join("live");
        let recovery_key = [0x72; 32];
        let provider: Arc<dyn TpmCredentialProvider> = Arc::new(TestTpmProvider);
        let store = RecoverableTpmVaultStore::initialize_with_tpm_provider(
            &live_root,
            &recovery_key,
            Some(Arc::clone(&provider)),
        )
        .unwrap();
        store
            .put("backup", "credential", b"preserve-this-encrypted-record")
            .await
            .unwrap();

        let host_wrapper = live_root
            .join(RecoverableTpmVaultStore::DIRECTORY)
            .join(RecoverableTpmVaultStore::HOST_STORE)
            .join(RecoverableTpmVaultStore::HOST_NAMESPACE)
            .join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY));
        std::fs::remove_file(&host_wrapper).unwrap();
        assert!(
            RecoverableTpmVaultStore::open_with_tpm_provider(
                &live_root,
                Some(Arc::clone(&provider))
            )
            .is_err()
        );

        // Recovery access continues while a replacement TPM wrapper is being provisioned.
        assert_eq!(
            RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &recovery_key)
                .unwrap()
                .get("backup", "credential")
                .await
                .unwrap()
                .unwrap(),
            b"preserve-this-encrypted-record"
        );
        assert!(
            RecoverableTpmVaultStore::rebind_tpm_wrapper_with_provider(
                &live_root,
                &[0x73; 32],
                Some(Arc::clone(&provider)),
            )
            .is_err()
        );
        assert!(!host_wrapper.exists());

        struct UnusableTpmProvider;
        impl TpmCredentialProvider for UnusableTpmProvider {
            fn encrypt(&self, _: &[u8]) -> Result<Vec<u8>> {
                Ok(vec![0xff])
            }

            fn decrypt(&self, _: &[u8]) -> Result<Vec<u8>> {
                bail!("simulated unavailable TPM")
            }
        }
        assert!(
            RecoverableTpmVaultStore::rebind_tpm_wrapper_with_provider(
                &live_root,
                &recovery_key,
                Some(Arc::new(UnusableTpmProvider)),
            )
            .is_err()
        );
        assert!(!host_wrapper.exists());

        RecoverableTpmVaultStore::rebind_tpm_wrapper_with_provider(
            &live_root,
            &recovery_key,
            Some(Arc::clone(&provider)),
        )
        .unwrap();
        RecoverableTpmVaultStore::verify_recovery_wrapper_with_tpm_provider(
            &live_root,
            &recovery_key,
            Some(Arc::clone(&provider)),
        )
        .unwrap();
        let rebound =
            RecoverableTpmVaultStore::open_with_tpm_provider(&live_root, Some(provider)).unwrap();
        assert_eq!(
            rebound.get("backup", "credential").await.unwrap().unwrap(),
            b"preserve-this-encrypted-record"
        );
        assert!(
            !std::fs::read(live_root.join("backup/credential.secret"))
                .unwrap()
                .windows(b"preserve-this-encrypted-record".len())
                .any(|window| window == b"preserve-this-encrypted-record")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn failed_tpm_rebind_restores_the_previously_usable_wrapper() {
        #[derive(Clone)]
        struct TestTpmProvider([u8; 32]);
        impl TpmCredentialProvider for TestTpmProvider {
            fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
                seal_recovery_data(&self.0, b"test-rebind-rollback-v1", plaintext)
            }

            fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
                open_recovery_data(&self.0, b"test-rebind-rollback-v1", ciphertext)
            }
        }

        struct FailsAfterStaging {
            decryptions: std::sync::atomic::AtomicUsize,
        }
        impl TpmCredentialProvider for FailsAfterStaging {
            fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
                seal_recovery_data(&[0x76; 32], b"test-rebind-rollback-v1", plaintext)
            }

            fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
                if self
                    .decryptions
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    != 0
                {
                    bail!("simulated TPM became unavailable after staging")
                }
                open_recovery_data(&[0x76; 32], b"test-rebind-rollback-v1", ciphertext)
            }
        }

        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let live_root = root.join("live");
        let recovery_key = [0x77; 32];
        let original_provider: Arc<dyn TpmCredentialProvider> =
            Arc::new(TestTpmProvider([0x75; 32]));
        let store = RecoverableTpmVaultStore::initialize_with_tpm_provider(
            &live_root,
            &recovery_key,
            Some(Arc::clone(&original_provider)),
        )
        .unwrap();
        store
            .put("backup", "credential", b"still-recoverable")
            .await
            .unwrap();

        let wrapper_path = live_root
            .join(RecoverableTpmVaultStore::DIRECTORY)
            .join(RecoverableTpmVaultStore::HOST_STORE)
            .join(RecoverableTpmVaultStore::HOST_NAMESPACE)
            .join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY));
        let original_wrapper = std::fs::read(&wrapper_path).unwrap();
        let replacement_provider: Arc<dyn TpmCredentialProvider> = Arc::new(FailsAfterStaging {
            decryptions: std::sync::atomic::AtomicUsize::new(0),
        });

        assert!(
            RecoverableTpmVaultStore::rebind_tpm_wrapper_with_provider(
                &live_root,
                &recovery_key,
                Some(replacement_provider),
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&wrapper_path).unwrap(), original_wrapper);
        let still_open =
            RecoverableTpmVaultStore::open_with_tpm_provider(&live_root, Some(original_provider))
                .unwrap();
        assert_eq!(
            still_open
                .get("backup", "credential")
                .await
                .unwrap()
                .unwrap(),
            b"still-recoverable"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn failed_replacement_tpm_restore_preserves_package_and_publishes_nothing() {
        #[derive(Clone)]
        struct TestTpmProvider {
            fail_decrypt: bool,
        }
        impl TpmCredentialProvider for TestTpmProvider {
            fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
                seal_recovery_data(&[0x5a; 32], b"restore-failure-test-v1", plaintext)
            }

            fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
                if self.fail_decrypt {
                    bail!("simulated replacement TPM verification failure")
                }
                open_recovery_data(&[0x5a; 32], b"restore-failure-test-v1", ciphertext)
            }
        }

        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let source_root = root.join("source");
        let recovery_key = [0x5b; 32];
        let source_provider: Arc<dyn TpmCredentialProvider> = Arc::new(TestTpmProvider {
            fail_decrypt: false,
        });
        let source = RecoverableTpmVaultStore::initialize_with_tpm_provider(
            &source_root,
            &recovery_key,
            Some(Arc::clone(&source_provider)),
        )
        .unwrap();
        source
            .put("backup", "credential", b"keep-recovery-package")
            .await
            .unwrap();
        let package = root.join("portable-recovery");
        assert_eq!(
            source
                .export_recovery_package(&package, &recovery_key)
                .unwrap(),
            1
        );

        let destination = root.join("replacement-host");
        assert!(
            RecoverableTpmVaultStore::restore_from_package_with_tpm_provider(
                &package,
                &destination,
                &recovery_key,
                Some(Arc::new(TestTpmProvider { fail_decrypt: true })),
            )
            .is_err()
        );

        assert!(!destination.exists());
        assert_eq!(
            EncryptedVaultStore::verify_recovery_package_integrity(&package, &recovery_key)
                .unwrap(),
            1
        );
        assert!(std::fs::read_dir(&root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("recoverable-restore")
        }));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recoverable_tpm_vault_survives_tpm_loss_and_rewraps_on_restore() {
        const TEST_HOST_KEY: [u8; 32] = [0x31; 32];
        fn fake_host_wrapper(root: &Path, key: &[u8; 32]) -> Result<()> {
            let directory = root.join(RecoverableTpmVaultStore::HOST_NAMESPACE);
            create_private_directory(&directory)?;
            let wrapper = seal_recovery_data(&TEST_HOST_KEY, b"test-host-wrapper-v1", key)?;
            private_create_new(
                &directory.join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY)),
                &wrapper,
            )?;
            Ok(())
        }
        fn fake_verify_wrappers(root: &Path, recovery_key: &[u8; 32]) -> Result<()> {
            let host_directory = root
                .join(RecoverableTpmVaultStore::DIRECTORY)
                .join(RecoverableTpmVaultStore::HOST_STORE)
                .join(RecoverableTpmVaultStore::HOST_NAMESPACE);
            let host_wrapper = std::fs::read(
                host_directory.join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY)),
            )?;
            let host_key =
                open_recovery_data(&TEST_HOST_KEY, b"test-host-wrapper-v1", &host_wrapper)?;
            let recovery_wrapper = RecoverableTpmVaultStore::read_recovery_wrapper(root)?;
            let recovery_data =
                RecoverableTpmVaultStore::unwrap_recovery_key(&recovery_wrapper, recovery_key)?;
            if host_key.as_slice() != recovery_data.as_slice() {
                bail!("fake host and recovery wrappers differ")
            }
            Ok(())
        }

        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let recovery_key = [0x41; 32];
        let store = RecoverableTpmVaultStore::initialize_with_host_wrapper(
            root.join("live"),
            &recovery_key,
            fake_host_wrapper,
            fake_verify_wrappers,
        )
        .unwrap();
        store
            .put("backup", "credential", b"never-plaintext-on-disk")
            .await
            .unwrap();
        let live_root = root.join("live");
        let new_recovery_key = [0x43; 32];
        RecoverableTpmVaultStore::rotate_recovery_key(&live_root, &recovery_key, &new_recovery_key)
            .unwrap();
        assert!(
            RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &recovery_key).is_err()
        );
        assert!(
            RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &new_recovery_key).is_ok()
        );
        let wrapper_path = live_root
            .join(RecoverableTpmVaultStore::DIRECTORY)
            .join(RecoverableTpmVaultStore::HOST_STORE)
            .join(RecoverableTpmVaultStore::HOST_NAMESPACE)
            .join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY));
        let host_wrapper = std::fs::read(&wrapper_path).unwrap();
        assert!(
            !host_wrapper
                .windows(b"never-plaintext-on-disk".len())
                .any(|window| window == b"never-plaintext-on-disk")
        );

        let package = root.join("portable-package");
        assert_eq!(
            store
                .export_recovery_package(&package, &new_recovery_key)
                .unwrap(),
            1
        );
        assert!(
            store
                .export_recovery_package(root.join("wrong-key-package"), &[0x42; 32])
                .is_err()
        );

        // Simulate an irrecoverable TPM: the recovery path must operate from the external key
        // and authenticated wrapper alone, without reading the host wrapper.
        let old_host_wrapper = root.join("host-wrapper.unavailable");
        std::fs::rename(&wrapper_path, &old_host_wrapper).unwrap();
        let post_loss_recovery_key = [0x44; 32];
        RecoverableTpmVaultStore::rotate_recovery_key(
            &live_root,
            &new_recovery_key,
            &post_loss_recovery_key,
        )
        .unwrap();
        assert!(
            RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &new_recovery_key)
                .is_err()
        );
        let recovered =
            RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &post_loss_recovery_key)
                .unwrap();
        assert_eq!(
            recovered
                .get("backup", "credential")
                .await
                .unwrap()
                .unwrap(),
            b"never-plaintext-on-disk"
        );
        let post_loss_package = root.join("portable-after-tpm-loss");
        assert_eq!(
            recovered
                .export_recovery_package(&post_loss_package, &post_loss_recovery_key)
                .unwrap(),
            1
        );
        let occupied = root.join("occupied-restore-target");
        create_private_directory(&occupied).unwrap();
        std::fs::write(occupied.join("sentinel"), b"retain this directory").unwrap();
        assert!(
            RecoverableTpmVaultStore::restore_from_package_with(
                &post_loss_package,
                &occupied,
                &post_loss_recovery_key,
                fake_host_wrapper,
                fake_verify_wrappers,
            )
            .is_err()
        );
        assert_eq!(
            std::fs::read(occupied.join("sentinel")).unwrap(),
            b"retain this directory"
        );
        let restored_root = root.join("restored-on-new-host");
        assert_eq!(
            RecoverableTpmVaultStore::restore_from_package_with(
                &post_loss_package,
                &restored_root,
                &post_loss_recovery_key,
                fake_host_wrapper,
                fake_verify_wrappers,
            )
            .unwrap(),
            1
        );
        let restored = RecoverableTpmVaultStore::open_with_recovery_key(
            &restored_root,
            &post_loss_recovery_key,
        )
        .unwrap();
        assert_eq!(
            restored.get("backup", "credential").await.unwrap().unwrap(),
            b"never-plaintext-on-disk"
        );
        assert!(
            !std::fs::read(restored_root.join("backup/credential.secret"))
                .unwrap()
                .windows(b"never-plaintext-on-disk".len())
                .any(|window| window == b"never-plaintext-on-disk")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn tpm_loss_recovery_export_and_replacement_tpm_restore_round_trip() {
        #[derive(Clone)]
        struct TestTpmProvider([u8; 32]);

        impl TpmCredentialProvider for TestTpmProvider {
            fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
                seal_recovery_data(&self.0, b"replacement-tpm-test-v1", plaintext)
            }

            fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
                open_recovery_data(&self.0, b"replacement-tpm-test-v1", ciphertext)
            }
        }

        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let source_tpm: Arc<dyn TpmCredentialProvider> = Arc::new(TestTpmProvider([0x31; 32]));
        let replacement_tpm: Arc<dyn TpmCredentialProvider> = Arc::new(TestTpmProvider([0x32; 32]));
        let initial_recovery_key = [0x41; 32];
        let rotated_recovery_key = [0x42; 32];
        let source_root = root.join("source-vault");
        let source = RecoverableTpmVaultStore::initialize_with_tpm_provider(
            &source_root,
            &initial_recovery_key,
            Some(Arc::clone(&source_tpm)),
        )
        .unwrap();
        source
            .put("oidc", "client-secret", b"recover-me-after-host-loss")
            .await
            .unwrap();

        // Simulate losing access to the old TPM wrapper. Rotation and export must depend only on
        // the independent recovery key, then restoration must bind the same vault key to the
        // replacement TPM before the staged directory is published.
        let host_wrapper = source_root
            .join(RecoverableTpmVaultStore::DIRECTORY)
            .join(RecoverableTpmVaultStore::HOST_STORE)
            .join(RecoverableTpmVaultStore::HOST_NAMESPACE)
            .join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY));
        let unavailable_wrapper = root.join("old-tpm-wrapper.unavailable");
        std::fs::rename(&host_wrapper, &unavailable_wrapper).unwrap();
        assert!(
            RecoverableTpmVaultStore::open_with_tpm_provider(
                &source_root,
                Some(Arc::clone(&source_tpm))
            )
            .is_err()
        );

        RecoverableTpmVaultStore::rotate_recovery_key(
            &source_root,
            &initial_recovery_key,
            &rotated_recovery_key,
        )
        .unwrap();
        assert!(
            RecoverableTpmVaultStore::open_with_recovery_key(&source_root, &initial_recovery_key)
                .is_err()
        );
        let recovered_source =
            RecoverableTpmVaultStore::open_with_recovery_key(&source_root, &rotated_recovery_key)
                .unwrap();
        let package = root.join("portable-recovery");
        assert_eq!(
            recovered_source
                .export_recovery_package(&package, &rotated_recovery_key)
                .unwrap(),
            1
        );

        let restored_root = root.join("replacement-vault");
        assert_eq!(
            RecoverableTpmVaultStore::restore_from_package_with_tpm_provider(
                &package,
                &restored_root,
                &rotated_recovery_key,
                Some(Arc::clone(&replacement_tpm)),
            )
            .unwrap(),
            1
        );
        let restored = RecoverableTpmVaultStore::open_with_tpm_provider(
            &restored_root,
            Some(Arc::clone(&replacement_tpm)),
        )
        .unwrap();
        assert_eq!(
            restored
                .get("oidc", "client-secret")
                .await
                .unwrap()
                .unwrap(),
            b"recover-me-after-host-loss"
        );
        assert!(
            RecoverableTpmVaultStore::open_with_tpm_provider(&restored_root, Some(source_tpm),)
                .is_err()
        );
        assert_eq!(
            RecoverableTpmVaultStore::open_with_recovery_key(
                &restored_root,
                &rotated_recovery_key,
            )
            .unwrap()
            .get("oidc", "client-secret")
            .await
            .unwrap()
            .unwrap(),
            b"recover-me-after-host-loss"
        );

        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recoverable_tpm_vault_rejects_a_corrupt_recovery_wrapper_without_publishing_export() {
        const TEST_HOST_KEY: [u8; 32] = [0x51; 32];
        fn fake_host_wrapper(root: &Path, key: &[u8; 32]) -> Result<()> {
            let directory = root.join(RecoverableTpmVaultStore::HOST_NAMESPACE);
            create_private_directory(&directory)?;
            let wrapper = seal_recovery_data(&TEST_HOST_KEY, b"test-host-wrapper-v1", key)?;
            private_create_new(
                &directory.join(format!("{}.cred", RecoverableTpmVaultStore::HOST_KEY)),
                &wrapper,
            )?;
            Ok(())
        }

        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let live_root = root.join("live");
        let recovery_key = [0x61; 32];
        let store = RecoverableTpmVaultStore::initialize_with_host_wrapper(
            &live_root,
            &recovery_key,
            fake_host_wrapper,
            |_, _| Ok(()),
        )
        .unwrap();
        store
            .put("backup", "credential", b"secret-remains-encrypted")
            .await
            .unwrap();

        let vault_root = live_root.join(RecoverableTpmVaultStore::DIRECTORY);
        let recovery_wrapper_path = vault_root.join(RecoverableTpmVaultStore::RECOVERY_FILE);
        let original_wrapper = std::fs::read(&recovery_wrapper_path).unwrap();
        let mut corrupt_wrapper = original_wrapper.clone();
        corrupt_wrapper[0] ^= 0x80;
        std::fs::write(&recovery_wrapper_path, &corrupt_wrapper).unwrap();

        assert!(
            RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &recovery_key).is_err(),
            "the recovery path must authenticate its independent wrapper before using it"
        );
        let package = root.join("must-not-be-published");
        assert!(
            store
                .export_recovery_package(&package, &recovery_key)
                .is_err()
        );
        assert!(!package.exists());
        assert_eq!(
            std::fs::read(&recovery_wrapper_path).unwrap(),
            corrupt_wrapper
        );
        let secret_record = std::fs::read(live_root.join("backup/credential.secret")).unwrap();
        assert!(
            !secret_record
                .windows(b"secret-remains-encrypted".len())
                .any(|window| window == b"secret-remains-encrypted")
        );

        std::fs::write(&recovery_wrapper_path, original_wrapper).unwrap();
        assert_eq!(
            RecoverableTpmVaultStore::open_with_recovery_key(&live_root, &recovery_key)
                .unwrap()
                .get("backup", "credential")
                .await
                .unwrap()
                .unwrap(),
            b"secret-remains-encrypted"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn mocked_machine_credential_export_is_encrypted_before_writing_and_imports_to_vault() {
        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let secret_root = root.join("secrets");
        let source = EncryptedVaultStore::new(&secret_root).unwrap();
        source
            .put("oidc", "fallback", b"fallback-plaintext")
            .await
            .unwrap();
        create_private_directory(&secret_root.join("backup")).unwrap();
        create_private_directory(&secret_root.join("oidc")).unwrap();
        private_create_new(
            &secret_root.join("backup/offsite.cred"),
            b"mock-machine-ciphertext",
        )
        .unwrap();
        private_create_new(
            &secret_root.join("oidc/fallback.cred"),
            b"shadowed-mock-machine-ciphertext",
        )
        .unwrap();
        let package = root.join("machine-recovery");
        let target = root.join("restored");
        let recovery_key = [0x63; 32];
        let count = export_recovery_package_with(&secret_root, &package, &recovery_key, |path| {
            assert!(path.ends_with("backup/offsite.cred"));
            Ok(b"machine-credential-plaintext".to_vec())
        })
        .unwrap();
        assert_eq!(count, 2);
        assert!(!package.join("backup/offsite.cred").exists());
        assert!(package.join("backup/offsite.secret").is_file());
        for entry in std::fs::read_dir(&package).unwrap() {
            let entry = entry.unwrap();
            if entry.path().is_dir() {
                for record in std::fs::read_dir(entry.path()).unwrap() {
                    let bytes = std::fs::read(record.unwrap().path()).unwrap();
                    assert!(
                        !bytes
                            .windows(b"machine-credential-plaintext".len())
                            .any(|window| window == b"machine-credential-plaintext")
                    );
                    assert!(
                        !bytes
                            .windows(b"fallback-plaintext".len())
                            .any(|window| window == b"fallback-plaintext")
                    );
                    assert!(
                        !bytes
                            .windows(b"mock-machine-ciphertext".len())
                            .any(|window| window == b"mock-machine-ciphertext")
                    );
                }
            }
        }
        EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).unwrap();
        let restored = EncryptedVaultStore::open_existing(target).unwrap();
        assert_eq!(
            restored.get("backup", "offsite").await.unwrap().unwrap(),
            b"machine-credential-plaintext"
        );
        assert_eq!(
            restored.get("oidc", "fallback").await.unwrap().unwrap(),
            b"fallback-plaintext"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn interrupted_machine_credential_write_does_not_hide_committed_value_from_recovery() {
        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let secret_root = root.join("secrets");
        create_private_directory(&secret_root).unwrap();
        let namespace = secret_root.join("backup");
        create_private_directory(&namespace).unwrap();
        private_create_new(
            &namespace.join("identity.cred"),
            b"committed-machine-ciphertext",
        )
        .unwrap();
        private_create_new(
            &namespace.join(format!("identity.cred.tmp-{}", "a1".repeat(16))),
            b"interrupted-uncommitted-ciphertext",
        )
        .unwrap();

        assert!(is_abandoned_credential_temp(&format!(
            "identity.cred.tmp-{}",
            "a1".repeat(16)
        )));
        assert!(!is_abandoned_credential_temp(
            "identity.cred.tmp-not-random"
        ));
        assert!(!is_abandoned_credential_temp("identity.cred.tmp-../other"));

        let package = root.join("recovery-package");
        let target = root.join("restored");
        let recovery_key = [0x45; 32];
        let count = export_recovery_package_with(&secret_root, &package, &recovery_key, |path| {
            assert!(path.ends_with("backup/identity.cred"));
            Ok(b"previous-committed-secret".to_vec())
        })
        .unwrap();
        assert_eq!(count, 1);
        let package_records = std::fs::read_dir(package.join("backup"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(
            package_records,
            vec![std::ffi::OsString::from("identity.secret")]
        );
        EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).unwrap();
        let restored = EncryptedVaultStore::open_existing(target).unwrap();
        assert_eq!(
            restored.get("backup", "identity").await.unwrap().unwrap(),
            b"previous-committed-secret"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn mocked_machine_credential_export_failure_publishes_nothing_and_cleans_temporary_vault() {
        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let secret_root = root.join("secrets");
        EncryptedVaultStore::new(&secret_root).unwrap();
        create_private_directory(&secret_root.join("backup")).unwrap();
        private_create_new(
            &secret_root.join("backup/offsite.cred"),
            b"mock-machine-ciphertext",
        )
        .unwrap();
        let package = root.join("machine-recovery");
        assert!(
            export_recovery_package_with(&secret_root, &package, &[0x55; 32], |_| bail!(
                "injected systemd-creds decrypt failure"
            ),)
            .is_err()
        );
        assert!(!package.exists());
        assert!(std::fs::read_dir(&root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("credential-export")
        }));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recovery_package_rejects_wrong_keys_and_preserves_existing_destinations() {
        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let source = EncryptedVaultStore::new(root.join("source")).unwrap();
        source
            .put("nodes", "identity", b"identity-secret")
            .await
            .unwrap();
        let package = root.join("package");
        let target = root.join("target");
        let recovery_key = [0x31; 32];
        source
            .export_recovery_package(&package, &recovery_key)
            .unwrap();

        assert!(EncryptedVaultStore::recover_from_package(&package, &target, &[0x32; 32]).is_err());
        assert!(!target.exists());
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("keep"), b"existing-data").unwrap();
        assert!(
            EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).is_err()
        );
        assert_eq!(
            std::fs::read(target.join("keep")).unwrap(),
            b"existing-data"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recovery_package_key_rotation_keeps_the_old_package_until_new_key_is_verified() {
        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let source = EncryptedVaultStore::new(root.join("source")).unwrap();
        source
            .put("backup", "identity", b"recoverable-after-rotation")
            .await
            .unwrap();
        let old_package = root.join("old-package");
        let new_package = root.join("new-package");
        let old_key = [0x21; 32];
        let new_key = [0x22; 32];
        source
            .export_recovery_package(&old_package, &old_key)
            .unwrap();

        assert_eq!(
            EncryptedVaultStore::rotate_recovery_package(
                &old_package,
                &new_package,
                &old_key,
                &new_key,
            )
            .unwrap(),
            1
        );
        assert!(old_package.exists());
        let old_restore = root.join("old-restore");
        EncryptedVaultStore::recover_from_package(&old_package, &old_restore, &old_key).unwrap();
        assert!(
            EncryptedVaultStore::recover_from_package(
                &new_package,
                root.join("rejected"),
                &old_key
            )
            .is_err()
        );
        let restored_path = root.join("new-restore");
        EncryptedVaultStore::recover_from_package(&new_package, &restored_path, &new_key).unwrap();
        let restored = EncryptedVaultStore::open_existing(restored_path).unwrap();
        assert_eq!(
            restored.get("backup", "identity").await.unwrap().unwrap(),
            b"recoverable-after-rotation"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn rejected_recovery_rotation_keeps_the_original_package_recoverable() {
        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let source = EncryptedVaultStore::new(root.join("source")).unwrap();
        source
            .put("backup", "identity", b"still-recoverable")
            .await
            .unwrap();
        let package = root.join("package");
        let old_key = [0x61; 32];
        let new_key = [0x62; 32];
        source.export_recovery_package(&package, &old_key).unwrap();
        let manifest_before =
            std::fs::read(package.join(EncryptedVaultStore::PACKAGE_MANIFEST)).unwrap();

        assert!(
            EncryptedVaultStore::rotate_recovery_package(
                &package,
                root.join("same-key"),
                &old_key,
                &old_key,
            )
            .is_err()
        );
        assert!(
            EncryptedVaultStore::rotate_recovery_package(
                &package,
                root.join("wrong-old-key"),
                &[0x63; 32],
                &new_key,
            )
            .is_err()
        );

        let occupied = root.join("occupied");
        std::fs::create_dir(&occupied).unwrap();
        std::fs::write(occupied.join("keep"), b"existing destination").unwrap();
        assert!(
            EncryptedVaultStore::rotate_recovery_package(&package, &occupied, &old_key, &new_key,)
                .is_err()
        );
        assert_eq!(
            std::fs::read(occupied.join("keep")).unwrap(),
            b"existing destination"
        );
        assert_eq!(
            std::fs::read(package.join(EncryptedVaultStore::PACKAGE_MANIFEST)).unwrap(),
            manifest_before
        );
        assert_eq!(
            EncryptedVaultStore::verify_recovery_package_integrity(&package, &old_key).unwrap(),
            1
        );
        let restored_path = root.join("restored-after-rejected-rotation");
        EncryptedVaultStore::recover_from_package(&package, &restored_path, &old_key).unwrap();
        let restored = EncryptedVaultStore::open_existing(restored_path).unwrap();
        assert_eq!(
            restored.get("backup", "identity").await.unwrap().unwrap(),
            b"still-recoverable"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn recovery_package_rejects_tampered_or_missing_records_without_publishing() {
        let root = temporary_vault_root();
        create_private_directory(&root).unwrap();
        let source = EncryptedVaultStore::new(root.join("source")).unwrap();
        source.put("apps", "token", b"app-token").await.unwrap();
        source
            .put("apps", "password", b"app-password")
            .await
            .unwrap();
        let package = root.join("package");
        let recovery_key = [0x77; 32];
        source
            .export_recovery_package(&package, &recovery_key)
            .unwrap();
        let target = root.join("target");
        let manifest_path = package.join(EncryptedVaultStore::PACKAGE_MANIFEST);
        let manifest = std::fs::read(&manifest_path).unwrap();
        let mut corrupt_manifest = manifest.clone();
        let last = corrupt_manifest.len() - 1;
        corrupt_manifest[last] ^= 1;
        std::fs::write(&manifest_path, corrupt_manifest).unwrap();
        restrict_file_permissions(&manifest_path).unwrap();
        assert!(
            EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).is_err()
        );
        assert!(!target.exists());
        let rotated = root.join("rotated");
        assert!(
            EncryptedVaultStore::rotate_recovery_package(
                &package,
                &rotated,
                &recovery_key,
                &[0x78; 32],
            )
            .is_err()
        );
        assert!(!rotated.exists());
        std::fs::write(&manifest_path, manifest).unwrap();
        restrict_file_permissions(&manifest_path).unwrap();

        let record = package.join("apps/token.secret");
        let mut ciphertext = std::fs::read(&record).unwrap();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0x80;
        std::fs::write(&record, ciphertext).unwrap();
        restrict_file_permissions(&record).unwrap();
        assert!(
            EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).is_err()
        );
        assert!(!target.exists());

        std::fs::remove_file(&record).unwrap();
        assert!(
            EncryptedVaultStore::recover_from_package(&package, &target, &recovery_key).is_err()
        );
        assert!(!target.exists());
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
    async fn encrypted_vault_rejects_dangling_secret_symlinks_for_read_and_delete() {
        use std::os::unix::fs::symlink;

        let root = temporary_vault_root();
        let store = EncryptedVaultStore::new(&root).unwrap();
        let namespace = root.join("oidc");
        std::fs::create_dir(&namespace).unwrap();
        let path = namespace.join("client.secret");
        symlink(root.join("missing-secret-target"), &path).unwrap();

        assert!(store.get("oidc", "client").await.is_err());
        assert!(store.delete("oidc", "client").await.is_err());
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!root.join("missing-secret-target").exists());

        std::fs::remove_file(path).unwrap();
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
