use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    MAX_NATIVE_PLUGIN_OPERATION_BYTES, NATIVE_PLUGIN_DESCRIPTOR_V1_SYMBOL,
    NATIVE_PLUGIN_HOST_ABI_V1, NATIVE_PLUGIN_HOST_ABI_V2, NATIVE_PLUGIN_HOST_CAPABILITY_LOG,
    NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME, NATIVE_PLUGIN_OPERATIONS_V1_SYMBOL,
    NATIVE_PLUGIN_OPERATIONS_V2_SYMBOL, NATIVE_PLUGIN_OPERATIONS_V3_SYMBOL, NativeAbiBytes,
    NativeAbiString, NativePluginDescriptorV1Fn, NativePluginHostFunctionsV1,
    NativePluginHostFunctionsV2, NativePluginLifecycleV1Fn, NativePluginOperationsV1Fn,
    NativePluginOperationsV2Fn, NativePluginOperationsV3Fn, NativePluginRequestV1,
    NativePluginResponseV1, Plugin, PluginMetadata, PluginTier, ValidatedNativePluginDescriptor,
    ValidatedNativePluginOperationsV1, ValidatedNativePluginOperationsV2,
    ValidatedNativePluginOperationsV3, validate_native_plugin_descriptor_v1,
    validate_native_plugin_operations_v1, validate_native_plugin_operations_v2,
    validate_native_plugin_operations_v3, validate_native_plugin_response_v1,
};
use libloading::Library;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const MAX_NATIVE_PLUGIN_LOG_BYTES: usize = 4096;

unsafe extern "C" fn native_plugin_log_v1(level: u32, message: *const u8, len: usize) -> i32 {
    if len > MAX_NATIVE_PLUGIN_LOG_BYTES || (message.is_null() && len != 0) {
        return -1;
    }
    let bytes = if len == 0 {
        &[]
    } else {
        // SAFETY: caller contract requires a readable borrowed message for `len` bytes.
        unsafe { std::slice::from_raw_parts(message, len) }
    };
    let Ok(message) = std::str::from_utf8(bytes) else {
        return -1;
    };
    match level {
        1 => tracing::error!(target: "homekhelper_native_plugin", "{message}"),
        2 => tracing::warn!(target: "homekhelper_native_plugin", "{message}"),
        3 => tracing::info!(target: "homekhelper_native_plugin", "{message}"),
        4 => tracing::debug!(target: "homekhelper_native_plugin", "{message}"),
        _ => return -1,
    }
    0
}

static NATIVE_PLUGIN_HOST_FUNCTIONS_V1: NativePluginHostFunctionsV1 = NativePluginHostFunctionsV1 {
    abi_version: NATIVE_PLUGIN_HOST_ABI_V1,
    struct_size: std::mem::size_of::<NativePluginHostFunctionsV1>() as u32,
    log: Some(native_plugin_log_v1),
};

unsafe extern "C" fn native_plugin_unix_time_ms_v2(output: *mut u64) -> i32 {
    if output.is_null() {
        return -1;
    }
    let Ok(duration) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return -1;
    };
    // SAFETY: a non-null writable output pointer is part of this synchronous callback contract.
    unsafe { *output = duration.as_millis().min(u64::MAX as u128) as u64 };
    0
}

static NATIVE_PLUGIN_HOST_FUNCTIONS_V2: NativePluginHostFunctionsV2 = NativePluginHostFunctionsV2 {
    abi_version: NATIVE_PLUGIN_HOST_ABI_V2,
    struct_size: std::mem::size_of::<NativePluginHostFunctionsV2>() as u32,
    capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_LOG | NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME,
    log: Some(native_plugin_log_v1),
    unix_time_ms: Some(native_plugin_unix_time_ms_v2),
};

#[derive(Clone, Copy)]
enum NativeOperationTable {
    V1(ValidatedNativePluginOperationsV1),
    V2(ValidatedNativePluginOperationsV2),
    V3(ValidatedNativePluginOperationsV3),
}

/// Verifies a native plugin before it is loaded. The core supplies a verifier backed by
/// a trusted signed generation manifest; this crate never enables unsigned code by default.
pub trait NativePluginVerifier: Send + Sync {
    fn verify(&self, path: &Path) -> Result<()>;
}

#[derive(Default)]
pub struct RejectUnsignedNativePlugins;

impl NativePluginVerifier for RejectUnsignedNativePlugins {
    fn verify(&self, _: &Path) -> Result<()> {
        bail!("unsigned native plugins are disabled")
    }
}

/// A verifier for payloads already authenticated by a signed generation manifest.
/// Signature-chain verification remains the generation manager's responsibility.
pub struct TrustedDigestVerifier {
    digests: BTreeMap<PathBuf, String>,
}

impl TrustedDigestVerifier {
    pub fn new(digests: BTreeMap<PathBuf, String>) -> Self {
        Self { digests }
    }
}

impl NativePluginVerifier for TrustedDigestVerifier {
    fn verify(&self, path: &Path) -> Result<()> {
        let path = fs::canonicalize(path).context("canonicalize native plugin")?;
        let expected = self
            .digests
            .get(&path)
            .context("native plugin is not in the trusted generation manifest")?;
        let actual = format!("{:x}", Sha256::digest(fs::read(&path)?));
        if &actual != expected {
            bail!("native plugin digest does not match trusted generation manifest")
        }
        Ok(())
    }
}

pub struct LoadedNativePlugin {
    pub descriptor: ValidatedNativePluginDescriptor,
    operations: Option<NativeOperationTable>,
    path: PathBuf,
    started: AtomicBool,
    // The library must remain alive for every function pointer or ABI string obtained from it.
    _library: Library,
}

impl LoadedNativePlugin {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Invoke an optional, versioned C request/response operation. Both input and output memory
    /// remain host-owned: the plugin receives borrowed pointers only for the duration of the call.
    pub fn invoke_operation(
        &self,
        operation: &str,
        payload: &[u8],
        output: &mut [u8],
    ) -> Result<NativeOperationResult> {
        let operations = self
            .operations
            .context("native plugin does not export an operation table")?;
        if operation.is_empty() || operation.len() > 1024 || !operation.is_ascii() {
            bail!("native plugin operation id is invalid")
        }
        if payload.len() > MAX_NATIVE_PLUGIN_OPERATION_BYTES
            || output.len() > MAX_NATIVE_PLUGIN_OPERATION_BYTES
        {
            bail!("native plugin operation exceeds the host buffer limit")
        }
        let request = NativePluginRequestV1 {
            struct_size: std::mem::size_of::<NativePluginRequestV1>() as u32,
            operation: NativeAbiString {
                ptr: operation.as_ptr(),
                len: operation.len(),
            },
            payload: NativeAbiBytes {
                ptr: payload.as_ptr(),
                len: payload.len(),
            },
        };
        let mut response = NativePluginResponseV1 {
            struct_size: std::mem::size_of::<NativePluginResponseV1>() as u32,
            status: -1,
            payload_len: 0,
        };
        // Safety: callback came from a validated table in a loaded library. Request and response
        // point to stack values retained for this call; output is a mutable host-owned buffer.
        let callback_status = unsafe {
            match operations {
                NativeOperationTable::V1(operations) => {
                    (operations.invoke)(&request, &mut response, output.as_mut_ptr(), output.len())
                }
                NativeOperationTable::V2(operations) => (operations.invoke)(
                    &NATIVE_PLUGIN_HOST_FUNCTIONS_V1,
                    &request,
                    &mut response,
                    output.as_mut_ptr(),
                    output.len(),
                ),
                NativeOperationTable::V3(operations) => (operations.invoke)(
                    &NATIVE_PLUGIN_HOST_FUNCTIONS_V2,
                    &request,
                    &mut response,
                    output.as_mut_ptr(),
                    output.len(),
                ),
            }
        };
        if callback_status != 0 {
            bail!("native plugin operation callback returned status {callback_status}")
        }
        let payload_len = validate_native_plugin_response_v1(response, output.len())?;
        Ok(NativeOperationResult {
            status: response.status,
            payload_len,
        })
    }

    /// Initialize the trusted plugin once after signature/digest and ABI validation.
    pub fn init(&self) -> Result<()> {
        self.call_lifecycle("init", self.descriptor.lifecycle.init)
    }

    /// Start the trusted plugin after successful initialization.
    pub fn start(&self) -> Result<()> {
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        if let Err(error) = self.call_lifecycle("start", self.descriptor.lifecycle.start) {
            self.started.store(false, Ordering::Release);
            return Err(error);
        }
        Ok(())
    }

    /// Stop the trusted plugin before unloading its library. Dropping a loaded library while a
    /// plugin has active work is prohibited by the lifecycle contract.
    pub fn stop(&self) -> Result<()> {
        if !self.started.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        self.call_lifecycle("stop", self.descriptor.lifecycle.stop)
    }

    fn call_lifecycle(
        &self,
        phase: &str,
        callback: Option<NativePluginLifecycleV1Fn>,
    ) -> Result<()> {
        call_lifecycle_callback(phase, callback)
    }
}

/// Metadata for bytes the native plugin wrote into the caller's output buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeOperationResult {
    pub status: i32,
    pub payload_len: usize,
}

impl Drop for LoadedNativePlugin {
    fn drop(&mut self) {
        // The library is about to unload. A best-effort idempotent stop prevents a plugin that
        // was loaded outside the core registry from leaving code or callbacks active. Drop
        // cannot return an error; the normal lifecycle path still reports stop failures.
        let _ = self.stop();
    }
}

/// A verified native library participates in the same lifecycle manager as built-in plugins.
/// It remains privileged code: construction is possible only through `NativePluginLoader`, which
/// requires a trusted generation verifier before `Library::new` is called.
#[async_trait]
impl Plugin for LoadedNativePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.descriptor.id.clone(),
            name: self.descriptor.name.clone(),
            version: self.descriptor.version.clone(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::Native,
            platforms: vec![std::env::consts::OS.into()],
        }
    }

    async fn init(&self, _: homekhelper_plugin_api::PluginContext) -> Result<()> {
        LoadedNativePlugin::init(self)
    }

    async fn start(&self) -> Result<()> {
        LoadedNativePlugin::start(self)
    }

    async fn stop(&self) -> Result<()> {
        LoadedNativePlugin::stop(self)
    }
}

fn call_lifecycle_callback(phase: &str, callback: Option<NativePluginLifecycleV1Fn>) -> Result<()> {
    let callback = callback.context("native plugin lifecycle callback is missing")?;
    // Safety: the callback was read from a validated descriptor owned by `_library`, which is
    // retained for this call. Native plugins are trusted privileged code by design.
    let status = unsafe { callback() };
    if status != 0 {
        bail!(
            "native plugin {} lifecycle callback returned status {status}",
            phase
        )
    }
    Ok(())
}

pub struct NativePluginLoader;

fn load_operation_table(library: &Library) -> Result<Option<NativeOperationTable>> {
    let v3_symbol = format!("{NATIVE_PLUGIN_OPERATIONS_V3_SYMBOL}\0");
    // Prefer the newest table. An invalid exported V3 table is a hard ABI error, never a reason
    // to silently invoke an older callback contract from the same library.
    // SAFETY: lookup occurs while `library` remains alive, and the symbol type matches the header.
    if let Ok(entry) = unsafe { library.get::<NativePluginOperationsV3Fn>(v3_symbol.as_bytes()) } {
        // SAFETY: trusted plugin promises the V3 table-entry contract.
        let raw = unsafe { entry() };
        // SAFETY: the table remains owned by the loaded library during validation.
        return Ok(Some(NativeOperationTable::V3(unsafe {
            validate_native_plugin_operations_v3(raw)
        }?)));
    }

    let v2_symbol = format!("{NATIVE_PLUGIN_OPERATIONS_V2_SYMBOL}\0");
    // Prefer V2 when exported. An invalid V2 contract is a hard failure; silently falling back
    // could hide an ABI mismatch and run a different callback than the plugin intended.
    // SAFETY: lookup occurs while `library` remains alive, and the symbol type matches the header.
    if let Ok(entry) = unsafe { library.get::<NativePluginOperationsV2Fn>(v2_symbol.as_bytes()) } {
        // SAFETY: trusted plugin promises the V2 table-entry contract.
        let raw = unsafe { entry() };
        // SAFETY: the table stays owned by the loaded library for this validation call.
        return Ok(Some(NativeOperationTable::V2(unsafe {
            validate_native_plugin_operations_v2(raw)
        }?)));
    }

    let v1_symbol = format!("{NATIVE_PLUGIN_OPERATIONS_V1_SYMBOL}\0");
    // SAFETY: lookup occurs while `library` remains alive, and the symbol type matches the header.
    match unsafe { library.get::<NativePluginOperationsV1Fn>(v1_symbol.as_bytes()) } {
        Ok(entry) => {
            // SAFETY: trusted plugin promises the V1 table-entry contract.
            let raw = unsafe { entry() };
            // SAFETY: the table stays owned by the loaded library for this validation call.
            Ok(Some(NativeOperationTable::V1(unsafe {
                validate_native_plugin_operations_v1(raw)
            }?)))
        }
        Err(_) => Ok(None),
    }
}

impl NativePluginLoader {
    pub fn load(
        path: impl AsRef<Path>,
        verifier: &dyn NativePluginVerifier,
    ) -> Result<LoadedNativePlugin> {
        let path = fs::canonicalize(path.as_ref()).context("canonicalize native plugin")?;
        if !fs::metadata(&path)?.is_file() {
            bail!("native plugin is not a regular file")
        }
        verifier.verify(&path)?;

        // Safety: the library has passed the caller-provided trusted-generation verifier.
        // Its lifetime is retained in LoadedNativePlugin, so descriptor pointers stay valid.
        let library = unsafe { Library::new(&path) }.context("load native plugin library")?;
        let descriptor = {
            let symbol = format!("{NATIVE_PLUGIN_DESCRIPTOR_V1_SYMBOL}\0");
            // Safety: the symbol name is NUL-terminated and the loaded library remains alive.
            let entry = unsafe { library.get::<NativePluginDescriptorV1Fn>(symbol.as_bytes()) }
                .context("native plugin has no V1 descriptor symbol")?;
            // Safety: trusted native plugin code promises the V1 entry-point contract.
            let raw = unsafe { entry() };
            // Safety: the loaded library remains alive and the entry-point contract guarantees
            // the descriptor and its strings are readable for this validation call.
            unsafe { validate_native_plugin_descriptor_v1(raw) }?
        };
        let operations = load_operation_table(&library)?;
        Ok(LoadedNativePlugin {
            descriptor,
            operations,
            path,
            started: AtomicBool::new(false),
            _library: library,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::{
        process::Command,
        time::{SystemTime, UNIX_EPOCH},
    };

    unsafe extern "C" fn lifecycle_success() -> i32 {
        0
    }

    unsafe extern "C" fn lifecycle_failure() -> i32 {
        7
    }

    #[test]
    fn unsigned_native_plugins_are_refused_by_default() {
        assert!(
            RejectUnsignedNativePlugins
                .verify(Path::new("plugin.so"))
                .is_err()
        );
    }

    #[test]
    fn trusted_digest_verifier_rejects_unknown_plugins() {
        let verifier = TrustedDigestVerifier::new(BTreeMap::new());
        assert!(verifier.verify(Path::new("missing-plugin.so")).is_err());
    }

    #[test]
    fn lifecycle_callbacks_require_success_status() {
        assert!(call_lifecycle_callback("start", Some(lifecycle_success)).is_ok());
        assert!(call_lifecycle_callback("start", Some(lifecycle_failure)).is_err());
        assert!(call_lifecycle_callback("start", None).is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn loads_a_digest_verified_c_abi_example_and_runs_its_lifecycle() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("homekhelper-native-plugin-{nonce}"));
        fs::create_dir_all(&directory).unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/native_echo.c");
        #[cfg(target_os = "macos")]
        let library = directory.join("plugin.dylib");
        #[cfg(not(target_os = "macos"))]
        let library = directory.join("plugin.so");
        let include_directory =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
        let mut compiler = Command::new("cc");
        compiler.arg("-I").arg(include_directory);
        #[cfg(target_os = "macos")]
        compiler.args(["-dynamiclib", "-o"]);
        #[cfg(not(target_os = "macos"))]
        compiler.args(["-shared", "-fPIC", "-o"]);
        let output = compiler.arg(&library).arg(&source).output().unwrap();
        assert!(
            output.status.success(),
            "compile native plugin fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let library = fs::canonicalize(library).unwrap();
        let mut trusted = BTreeMap::new();
        trusted.insert(
            library.clone(),
            format!("{:x}", Sha256::digest(fs::read(&library).unwrap())),
        );
        let plugin = NativePluginLoader::load(&library, &TrustedDigestVerifier::new(trusted))
            .expect("load a verified C ABI plugin");
        assert_eq!(plugin.metadata().id, "example.native-echo");
        plugin.init().unwrap();
        plugin.start().unwrap();
        let mut output = [0_u8; 8];
        let response = plugin
            .invoke_operation("echo", b"pong", &mut output)
            .unwrap();
        assert_eq!(response.status, 0);
        assert_eq!(&output[..response.payload_len], b"pong");
        plugin.stop().unwrap();
        drop(plugin);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn invokes_v2_operations_with_the_versioned_host_table() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("homekhelper-native-v2-{nonce}"));
        fs::create_dir_all(&directory).unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/native_echo_v2.c");
        #[cfg(target_os = "macos")]
        let library_path = directory.join("plugin.dylib");
        #[cfg(not(target_os = "macos"))]
        let library_path = directory.join("plugin.so");
        let include_directory =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
        let mut compiler = Command::new("cc");
        compiler.arg("-I").arg(include_directory);
        #[cfg(target_os = "macos")]
        compiler.args(["-dynamiclib", "-o"]);
        #[cfg(not(target_os = "macos"))]
        compiler.args(["-shared", "-fPIC", "-o"]);
        let output = compiler.arg(&library_path).arg(&source).output().unwrap();
        assert!(
            output.status.success(),
            "compile V2 native plugin fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let library_path = fs::canonicalize(library_path).unwrap();
        let mut trusted = BTreeMap::new();
        trusted.insert(
            library_path.clone(),
            format!("{:x}", Sha256::digest(fs::read(&library_path).unwrap())),
        );
        let plugin = NativePluginLoader::load(&library_path, &TrustedDigestVerifier::new(trusted))
            .expect("load a digest-verified V2 C ABI plugin");
        assert_eq!(plugin.metadata().id, "example.native-v2-echo");
        let mut output = [0_u8; 8];
        let response = plugin
            .invoke_operation("echo", b"pong", &mut output)
            .unwrap();
        assert_eq!(response.status, 0);
        assert_eq!(&output[..response.payload_len], b"pong");
        drop(plugin);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn rejects_v2_abi_mismatch_without_invoking_plugin_callback() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("homekhelper-native-bad-v2-{nonce}"));
        fs::create_dir_all(&directory).unwrap();
        let source =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/native_bad_operations_v2.c");
        #[cfg(target_os = "macos")]
        let library_path = directory.join("plugin.dylib");
        #[cfg(not(target_os = "macos"))]
        let library_path = directory.join("plugin.so");
        let include_directory =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
        let mut compiler = Command::new("cc");
        compiler.arg("-I").arg(include_directory);
        #[cfg(target_os = "macos")]
        compiler.args(["-dynamiclib", "-o"]);
        #[cfg(not(target_os = "macos"))]
        compiler.args(["-shared", "-fPIC", "-o"]);
        let output = compiler.arg(&library_path).arg(&source).output().unwrap();
        assert!(
            output.status.success(),
            "compile incompatible V2 plugin fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let library_path = fs::canonicalize(library_path).unwrap();
        let mut trusted = BTreeMap::new();
        trusted.insert(
            library_path.clone(),
            format!("{:x}", Sha256::digest(fs::read(&library_path).unwrap())),
        );
        // Keep a second handle open so the fixture's counter remains readable after the loader
        // rejects its incompatible table and drops its own handle.
        // SAFETY: the test compiled this fixture and calls only its documented counter export.
        let probe_library = unsafe { Library::new(&library_path) }.unwrap();
        assert!(
            NativePluginLoader::load(&library_path, &TrustedDigestVerifier::new(trusted)).is_err()
        );
        // SAFETY: this known test symbol has the declared no-argument C signature and the library
        // handle remains alive for the duration of the call.
        let invocation_count = unsafe {
            let probe = probe_library
                .get::<unsafe extern "C" fn() -> i32>(b"homekhelper_plugin_test_invocation_count\0")
                .unwrap();
            probe()
        };
        assert_eq!(invocation_count, 0);
        drop(probe_library);
        fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn invokes_v3_operations_with_negotiated_host_capabilities() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("homekhelper-native-v3-{nonce}"));
        fs::create_dir_all(&directory).unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/native_echo_v3.c");
        #[cfg(target_os = "macos")]
        let library_path = directory.join("plugin.dylib");
        #[cfg(not(target_os = "macos"))]
        let library_path = directory.join("plugin.so");
        let include_directory =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
        let mut compiler = Command::new("cc");
        compiler.arg("-I").arg(include_directory);
        #[cfg(target_os = "macos")]
        compiler.args(["-dynamiclib", "-o"]);
        #[cfg(not(target_os = "macos"))]
        compiler.args(["-shared", "-fPIC", "-o"]);
        let output = compiler.arg(&library_path).arg(&source).output().unwrap();
        assert!(
            output.status.success(),
            "compile V3 native plugin fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let library_path = fs::canonicalize(library_path).unwrap();
        let mut trusted = BTreeMap::new();
        trusted.insert(
            library_path.clone(),
            format!("{:x}", Sha256::digest(fs::read(&library_path).unwrap())),
        );
        let plugin = NativePluginLoader::load(&library_path, &TrustedDigestVerifier::new(trusted))
            .expect("load a digest-verified V3 C ABI plugin");
        assert_eq!(plugin.metadata().id, "example.native-v3-echo");
        plugin.init().unwrap();
        plugin.start().unwrap();
        let mut output = [0_u8; 8];
        let response = plugin
            .invoke_operation("echo", b"pong", &mut output)
            .unwrap();
        assert_eq!(response.status, 0);
        assert_eq!(&output[..response.payload_len], b"pong");
        plugin.stop().unwrap();
        drop(plugin);
        fs::remove_dir_all(directory).unwrap();
    }
}
