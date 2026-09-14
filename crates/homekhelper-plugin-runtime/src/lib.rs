use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    NATIVE_PLUGIN_DESCRIPTOR_V1_SYMBOL, NativePluginDescriptorV1Fn, NativePluginLifecycleV1Fn,
    Plugin, PluginMetadata, PluginTier, ValidatedNativePluginDescriptor,
    validate_native_plugin_descriptor_v1,
};
use libloading::Library;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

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
    path: PathBuf,
    started: AtomicBool,
    // The library must remain alive for every function pointer or ABI string obtained from it.
    _library: Library,
}

impl LoadedNativePlugin {
    pub fn path(&self) -> &Path {
        &self.path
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
        Ok(LoadedNativePlugin {
            descriptor,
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

    #[cfg(target_os = "linux")]
    #[test]
    fn loads_a_digest_verified_c_abi_plugin_and_runs_its_lifecycle() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("homekhelper-native-plugin-{nonce}"));
        fs::create_dir_all(&directory).unwrap();
        let source = directory.join("plugin.c");
        let library = directory.join("plugin.so");
        fs::write(
            &source,
            r#"
                #include <stddef.h>
                #include <stdint.h>

                typedef struct { const uint8_t *ptr; size_t len; } AbiString;
                typedef int32_t (*LifecycleFn)(void);
                typedef struct { LifecycleFn init; LifecycleFn start; LifecycleFn stop; } Lifecycle;
                typedef struct {
                    uint32_t abi_version;
                    uint32_t struct_size;
                    AbiString id;
                    AbiString name;
                    AbiString version;
                    Lifecycle lifecycle;
                } Descriptor;

                static int32_t init(void) { return 0; }
                static int32_t start(void) { return 0; }
                static int32_t stop(void) { return 0; }
                static const uint8_t id[] = "integration.native";
                static const uint8_t name[] = "Integration Native";
                static const uint8_t version[] = "1.0.0";
                static Descriptor descriptor = {
                    1, sizeof(Descriptor),
                    { id, sizeof(id) - 1 },
                    { name, sizeof(name) - 1 },
                    { version, sizeof(version) - 1 },
                    { init, start, stop }
                };

                __attribute__((visibility("default")))
                const Descriptor *homekhelper_plugin_descriptor_v1(void) {
                    return &descriptor;
                }
            "#,
        )
        .unwrap();
        let output = Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library)
            .arg(&source)
            .output()
            .unwrap();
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
        assert_eq!(plugin.metadata().id, "integration.native");
        plugin.init().unwrap();
        plugin.start().unwrap();
        plugin.stop().unwrap();
        drop(plugin);
        fs::remove_dir_all(directory).unwrap();
    }
}
