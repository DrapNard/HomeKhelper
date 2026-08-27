use anyhow::{Context, Result, bail};
use homekhelper_plugin_api::{
    NATIVE_PLUGIN_DESCRIPTOR_V1_SYMBOL, NativePluginDescriptorV1Fn,
    ValidatedNativePluginDescriptor, validate_native_plugin_descriptor_v1,
};
use libloading::Library;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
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
    // The library must remain alive for every function pointer or ABI string obtained from it.
    _library: Library,
}

impl LoadedNativePlugin {
    pub fn path(&self) -> &Path {
        &self.path
    }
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
            _library: library,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
