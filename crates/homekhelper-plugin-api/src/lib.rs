use anyhow::{Result, anyhow};
use async_trait::async_trait;
use homekhelper_auth::Subject;
use homekhelper_events::EventBus;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// The version of the stable C ABI used by trusted native plugins.
pub const NATIVE_PLUGIN_ABI_V1: u32 = 1;
/// Stable generic plugin host-operation API. This is deliberately distinct from package releases,
/// generation format, and the native C ABI: clients can identify host compatibility without
/// guessing from a plugin's semantic package version.
pub const PLUGIN_API_VERSION: u32 = 1;
pub const NATIVE_PLUGIN_DESCRIPTOR_V1_SYMBOL: &str = "homekhelper_plugin_descriptor_v1";
const MAX_NATIVE_ABI_STRING_BYTES: usize = 1024;

/// A byte string that may cross the native plugin boundary. It deliberately has no
/// Rust ownership or allocator semantics; the plugin owns the memory for the life of
/// its loaded library.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativeAbiString {
    pub ptr: *const u8,
    pub len: usize,
}

impl NativeAbiString {
    pub const fn from_static(value: &'static str) -> Self {
        Self {
            ptr: value.as_ptr(),
            len: value.len(),
        }
    }
}

/// A versioned, C-compatible native plugin descriptor. Rust `String`, `Vec`, trait
/// objects, `Result`, and Rust enums are intentionally absent from this boundary.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginDescriptorV1 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub id: NativeAbiString,
    pub name: NativeAbiString,
    pub version: NativeAbiString,
    pub lifecycle: NativePluginLifecycleV1,
}

pub type NativePluginDescriptorV1Fn = unsafe extern "C" fn() -> *const NativePluginDescriptorV1;
/// Lifecycle callbacks return zero on success and a plugin-defined nonzero status on failure.
/// They take no Rust values across the ABI; richer versioned request/response tables are added
/// separately rather than smuggling ownership through a lifecycle callback.
pub type NativePluginLifecycleV1Fn = unsafe extern "C" fn() -> i32;

/// Version-one lifecycle table for a trusted native plugin. All callbacks are mandatory so a
/// loaded plugin can always be initialized, started, and stopped in a known order.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginLifecycleV1 {
    pub init: Option<NativePluginLifecycleV1Fn>,
    pub start: Option<NativePluginLifecycleV1Fn>,
    pub stop: Option<NativePluginLifecycleV1Fn>,
}

#[derive(Clone, Debug)]
pub struct ValidatedNativePluginDescriptor {
    pub id: String,
    pub name: String,
    pub version: String,
    pub lifecycle: NativePluginLifecycleV1,
}

/// Validate a descriptor returned by a trusted native plugin.
///
/// # Safety
///
/// `descriptor` and its strings must point to readable memory owned by a loaded plugin
/// library and remain valid for this call. Native plugins are privileged by design.
pub unsafe fn validate_native_plugin_descriptor_v1(
    descriptor: *const NativePluginDescriptorV1,
) -> Result<ValidatedNativePluginDescriptor> {
    if descriptor.is_null() {
        return Err(anyhow!("native plugin returned a null descriptor"));
    }
    // Safety: upheld by this function's caller contract; the pointer is checked for null first.
    let descriptor = unsafe { &*descriptor };
    if descriptor.abi_version != NATIVE_PLUGIN_ABI_V1 {
        return Err(anyhow!(
            "native plugin ABI {} is incompatible with host ABI {}",
            descriptor.abi_version,
            NATIVE_PLUGIN_ABI_V1
        ));
    }
    if descriptor.struct_size != std::mem::size_of::<NativePluginDescriptorV1>() as u32 {
        return Err(anyhow!("native plugin descriptor has an incompatible size"));
    }
    if descriptor.lifecycle.init.is_none()
        || descriptor.lifecycle.start.is_none()
        || descriptor.lifecycle.stop.is_none()
    {
        return Err(anyhow!(
            "native plugin descriptor has an incomplete lifecycle table"
        ));
    }
    // SAFETY: `descriptor` was checked non-null above. Each ABI string is independently bounded
    // and validated by `decode_native_abi_string` before it is used as Rust data.
    let id = unsafe { decode_native_abi_string(descriptor.id) }?;
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || id.is_empty()
    {
        return Err(anyhow!("native plugin descriptor id is not portable"));
    }
    Ok(ValidatedNativePluginDescriptor {
        id,
        // SAFETY: see the validated descriptor/string invariant above.
        name: unsafe { decode_native_abi_string(descriptor.name) }?,
        // SAFETY: see the validated descriptor/string invariant above.
        version: unsafe { decode_native_abi_string(descriptor.version) }?,
        lifecycle: descriptor.lifecycle,
    })
}

/// # Safety
///
/// `value.ptr` must be readable for `value.len` bytes and remain valid throughout this call.
unsafe fn decode_native_abi_string(value: NativeAbiString) -> Result<String> {
    if value.len > MAX_NATIVE_ABI_STRING_BYTES || (value.ptr.is_null() && value.len != 0) {
        return Err(anyhow!("native plugin returned an invalid ABI string"));
    }
    // Safety: upheld by this function's caller contract, after enforcing the allocation bound.
    let bytes = unsafe { std::slice::from_raw_parts(value.ptr, value.len) };
    let text = std::str::from_utf8(bytes).map_err(|_| anyhow!("native ABI string is not UTF-8"))?;
    if text.is_empty() {
        return Err(anyhow!("native ABI string cannot be empty"));
    }
    Ok(text.into())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PluginTier {
    CompileTime,
    Native,
    Wasm,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginMetadata {
    pub id: String,
    pub name: String,
    pub version: String,
    pub plugin_api_version: u32,
    pub tier: PluginTier,
    pub platforms: Vec<String>,
}

/// Validate a plugin package version without pulling a general-purpose SemVer parser into the
/// daemon. Package versions use SemVer `MAJOR.MINOR.PATCH` with optional pre-release/build
/// identifiers. Host-API compatibility remains the separate `plugin_api_version` field.
pub fn validate_plugin_package_version(value: &str) -> Result<()> {
    let (core_and_pre, build) = match value.split_once('+') {
        Some((left, right)) => (left, Some(right)),
        None => (value, None),
    };
    if build.is_some_and(|build| !valid_semver_identifiers(build)) {
        return Err(anyhow!("plugin package build metadata is invalid"));
    }
    let (core, prerelease) = match core_and_pre.split_once('-') {
        Some((left, right)) => (left, Some(right)),
        None => (core_and_pre, None),
    };
    if prerelease.is_some_and(|prerelease| !valid_semver_identifiers(prerelease)) {
        return Err(anyhow!("plugin package prerelease is invalid"));
    }
    let components: Vec<_> = core.split('.').collect();
    if components.len() != 3
        || components
            .iter()
            .any(|component| !valid_semver_number(component))
    {
        return Err(anyhow!(
            "plugin package version must use SemVer MAJOR.MINOR.PATCH"
        ));
    }
    Ok(())
}

fn valid_semver_number(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

fn valid_semver_identifiers(value: &str) -> bool {
    !value.is_empty()
        && value.split('.').all(|identifier| {
            !identifier.is_empty()
                && identifier
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && (!identifier.bytes().all(|byte| byte.is_ascii_digit())
                    || valid_semver_number(identifier))
        })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Query,
    Command,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PluginOperation {
    pub id: String,
    pub title: String,
    pub description: String,
    pub kind: OperationKind,
    pub capability: String,
    #[serde(default)]
    pub input_example: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiContribution {
    Page {
        route: String,
        title: String,
        icon: String,
    },
    Widget {
        id: String,
        title: String,
        kind: String,
    },
    /// Declares a file-opening action for the controlled HomeKhelper file surface. The operation
    /// is invoked only after the host has issued an opaque, short-lived document handle; plugins
    /// must never expect a raw host path from the browser.
    FileOpener {
        id: String,
        title: String,
        description: String,
        targets: Vec<FileOpenTarget>,
        extensions: Vec<String>,
        operation: String,
    },
}

/// The file surface on which a plugin can offer an opener. `Host` is intentionally separate from
/// managed data because it requires the privileged helper and a fresh browser elevation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileOpenTarget {
    Managed,
    Host,
}

#[derive(Clone)]
pub struct PluginContext {
    pub events: EventBus,
    pub state: StateStore,
}

/// A narrow view of the core policy engine made available during an operation. Plugins can ask
/// about a target resource but cannot mutate ACL state or bypass the API's enforcement point.
#[async_trait]
pub trait InvocationAuthorizer: Send + Sync {
    async fn can(&self, resource: &str, action: &str) -> Result<bool>;
}

#[derive(Clone)]
pub struct InvocationContext {
    pub subject: Subject,
    authorizer: Arc<dyn InvocationAuthorizer>,
}

impl InvocationContext {
    pub fn new(subject: Subject, authorizer: Arc<dyn InvocationAuthorizer>) -> Self {
        Self {
            subject,
            authorizer,
        }
    }

    pub async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        self.authorizer.can(resource, action).await
    }
}

#[async_trait]
pub trait Plugin: Send + Sync {
    fn metadata(&self) -> PluginMetadata;
    async fn init(&self, _ctx: PluginContext) -> Result<()> {
        Ok(())
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    async fn stop(&self) -> Result<()> {
        Ok(())
    }
    fn status(&self) -> serde_json::Value {
        serde_json::json!({"state":"healthy"})
    }
    fn ui(&self) -> Vec<UiContribution> {
        Vec::new()
    }
    fn operations(&self) -> Vec<PluginOperation> {
        Vec::new()
    }
    /// Resolve the concrete resource an operation is about to access. The API uses this before
    /// invocation so policy is evaluated against an app, share, or managed file rather than only
    /// the plugin container. Implementations must validate untrusted input without side effects.
    fn operation_resource(&self, operation: &str, _input: &serde_json::Value) -> Result<String> {
        if !self
            .operations()
            .iter()
            .any(|candidate| candidate.id == operation)
        {
            return Err(anyhow!("unknown operation {operation}"));
        }
        Ok(format!("plugin:{}", self.metadata().id))
    }
    /// Invocation with a read-only policy context. Existing plugins retain the compact
    /// `invoke` implementation until they need result filtering by resource.
    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        _context: InvocationContext,
    ) -> Result<serde_json::Value> {
        self.invoke(operation, input).await
    }
    async fn invoke(
        &self,
        operation: &str,
        _input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        Err(anyhow!("unknown operation {operation}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn lifecycle_success() -> i32 {
        0
    }

    fn descriptor() -> NativePluginDescriptorV1 {
        NativePluginDescriptorV1 {
            abi_version: NATIVE_PLUGIN_ABI_V1,
            struct_size: std::mem::size_of::<NativePluginDescriptorV1>() as u32,
            id: NativeAbiString::from_static("storage.zfs"),
            name: NativeAbiString::from_static("ZFS Storage"),
            version: NativeAbiString::from_static("1.0.0"),
            lifecycle: NativePluginLifecycleV1 {
                init: Some(lifecycle_success),
                start: Some(lifecycle_success),
                stop: Some(lifecycle_success),
            },
        }
    }

    #[test]
    fn native_descriptor_uses_a_validated_c_abi() {
        let descriptor = descriptor();
        // SAFETY: the descriptor and its static strings remain valid for this call.
        let parsed = unsafe { validate_native_plugin_descriptor_v1(&descriptor) }.unwrap();
        assert_eq!(parsed.id, "storage.zfs");
        assert_eq!(parsed.version, "1.0.0");
    }

    #[test]
    fn native_descriptor_rejects_abi_mismatch_and_invalid_ids() {
        let mut incompatible = descriptor();
        incompatible.abi_version += 1;
        // SAFETY: the local descriptor remains valid for this call.
        assert!(unsafe { validate_native_plugin_descriptor_v1(&incompatible) }.is_err());

        let mut invalid_id = descriptor();
        invalid_id.id = NativeAbiString::from_static("../../unsafe");
        // SAFETY: the local descriptor remains valid for this call.
        assert!(unsafe { validate_native_plugin_descriptor_v1(&invalid_id) }.is_err());
    }

    #[test]
    fn native_descriptor_rejects_null_and_oversized_strings() {
        // SAFETY: the function explicitly supports a null pointer to test rejection.
        assert!(unsafe { validate_native_plugin_descriptor_v1(std::ptr::null()) }.is_err());
        let mut oversized = descriptor();
        oversized.name = NativeAbiString {
            ptr: b"x".as_ptr(),
            len: MAX_NATIVE_ABI_STRING_BYTES + 1,
        };
        // SAFETY: the local descriptor remains valid for this call.
        assert!(unsafe { validate_native_plugin_descriptor_v1(&oversized) }.is_err());
    }

    #[test]
    fn native_descriptor_requires_a_complete_lifecycle_table() {
        let mut descriptor = descriptor();
        descriptor.lifecycle.stop = None;
        // SAFETY: the local descriptor remains valid for this call.
        assert!(unsafe { validate_native_plugin_descriptor_v1(&descriptor) }.is_err());
    }

    #[test]
    fn metadata_exposes_package_and_host_api_versions_separately() {
        let metadata = PluginMetadata {
            id: "example.plugin".into(),
            name: "Example".into(),
            version: "2.4.1".into(),
            plugin_api_version: PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into()],
        };
        let value = serde_json::to_value(metadata).unwrap();
        assert_eq!(value["version"], "2.4.1");
        assert_eq!(value["plugin_api_version"], PLUGIN_API_VERSION);
    }

    #[test]
    fn package_versions_require_unambiguous_semver() {
        for version in ["0.0.1", "1.2.3-alpha.1", "1.2.3+build.42"] {
            assert!(
                validate_plugin_package_version(version).is_ok(),
                "{version}"
            );
        }
        for version in ["1", "1.2", "01.2.3", "1.2.3-", "1.2.3+bad space"] {
            assert!(
                validate_plugin_package_version(version).is_err(),
                "{version}"
            );
        }
    }
}
