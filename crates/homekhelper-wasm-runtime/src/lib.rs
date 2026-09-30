use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier};
use std::collections::BTreeSet;
use std::sync::Arc;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Version of the deliberately small guest-to-host contract for tier-2 plugins.
///
/// This is separate from the generic plugin API version and the generation format. A guest can
/// use `homekhelper.host_api_version() -> i32` to decide whether an optional host feature is
/// available without probing for filesystem, network, process, or secret interfaces.
pub const WASM_GUEST_API_V1: i32 = 1;
/// Import module reserved for the stable, capability-limited WASM guest API.
pub const WASM_GUEST_IMPORT_MODULE: &str = "homekhelper";
/// Import exposed by the guest API to identify the host contract revision.
pub const WASM_GUEST_HOST_API_VERSION_IMPORT: &str = "host_api_version";
/// Import exposed by the guest API to test an explicitly granted capability.
pub const WASM_GUEST_CAPABILITY_GRANTED_IMPORT: &str = "capability_granted";

/// Capability identifiers exposed to a WASM guest. These are grants, not ambient access: a
/// guest must still use a future, separately authorized host operation for any privileged work.
/// Unknown numeric identifiers are denied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i32)]
pub enum WasmCapability {
    PluginState = 1,
    Notifications = 2,
}

/// Per-invocation capability grants. Constructing this value does not grant filesystem, network,
/// subprocess, or secret access; those ambient interfaces are intentionally absent.
#[derive(Clone, Debug, Default)]
pub struct WasmCapabilities {
    grants: BTreeSet<WasmCapability>,
}

impl WasmCapabilities {
    pub fn new(grants: impl IntoIterator<Item = WasmCapability>) -> Self {
        Self {
            grants: grants.into_iter().collect(),
        }
    }

    /// Returns whether a particular capability was granted to this invocation.
    pub fn contains(&self, capability: WasmCapability) -> bool {
        self.grants.contains(&capability)
    }

    fn contains_code(&self, code: i32) -> bool {
        self.grants
            .iter()
            .any(|capability| *capability as i32 == code)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct WasmLimits {
    pub fuel: u64,
    pub max_memory_bytes: usize,
    /// Bound untrusted input before handing it to the WASM parser/compiler.
    pub max_module_bytes: usize,
}

impl Default for WasmLimits {
    fn default() -> Self {
        Self {
            fuel: 1_000_000,
            max_memory_bytes: 16 * 1024 * 1024,
            max_module_bytes: 4 * 1024 * 1024,
        }
    }
}

struct HostState {
    limits: StoreLimits,
    capabilities: WasmCapabilities,
}

/// A deliberately small WASM executor. It creates an engine only while a plugin is
/// invoked, links no WASI or ambient host APIs, and drops all runtime state afterward.
#[derive(Clone, Copy, Debug)]
pub struct WasmRuntime {
    limits: WasmLimits,
}

/// A lazy tier-2 plugin adapter. The module is retained as bytes and is compiled only when its
/// sole generic operation is invoked; registering or enabling it adds no guest runtime state.
pub struct WasmPlugin {
    metadata: PluginMetadata,
    module: Arc<[u8]>,
    export: String,
    capabilities: WasmCapabilities,
    runtime: WasmRuntime,
}

impl WasmPlugin {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        version: impl Into<String>,
        module: impl Into<Arc<[u8]>>,
        export: impl Into<String>,
        capabilities: WasmCapabilities,
        limits: WasmLimits,
    ) -> Result<Self> {
        let id = id.into();
        if id.is_empty()
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("WASM plugin id is not portable")
        }
        let name = name.into();
        let version = version.into();
        if name.is_empty() || name.len() > 128 || version.is_empty() || version.len() > 64 {
            bail!("WASM plugin name or version is invalid")
        }
        homekhelper_plugin_api::validate_plugin_package_version(&version)
            .context("validate WASM plugin package version")?;
        let export = export.into();
        if export.is_empty()
            || export.len() > 128
            || !export
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            bail!("WASM plugin export is invalid")
        }
        let module = module.into();
        if module.len() > limits.max_module_bytes {
            bail!("WASM plugin module exceeds its configured size limit")
        }
        Ok(Self {
            metadata: PluginMetadata {
                id,
                name,
                version,
                plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
                tier: PluginTier::Wasm,
                // A generation is already target-OS verified before construction. WASM hosts are
                // portable across supported operating systems, so report the actual host rather
                // than accidentally hiding a valid future Windows generation.
                platforms: vec![std::env::consts::OS.into()],
            },
            module,
            export,
            capabilities,
            runtime: WasmRuntime::new(limits)?,
        })
    }
}

#[async_trait]
impl Plugin for WasmPlugin {
    fn metadata(&self) -> PluginMetadata {
        self.metadata.clone()
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "run".into(),
            title: "Run".into(),
            description: "Run this capability-limited WASM plugin on demand.".into(),
            kind: OperationKind::Command,
            capability: "plugin.run".into(),
            input_example: serde_json::Value::Null,
        }]
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation != "run" {
            bail!("unknown WASM plugin operation {operation}")
        }
        if !input.is_null() && input != serde_json::json!({}) {
            bail!("WASM run does not accept input")
        }
        self.runtime
            .invoke_with_capabilities(&self.module, &self.export, &self.capabilities)?;
        Ok(serde_json::json!({"status":"completed"}))
    }
}

impl WasmRuntime {
    pub fn new(limits: WasmLimits) -> Result<Self> {
        if limits.fuel == 0 || limits.max_memory_bytes < 64 * 1024 || limits.max_module_bytes < 8 {
            bail!("WASM limits must allow fuel, a memory page, and a module header")
        }
        Ok(Self { limits })
    }

    /// Instantiate a WASM module and invoke an exported no-argument function. No imports
    /// are linked, which rejects WASI and prevents ambient filesystem/network/process access.
    pub fn invoke(&self, bytes: &[u8], export: &str) -> Result<()> {
        self.invoke_with_capabilities(bytes, export, &WasmCapabilities::default())
    }

    /// Invoke a guest with only the provided capability grants. The stable guest API consists of
    /// `homekhelper.host_api_version() -> i32` and
    /// `homekhelper.capability_granted(i32) -> i32`. It lets a guest negotiate this tiny ABI and
    /// adapt its declarative flow without discovering any host resource. There is deliberately
    /// no WASI, raw filesystem, network, subprocess, clock, random, or secret import.
    pub fn invoke_with_capabilities(
        &self,
        bytes: &[u8],
        export: &str,
        capabilities: &WasmCapabilities,
    ) -> Result<()> {
        if bytes.len() > self.limits.max_module_bytes {
            bail!(
                "WASM module is {} bytes, exceeding the {} byte limit",
                bytes.len(),
                self.limits.max_module_bytes
            )
        }
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, bytes).context("parse WASM module")?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.max_memory_bytes)
            .build();
        let mut store = Store::new(
            &engine,
            HostState {
                limits,
                capabilities: capabilities.clone(),
            },
        );
        store.limiter(|state| &mut state.limits);
        store
            .add_fuel(self.limits.fuel)
            .map_err(|error| anyhow::anyhow!("configure WASM fuel limit: {error:?}"))?;
        let mut linker = Linker::new(&engine);
        linker
            .func_wrap(
                WASM_GUEST_IMPORT_MODULE,
                WASM_GUEST_HOST_API_VERSION_IMPORT,
                || -> i32 { WASM_GUEST_API_V1 },
            )
            .context("define WASM guest API version import")?;
        linker
            .func_wrap(
                WASM_GUEST_IMPORT_MODULE,
                WASM_GUEST_CAPABILITY_GRANTED_IMPORT,
                |caller: wasmi::Caller<'_, HostState>, capability: i32| -> i32 {
                    i32::from(caller.data().capabilities.contains_code(capability))
                },
            )
            .context("define WASM capability host API")?;
        let instance = linker
            .instantiate(&mut store, &module)
            .context("link WASM module; host imports are not permitted")?
            .start(&mut store)
            .context("start WASM module")?;
        let function = instance
            .get_func(&store, export)
            .with_context(|| format!("WASM export {export:?} does not exist"))?;
        function
            .call(&mut store, &[], &mut [])
            .context("WASM plugin invocation failed")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wasm(source: &str) -> Vec<u8> {
        wat::parse_str(source).unwrap()
    }

    #[test]
    fn invokes_a_small_import_free_plugin() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        runtime
            .invoke(&wasm("(module (func (export \"run\")))"), "run")
            .unwrap();
    }

    #[test]
    fn wasi_and_other_ambient_imports_are_rejected() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let module = wasm(
            "(module (import \"wasi_snapshot_preview1\" \"fd_write\" (func)) (func (export \"run\")))",
        );
        assert!(runtime.invoke(&module, "run").is_err());
    }

    #[test]
    fn guest_can_negotiate_the_versioned_host_contract() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let module = wasm(
            "(module
                (import \"homekhelper\" \"host_api_version\" (func $version (result i32)))
                (func (export \"run\")
                    call $version
                    i32.const 1
                    i32.ne
                    if (loop br 0 end)))",
        );
        runtime.invoke(&module, "run").unwrap();
    }

    #[test]
    fn guest_cannot_change_the_signature_or_expand_the_host_contract() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let wrong_signature = wasm(
            "(module
                (import \"homekhelper\" \"host_api_version\" (func (param i32) (result i32)))
                (func (export \"run\")))",
        );
        assert!(runtime.invoke(&wrong_signature, "run").is_err());

        let undeclared_import = wasm(
            "(module
                (import \"homekhelper\" \"read_file\" (func))
                (func (export \"run\")))",
        );
        assert!(runtime.invoke(&undeclared_import, "run").is_err());
    }

    #[test]
    fn guest_sees_only_explicitly_granted_capabilities() {
        let runtime = WasmRuntime::new(WasmLimits {
            fuel: 1_000,
            max_memory_bytes: 64 * 1024,
            ..WasmLimits::default()
        })
        .unwrap();
        let module = wasm(
            "(module
                (import \"homekhelper\" \"capability_granted\" (func $granted (param i32) (result i32)))
                (func (export \"run\")
                    i32.const 1
                    call $granted
                    i32.eqz
                    if (loop br 0 end)))",
        );
        runtime
            .invoke_with_capabilities(
                &module,
                "run",
                &WasmCapabilities::new([WasmCapability::PluginState]),
            )
            .unwrap();
        assert!(runtime.invoke(&module, "run").is_err());
    }

    #[test]
    fn unknown_capability_codes_are_denied() {
        let runtime = WasmRuntime::new(WasmLimits {
            fuel: 1_000,
            max_memory_bytes: 64 * 1024,
            ..WasmLimits::default()
        })
        .unwrap();
        let module = wasm(
            "(module
                (import \"homekhelper\" \"capability_granted\" (func $granted (param i32) (result i32)))
                (func (export \"run\")
                    i32.const 999
                    call $granted
                    i32.eqz
                    if (loop br 0 end)))",
        );
        assert!(
            runtime
                .invoke_with_capabilities(
                    &module,
                    "run",
                    &WasmCapabilities::new([WasmCapability::Notifications]),
                )
                .is_err()
        );
    }

    #[test]
    fn runaway_guest_code_exhausts_fuel() {
        let runtime = WasmRuntime::new(WasmLimits {
            fuel: 1_000,
            max_memory_bytes: 64 * 1024,
            ..WasmLimits::default()
        })
        .unwrap();
        let module = wasm("(module (func (export \"run\") (loop br 0)))");
        assert!(runtime.invoke(&module, "run").is_err());
    }

    #[test]
    fn runtime_rejects_too_small_memory_limit() {
        assert!(
            WasmRuntime::new(WasmLimits {
                fuel: 1,
                max_memory_bytes: 1024,
                ..WasmLimits::default()
            })
            .is_err()
        );
    }

    #[test]
    fn guest_memory_cannot_exceed_the_configured_limit() {
        let runtime = WasmRuntime::new(WasmLimits {
            fuel: 1_000,
            max_memory_bytes: 64 * 1024,
            ..WasmLimits::default()
        })
        .unwrap();
        let module = wasm("(module (memory 2) (func (export \"run\")))");
        assert!(runtime.invoke(&module, "run").is_err());
    }

    #[test]
    fn oversized_modules_are_rejected_before_parsing() {
        let runtime = WasmRuntime::new(WasmLimits {
            max_module_bytes: 8,
            ..WasmLimits::default()
        })
        .unwrap();
        assert!(runtime.invoke(&[0; 9], "run").is_err());
    }

    #[tokio::test]
    async fn plugin_adapter_is_lazy_and_runs_only_its_declared_operation() {
        let plugin = WasmPlugin::new(
            "example.wasm",
            "Example WASM",
            "1.0.0",
            wasm("(module (func (export \"run\")))"),
            "run",
            WasmCapabilities::default(),
            WasmLimits::default(),
        )
        .unwrap();
        assert!(matches!(plugin.metadata().tier, PluginTier::Wasm));
        assert_eq!(plugin.operations()[0].id, "run");
        assert_eq!(
            plugin.invoke("run", serde_json::Value::Null).await.unwrap(),
            serde_json::json!({"status":"completed"})
        );
        assert!(
            plugin
                .invoke("other", serde_json::Value::Null)
                .await
                .is_err()
        );
    }

    #[test]
    fn plugin_adapter_rejects_unbounded_display_metadata() {
        let module = wasm("(module (func (export \"run\")))");
        assert!(
            WasmPlugin::new(
                "example.wasm",
                "n".repeat(129),
                "1.0.0",
                module.clone(),
                "run",
                WasmCapabilities::default(),
                WasmLimits::default(),
            )
            .is_err()
        );
        assert!(
            WasmPlugin::new(
                "example.wasm",
                "Example",
                "v".repeat(65),
                module,
                "run",
                WasmCapabilities::default(),
                WasmLimits::default(),
            )
            .is_err()
        );
        assert!(
            WasmPlugin::new(
                "example.wasm",
                "Example",
                "not-semver",
                wasm("(module (func (export \"run\")))"),
                "run",
                WasmCapabilities::default(),
                WasmLimits::default(),
            )
            .is_err()
        );
        assert!(
            WasmPlugin::new(
                "example.wasm",
                "Example",
                "1.0.0",
                wasm("(module (func (export \"run\")))"),
                "run/path",
                WasmCapabilities::default(),
                WasmLimits::default(),
            )
            .is_err()
        );
    }
}
