use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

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

    /// Invoke a guest with only the provided capability grants. The sole built-in host import is
    /// `homekhelper.capability_granted(i32) -> i32`, which lets a guest adapt its declarative UI
    /// or operation flow without discovering any host resource.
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
                "homekhelper",
                "capability_granted",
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
}
