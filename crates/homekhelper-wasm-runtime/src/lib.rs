use anyhow::{Context, Result, bail};
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

#[derive(Clone, Copy, Debug)]
pub struct WasmLimits {
    pub fuel: u64,
    pub max_memory_bytes: usize,
}

impl Default for WasmLimits {
    fn default() -> Self {
        Self {
            fuel: 1_000_000,
            max_memory_bytes: 16 * 1024 * 1024,
        }
    }
}

struct HostState {
    limits: StoreLimits,
}

/// A deliberately small WASM executor. It creates an engine only while a plugin is
/// invoked, links no WASI or ambient host APIs, and drops all runtime state afterward.
#[derive(Clone, Copy, Debug)]
pub struct WasmRuntime {
    limits: WasmLimits,
}

impl WasmRuntime {
    pub fn new(limits: WasmLimits) -> Result<Self> {
        if limits.fuel == 0 || limits.max_memory_bytes < 64 * 1024 {
            bail!("WASM limits must allow fuel and at least one memory page")
        }
        Ok(Self { limits })
    }

    /// Instantiate a WASM module and invoke an exported no-argument function. No imports
    /// are linked, which rejects WASI and prevents ambient filesystem/network/process access.
    pub fn invoke(&self, bytes: &[u8], export: &str) -> Result<()> {
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, bytes).context("parse WASM module")?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.max_memory_bytes)
            .build();
        let mut store = Store::new(&engine, HostState { limits });
        store.limiter(|state| &mut state.limits);
        store
            .add_fuel(self.limits.fuel)
            .map_err(|error| anyhow::anyhow!("configure WASM fuel limit: {error:?}"))?;
        let linker = Linker::new(&engine);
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
    fn runaway_guest_code_exhausts_fuel() {
        let runtime = WasmRuntime::new(WasmLimits {
            fuel: 1_000,
            max_memory_bytes: 64 * 1024,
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
                max_memory_bytes: 1024
            })
            .is_err()
        );
    }

    #[test]
    fn guest_memory_cannot_exceed_the_configured_limit() {
        let runtime = WasmRuntime::new(WasmLimits {
            fuel: 1_000,
            max_memory_bytes: 64 * 1024,
        })
        .unwrap();
        let module = wasm("(module (memory 2) (func (export \"run\")))");
        assert!(runtime.invoke(&module, "run").is_err());
    }
}
