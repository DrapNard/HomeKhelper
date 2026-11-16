use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier};
use std::collections::BTreeSet;
use std::sync::Arc;
use wasmi::{Config, Engine, Instance, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Version of the deliberately small guest-to-host contract for tier-2 plugins.
///
/// This is separate from the generic plugin API version and the generation format. A guest can
/// use `homekhelper.host_api_version() -> i32` to decide whether an optional host feature is
/// available without probing for filesystem, network, process, or secret interfaces.
pub const WASM_GUEST_API_V1: i32 = 1;
/// Version of the bounded JSON operation ABI.
pub const WASM_GUEST_INVOCATION_ABI_V2: i32 = 2;
/// Maximum UTF-8 message length accepted by the optional logging host call.
pub const WASM_GUEST_MAX_LOG_BYTES: usize = 4096;
/// Import module reserved for the stable, capability-limited WASM guest API.
pub const WASM_GUEST_IMPORT_MODULE: &str = "homekhelper";
/// Import exposed by the guest API to identify the host contract revision.
pub const WASM_GUEST_HOST_API_VERSION_IMPORT: &str = "host_api_version";
/// Import exposed by the guest API to test an explicitly granted capability.
pub const WASM_GUEST_CAPABILITY_GRANTED_IMPORT: &str = "capability_granted";
/// Import exposed for guests to negotiate the JSON request/result ABI.
pub const WASM_GUEST_INVOCATION_ABI_VERSION_IMPORT: &str = "invocation_abi_version";
/// A plugin instance currently needs only one linear memory and one table. Keeping these counts
/// bounded makes `max_memory_bytes` a meaningful aggregate memory ceiling rather than a per-memory
/// allowance that a guest can multiply by declaring thousands of memories.
const WASM_MAX_MEMORIES: usize = 1;
const WASM_MAX_TABLES: usize = 1;
const WASM_MAX_TABLE_ELEMENTS: u32 = 10_000;
/// Bounded JSON request/result payload exchanged with a WASM guest operation.
pub const WASM_MAX_INVOCATION_BYTES: usize = 64 * 1024;
/// Absolute ceiling accepted from a signed plugin manifest for either runtime backend.
/// The component worker already enforces this limit at its IPC boundary; applying the same
/// ceiling here prevents a manifest from configuring an effectively unbounded Wasmi store.
pub const WASM_MAX_MEMORY_BYTES: usize = 256 * 1024 * 1024;
/// Absolute ceiling for module/component payloads accepted from a signed generation.
pub const WASM_MAX_MODULE_BYTES: usize = 4 * 1024 * 1024;

/// Capability identifiers exposed to a WASM guest. These are grants, not ambient access: a
/// guest must still use a future, separately authorized host operation for any privileged work.
/// Unknown numeric identifiers are denied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i32)]
pub enum WasmCapability {
    PluginState = 1,
    Notifications = 2,
    Logging = 3,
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

    fn codes(&self) -> Vec<i32> {
        self.grants
            .iter()
            .map(|capability| *capability as i32)
            .collect()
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

/// Construction options for an external WASM plugin.
#[derive(Clone, Debug)]
pub struct WasmPluginOptions {
    pub capabilities: WasmCapabilities,
    /// ABI 1 is the legacy no-input contract; ABI 2 is JSON string-based WIT, and ABI 3 returns a
    /// typed declarative UI component from the component-model worker.
    pub invocation_abi_version: u32,
    pub limits: WasmLimits,
}

impl Default for WasmPluginOptions {
    fn default() -> Self {
        Self {
            capabilities: WasmCapabilities::default(),
            invocation_abi_version: 1,
            limits: WasmLimits::default(),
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
    invocation_abi_version: u32,
    component_model: bool,
    input_schema: Option<serde_json::Value>,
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
        Self::new_with_options(
            id,
            name,
            version,
            module,
            export,
            WasmPluginOptions {
                capabilities,
                invocation_abi_version: 1,
                limits,
            },
        )
    }

    /// Create a plugin using the selected version of the operation invocation ABI.
    pub fn new_with_options(
        id: impl Into<String>,
        name: impl Into<String>,
        version: impl Into<String>,
        module: impl Into<Arc<[u8]>>,
        export: impl Into<String>,
        options: WasmPluginOptions,
    ) -> Result<Self> {
        let WasmPluginOptions {
            capabilities,
            invocation_abi_version,
            limits,
        } = options;
        if !matches!(invocation_abi_version, 1..=3) {
            bail!("WASM invocation ABI version is unsupported")
        }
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
        let component_model = is_component_binary(&module);
        if component_model && invocation_abi_version == 2 && export != "run" {
            bail!("component-model ABI v2 plugins must select the WIT `run` export")
        }
        if component_model && invocation_abi_version == 3 && export != "run-ui" {
            bail!("component-model ABI v3 plugins must select the typed WIT `run-ui` export")
        }
        if component_model && invocation_abi_version == 1 {
            bail!("component-model plugins require invocation ABI v2 or v3")
        }
        if !component_model && invocation_abi_version == 3 {
            bail!("typed component-tree ABI v3 requires a component-model binary")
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
            invocation_abi_version,
            component_model,
            input_schema: None,
            runtime: WasmRuntime::new(limits)?,
        })
    }

    /// Construct a plugin whose v2 JSON input is checked against a signed manifest schema before
    /// it reaches guest code. The same schema is exposed to the API boundary for early rejection.
    pub fn new_with_input_schema(
        id: impl Into<String>,
        name: impl Into<String>,
        version: impl Into<String>,
        module: impl Into<Arc<[u8]>>,
        export: impl Into<String>,
        options: WasmPluginOptions,
        input_schema: serde_json::Value,
    ) -> Result<Self> {
        if !matches!(options.invocation_abi_version, 2 | 3) {
            bail!("declared WASM input schema requires invocation ABI v2 or v3")
        }
        homekhelper_plugin_api::validate_operation_input_schema(&input_schema)?;
        let mut plugin = Self::new_with_options(id, name, version, module, export, options)?;
        plugin.input_schema = Some(input_schema);
        Ok(plugin)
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
            description: "Run this capability-limited WASM plugin with a text payload.".into(),
            kind: OperationKind::Command,
            capability: "plugin.run".into(),
            input_example: if self.invocation_abi_version >= 2 {
                serde_json::json!({"payload":""})
            } else {
                serde_json::Value::Null
            },
        }]
    }

    fn operation_input_schema(&self, operation: &str) -> Option<serde_json::Value> {
        (operation == "run")
            .then(|| self.input_schema.clone())
            .flatten()
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        if operation != "run" {
            bail!("unknown WASM plugin operation {operation}")
        }
        if let Some(schema) = &self.input_schema {
            homekhelper_plugin_api::validate_operation_input(schema, &input)
                .context("WASM operation input does not match its declared schema")?;
        }
        if self.invocation_abi_version == 1 {
            if !input.is_null() && input != serde_json::json!({}) {
                bail!("legacy WASM operation does not accept input")
            }
            self.runtime.invoke_with_capabilities(
                &self.module,
                &self.export,
                &self.capabilities,
            )?;
            return Ok(serde_json::json!({"status":"completed"}));
        }
        let input = serde_json::to_vec(&input).context("serialize WASM operation input")?;
        if self.component_model {
            return component_worker::invoke(
                &self.module,
                &input,
                self.invocation_abi_version,
                self.runtime.limits.fuel,
                self.runtime.limits.max_memory_bytes,
                self.capabilities.codes(),
            )
            .await;
        }
        let output = self.runtime.invoke_json_with_capabilities(
            &self.module,
            &self.export,
            &input,
            &self.capabilities,
        )?;
        serde_json::from_slice(&output).context("WASM operation returned invalid JSON")
    }
}

fn is_component_binary(bytes: &[u8]) -> bool {
    // WebAssembly component binaries share the core magic and use binary version 0x0d000100.
    bytes.starts_with(b"\0asm\x0d\0\x01\0")
}

mod component_worker {
    use anyhow::{Context, Result, bail};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Serialize};
    use std::time::Duration;
    use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};

    pub(super) const MAX_REQUEST_BYTES: usize = 6 * 1024 * 1024;
    const MAX_RESPONSE_BYTES: usize = 68 * 1024;
    const SOCKET_PATH_ENV: &str = "HOMEKHELPER_WASM_COMPONENT_SOCKET";
    const DEFAULT_SOCKET_PATH: &str = "/run/homekhelper/wasm-component.sock";

    #[derive(Serialize)]
    struct Request<'a> {
        component_base64: String,
        invocation_abi_version: u32,
        input: serde_json::Value,
        fuel: u64,
        max_memory_bytes: usize,
        max_tables: usize,
        max_table_elements: usize,
        max_instances: usize,
        max_component_handles: usize,
        max_hostcall_fuel: usize,
        capabilities: &'a [i32],
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Response {
        result: Option<serde_json::Value>,
        error: Option<String>,
    }

    #[cfg(unix)]
    pub(super) async fn invoke(
        component: &[u8],
        input: &[u8],
        invocation_abi_version: u32,
        fuel: u64,
        max_memory_bytes: usize,
        capabilities: Vec<i32>,
    ) -> Result<serde_json::Value> {
        let socket_path = std::env::var_os(SOCKET_PATH_ENV)
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| DEFAULT_SOCKET_PATH.into());
        invoke_at(
            &socket_path,
            component,
            input,
            invocation_abi_version,
            fuel,
            max_memory_bytes,
            capabilities,
        )
        .await
    }

    #[cfg(unix)]
    pub(super) async fn invoke_at(
        socket_path: &std::path::Path,
        component: &[u8],
        input: &[u8],
        invocation_abi_version: u32,
        fuel: u64,
        max_memory_bytes: usize,
        capabilities: Vec<i32>,
    ) -> Result<serde_json::Value> {
        if component.is_empty() || component.len() > super::WASM_MAX_MODULE_BYTES {
            bail!("WASM component exceeds its byte limit")
        }
        if input.len() > super::WASM_MAX_INVOCATION_BYTES {
            bail!("component input exceeds its byte limit")
        }
        let input: serde_json::Value =
            serde_json::from_slice(input).context("component input must be valid JSON")?;
        let request = Request {
            component_base64: STANDARD.encode(component),
            invocation_abi_version,
            input,
            fuel,
            max_memory_bytes,
            max_tables: 1,
            max_table_elements: 10_000,
            max_instances: 1,
            max_component_handles: 1024,
            max_hostcall_fuel: super::WASM_MAX_INVOCATION_BYTES,
            capabilities: &capabilities,
        };
        let mut frame = serde_json::to_vec(&request).context("encode component request")?;
        if frame.len() > MAX_REQUEST_BYTES {
            bail!("component worker request exceeds its frame limit")
        }
        frame.push(b'\n');

        let stream = tokio::net::UnixStream::connect(&socket_path)
            .await
            .map_err(|error| {
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) {
                    anyhow::anyhow!(
                        "component-model plugins require the optional Wasmtime worker; no worker is available at {}: {error}",
                        socket_path.display()
                    )
                } else {
                    error.into()
                }
            })?;
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read);
        let exchange = async {
            write.write_all(&frame).await?;
            write.flush().await?;
            let mut response = read_bounded_line(&mut read, MAX_RESPONSE_BYTES).await?;
            if response.is_empty()
                || response.len() > MAX_RESPONSE_BYTES
                || response.last() != Some(&b'\n')
            {
                bail!("component worker returned an invalid response frame")
            }
            response.pop();
            Ok::<_, anyhow::Error>(serde_json::from_slice::<Response>(&response)?)
        };
        let response = tokio::time::timeout(Duration::from_secs(30), exchange)
            .await
            .map_err(|_| anyhow::anyhow!("component worker invocation timed out"))??;
        match (response.result, response.error) {
            (Some(result), None) => Ok(result),
            (None, Some(error)) => Err(anyhow::anyhow!(error)),
            _ => Err(anyhow::anyhow!("component worker response is malformed")),
        }
    }

    #[cfg(not(unix))]
    pub(super) async fn invoke(
        _: &[u8],
        _: &[u8],
        _: u32,
        _: u64,
        _: usize,
        _: Vec<i32>,
    ) -> Result<serde_json::Value> {
        bail!("component worker transport is supported only on Unix systems")
    }

    async fn read_bounded_line(
        reader: &mut (impl AsyncBufRead + Unpin),
        maximum: usize,
    ) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                return Ok(output);
            }
            let newline = available.iter().position(|byte| *byte == b'\n');
            let count = newline.map_or(available.len(), |index| index + 1);
            if output.len().saturating_add(count) > maximum {
                bail!("component worker response exceeds its frame limit")
            }
            output.extend_from_slice(&available[..count]);
            reader.consume(count);
            if newline.is_some() {
                return Ok(output);
            }
        }
    }
}

impl WasmRuntime {
    pub fn new(limits: WasmLimits) -> Result<Self> {
        if limits.fuel == 0
            || limits.max_memory_bytes < 64 * 1024
            || limits.max_memory_bytes > WASM_MAX_MEMORY_BYTES
            || limits.max_module_bytes < 8
            || limits.max_module_bytes > WASM_MAX_MODULE_BYTES
        {
            bail!("WASM limits must fit the supported fuel, memory, and module bounds")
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
        let (mut store, instance) = self.instantiate(bytes, capabilities)?;
        let function = instance
            .get_func(&store, export)
            .with_context(|| format!("WASM export {export:?} does not exist"))?;
        function
            .call(&mut store, &[], &mut [])
            .context("WASM plugin invocation failed")?;
        Ok(())
    }

    /// Invoke the versioned JSON guest contract. Guests export `memory`, `alloc(i32) -> i32`,
    /// and the selected operation as `(i32, i32) -> i64`. The operation returns its result as
    /// `(length << 32) | pointer`; both directions are bounded and remain subject to fuel and
    /// store-memory limits. No ambient host API is added by this data channel.
    pub fn invoke_json_with_capabilities(
        &self,
        bytes: &[u8],
        export: &str,
        input: &[u8],
        capabilities: &WasmCapabilities,
    ) -> Result<Vec<u8>> {
        if input.len() > WASM_MAX_INVOCATION_BYTES {
            bail!("WASM operation input exceeds the 64 KiB limit")
        }
        serde_json::from_slice::<serde_json::Value>(input)
            .context("WASM operation input must be valid JSON")?;
        let (mut store, instance) = self.instantiate(bytes, capabilities)?;
        let memory = instance
            .get_memory(&store, "memory")
            .context("WASM JSON guest must export linear memory as `memory`")?;
        let allocate = instance
            .get_typed_func::<i32, i32>(&store, "alloc")
            .context("WASM JSON guest must export `alloc(i32) -> i32`")?;
        let operation = instance
            .get_typed_func::<(i32, i32), i64>(&store, export)
            .with_context(|| format!("WASM JSON operation {export:?} has an invalid signature"))?;
        let input_length = i32::try_from(input.len()).context("WASM input length overflow")?;
        let input_pointer = allocate
            .call(&mut store, input_length)
            .context("WASM guest input allocation failed")?;
        let input_pointer = usize::try_from(input_pointer)
            .context("WASM guest returned a negative input pointer")?;
        memory
            .write(&mut store, input_pointer, input)
            .map_err(|error| {
                anyhow::anyhow!("WASM guest input buffer is outside linear memory: {error:?}")
            })?;
        let packed_result = operation
            .call(&mut store, (i32::try_from(input_pointer)?, input_length))
            .context("WASM JSON operation failed")? as u64;
        let result_pointer = (packed_result as u32) as usize;
        let result_length = (packed_result >> 32) as u32 as usize;
        if result_length > WASM_MAX_INVOCATION_BYTES {
            bail!("WASM operation output exceeds the 64 KiB limit")
        }
        let mut output = vec![0; result_length];
        memory
            .read(&store, result_pointer, &mut output)
            .map_err(|error| {
                anyhow::anyhow!("WASM guest result buffer is outside linear memory: {error:?}")
            })?;
        serde_json::from_slice::<serde_json::Value>(&output)
            .context("WASM operation result must be valid JSON")?;
        Ok(output)
    }

    fn instantiate(
        &self,
        bytes: &[u8],
        capabilities: &WasmCapabilities,
    ) -> Result<(Store<HostState>, Instance)> {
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
            .memories(WASM_MAX_MEMORIES)
            .tables(WASM_MAX_TABLES)
            .table_elements(WASM_MAX_TABLE_ELEMENTS)
            .instances(1)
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
        linker
            .func_wrap(
                WASM_GUEST_IMPORT_MODULE,
                WASM_GUEST_INVOCATION_ABI_VERSION_IMPORT,
                || -> i32 { WASM_GUEST_INVOCATION_ABI_V2 },
            )
            .context("define WASM invocation ABI version")?;
        linker
            .func_wrap(
                WASM_GUEST_IMPORT_MODULE,
                "log",
                |caller: wasmi::Caller<'_, HostState>,
                 level: i32,
                 message_pointer: i32,
                 message_length: i32|
                 -> i32 {
                    if !caller.data().capabilities.contains(WasmCapability::Logging)
                        || !(1..=4).contains(&level)
                        || message_pointer < 0
                        || message_length <= 0
                        || message_length as usize > WASM_GUEST_MAX_LOG_BYTES
                    {
                        return -1;
                    }
                    let Some(memory) = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                    else {
                        return -1;
                    };
                    let mut bytes = vec![0; message_length as usize];
                    if memory
                        .read(&caller, message_pointer as usize, &mut bytes)
                        .is_err()
                    {
                        return -1;
                    }
                    let Ok(message) = std::str::from_utf8(&bytes) else {
                        return -1;
                    };
                    if message.trim().is_empty() || message.chars().any(char::is_control) {
                        return -1;
                    }
                    match level {
                        1 => tracing::error!(target: "homekhelper_wasm_plugin", "{message}"),
                        2 => tracing::warn!(target: "homekhelper_wasm_plugin", "{message}"),
                        3 => tracing::info!(target: "homekhelper_wasm_plugin", "{message}"),
                        4 => tracing::debug!(target: "homekhelper_wasm_plugin", "{message}"),
                        _ => unreachable!(),
                    }
                    0
                },
            )
            .context("define capability-gated WASM logging host call")?;
        let instance = linker
            .instantiate(&mut store, &module)
            .context("link WASM module; host imports are not permitted")?
            .start(&mut store)
            .context("start WASM module")?;
        Ok((store, instance))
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
    fn rust_sdk_minimal_guest_example_uses_the_bounded_json_abi() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let module = wasm(include_str!(
            "../../homekhelper-wasm-sdk/examples/minimal_guest.wat"
        ));
        let result = runtime
            .invoke_json_with_capabilities(
                &module,
                "run",
                br#"{"payload":"status"}"#,
                &WasmCapabilities::default(),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&result).unwrap(),
            serde_json::json!({"ok": true, "plugin_state_available": false})
        );
    }

    #[test]
    fn bounded_guest_logging_requires_a_grant_and_rejects_invalid_buffers() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let module = wasm(
            r#"(module
              (import "homekhelper" "log"
                (func $log (param i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 10) "status-ready")
              (data (i32.const 100) "{\22logged\22:true}")
              (data (i32.const 128) "{\22logged\22:false}")
              (func (export "alloc") (param i32) (result i32) i32.const 32)
              (func (export "run") (param i32 i32) (result i64)
                i32.const 3 i32.const 10 i32.const 12 call $log
                i32.eqz
                if (result i64)
                  i64.const 15 i64.const 32 i64.shl i64.const 100 i64.or
                else
                  i64.const 16 i64.const 32 i64.shl i64.const 128 i64.or
                end))"#,
        );
        let input = br#"{"payload":"test"}"#;
        let denied = runtime
            .invoke_json_with_capabilities(&module, "run", input, &WasmCapabilities::default())
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&denied).unwrap(),
            serde_json::json!({"logged": false})
        );
        let allowed = runtime
            .invoke_json_with_capabilities(
                &module,
                "run",
                input,
                &WasmCapabilities::new([WasmCapability::Logging]),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&allowed).unwrap(),
            serde_json::json!({"logged": true})
        );

        let oversized = wasm(
            r#"(module
              (import "homekhelper" "log" (func $log (param i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 100) "{\22accepted\22:true}")
              (data (i32.const 128) "{\22accepted\22:false}")
              (func (export "alloc") (param i32) (result i32) i32.const 32)
              (func (export "run") (param i32 i32) (result i64)
                i32.const 3 i32.const 0 i32.const 4097 call $log
                i32.eqz
                if (result i64)
                  i64.const 17 i64.const 32 i64.shl i64.const 100 i64.or
                else
                  i64.const 18 i64.const 32 i64.shl i64.const 128 i64.or
                end))"#,
        );
        let rejected = runtime
            .invoke_json_with_capabilities(
                &oversized,
                "run",
                input,
                &WasmCapabilities::new([WasmCapability::Logging]),
            )
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&rejected).unwrap(),
            serde_json::json!({"accepted": false})
        );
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
    fn component_binaries_require_the_selected_fixed_wit_contract() {
        let component_header = b"\0asm\x0d\0\x01\0";
        let v1 = WasmPlugin::new(
            "component.v1",
            "Component v1",
            "1.0.0",
            component_header.to_vec(),
            "run",
            WasmCapabilities::default(),
            WasmLimits::default(),
        );
        assert!(v1.is_err());

        let wrong_export = WasmPlugin::new_with_options(
            "component.export",
            "Component export",
            "1.0.0",
            component_header.to_vec(),
            "query",
            WasmPluginOptions {
                invocation_abi_version: 2,
                ..WasmPluginOptions::default()
            },
        );
        assert!(wrong_export.is_err());

        let supported = WasmPlugin::new_with_options(
            "component.v2",
            "Component v2",
            "1.0.0",
            component_header.to_vec(),
            "run",
            WasmPluginOptions {
                invocation_abi_version: 2,
                ..WasmPluginOptions::default()
            },
        )
        .unwrap();
        assert!(supported.component_model);

        let wrong_v3_export = WasmPlugin::new_with_options(
            "component.ui.export",
            "Typed UI component",
            "1.0.0",
            component_header.to_vec(),
            "run",
            WasmPluginOptions {
                invocation_abi_version: 3,
                ..WasmPluginOptions::default()
            },
        );
        assert!(wrong_v3_export.is_err());

        let typed_ui = WasmPlugin::new_with_options(
            "component.ui",
            "Typed UI component",
            "1.0.0",
            component_header.to_vec(),
            "run-ui",
            WasmPluginOptions {
                invocation_abi_version: 3,
                ..WasmPluginOptions::default()
            },
        )
        .unwrap();
        assert!(typed_ui.component_model);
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
    fn json_guest_example_matches_the_bounded_operation_contract() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let module = wasm(include_str!(
            "../../homekhelper-wasm-sdk/examples/json_echo_guest.wat"
        ));
        let input = br#"{"file":"notes.txt","action":"inspect"}"#;
        let output = runtime
            .invoke_json_with_capabilities(&module, "run", input, &WasmCapabilities::default())
            .unwrap();
        assert_eq!(output, input);

        let wit = include_str!("../../homekhelper-wasm-sdk/wit/homekhelper-guest.wit");
        assert!(wit.contains("host-api-version: func() -> s32"));
        assert!(wit.contains("capability-granted: func(capability: s32) -> s32"));
        assert!(wit.contains("invocation-abi-version: func() -> s32"));
        assert!(wit.contains("export alloc: func(size: s32) -> s32"));
        assert!(wit.contains("export run: func(input-pointer: s32, input-length: s32) -> u64"));

        let component_wit =
            include_str!("../../homekhelper-wasm-component-worker/wit/plugin-component.wit");
        assert!(component_wit.contains("world plugin {"));
        assert!(component_wit.contains("world plugin-ui {"));
        assert!(component_wit.contains("export run-ui: func(input: string) -> component-tree"));
    }

    #[tokio::test]
    async fn signed_operation_schema_is_enforced_before_guest_execution() {
        let plugin = WasmPlugin::new_with_input_schema(
            "example.schema",
            "Schema Example",
            "1.0.0",
            wasm(include_str!(
                "../../homekhelper-wasm-sdk/examples/json_echo_guest.wat"
            )),
            "run",
            WasmPluginOptions {
                invocation_abi_version: 2,
                ..WasmPluginOptions::default()
            },
            serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["enabled"],
                "properties": {"enabled": {"type": "boolean"}}
            }),
        )
        .unwrap();

        assert!(
            plugin
                .invoke("run", serde_json::json!({"enabled":"yes"}))
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke("run", serde_json::json!({"enabled":true,"extra":1}))
                .await
                .is_err()
        );
        let input = serde_json::json!({"enabled":true});
        assert_eq!(plugin.invoke("run", input.clone()).await.unwrap(), input);
        assert!(plugin.operation_input_schema("run").is_some());
    }

    #[tokio::test]
    async fn component_input_schema_rejects_invalid_requests_before_worker_startup() {
        let plugin = WasmPlugin::new_with_input_schema(
            "component.schema",
            "Component Schema",
            "1.0.0",
            b"\0asm\x0d\0\x01\0".to_vec(),
            "run",
            WasmPluginOptions {
                invocation_abi_version: 2,
                ..WasmPluginOptions::default()
            },
            serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["query"],
                "properties": {"query": {"type": "string"}}
            }),
        )
        .unwrap();

        let error = plugin
            .invoke("run", serde_json::json!({"query": 7}))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("schema"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn daemon_component_client_sends_bounded_request_and_decodes_worker_response() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let path = std::env::temp_dir().join(format!(
            "homekhelper-component-client-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let worker = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut frame = Vec::new();
            reader.read_until(b'\n', &mut frame).await.unwrap();
            assert!(frame.len() <= component_worker::MAX_REQUEST_BYTES);
            let request: serde_json::Value =
                serde_json::from_slice(&frame[..frame.len() - 1]).unwrap();
            assert_eq!(request["component_base64"], "AGFzbQ0AAQA=");
            assert_eq!(request["invocation_abi_version"], 2);
            assert_eq!(request["input"], serde_json::json!({"query":"status"}));
            assert_eq!(request["fuel"], 1234);
            assert_eq!(request["max_memory_bytes"], 64 * 1024);
            assert_eq!(request["capabilities"], serde_json::json!([1, 2]));
            write
                .write_all(b"{\"result\":{\"healthy\":true},\"error\":null}\n")
                .await
                .unwrap();
        });

        let result = component_worker::invoke_at(
            &path,
            b"\0asm\x0d\0\x01\0",
            b"{\"query\":\"status\"}",
            2,
            1234,
            64 * 1024,
            vec![1, 2],
        )
        .await
        .unwrap();
        assert_eq!(result, serde_json::json!({"healthy":true}));
        worker.await.unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn json_guest_rejects_oversized_input_and_output() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let module = wasm(include_str!(
            "../../homekhelper-wasm-sdk/examples/json_echo_guest.wat"
        ));
        let oversized_input = vec![b' '; WASM_MAX_INVOCATION_BYTES + 1];
        assert!(
            runtime
                .invoke_json_with_capabilities(
                    &module,
                    "run",
                    &oversized_input,
                    &WasmCapabilities::default(),
                )
                .is_err()
        );

        let oversized_output = wasm(
            "(module
                (memory (export \"memory\") 1)
                (func (export \"alloc\") (param i32) (result i32) i32.const 0)
                (func (export \"run\") (param i32 i32) (result i64)
                    i64.const 281479271677952))",
        );
        assert!(
            runtime
                .invoke_json_with_capabilities(
                    &oversized_output,
                    "run",
                    b"null",
                    &WasmCapabilities::default(),
                )
                .unwrap_err()
                .to_string()
                .contains("output exceeds")
        );
    }

    #[test]
    fn json_guest_rejects_out_of_bounds_and_non_json_results() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let out_of_bounds = wasm(
            "(module
                (memory (export \"memory\") 1)
                (func (export \"alloc\") (param i32) (result i32) i32.const 0)
                (func (export \"run\") (param i32 i32) (result i64)
                    i64.const 8
                    i64.const 32
                    i64.shl
                    i64.const 65530
                    i64.or))",
        );
        assert!(
            runtime
                .invoke_json_with_capabilities(
                    &out_of_bounds,
                    "run",
                    b"null",
                    &WasmCapabilities::default(),
                )
                .unwrap_err()
                .to_string()
                .contains("outside linear memory")
        );

        let invalid_json = wasm(
            "(module
                (memory (export \"memory\") 1)
                (data (i32.const 32) \"nope\")
                (func (export \"alloc\") (param i32) (result i32) i32.const 0)
                (func (export \"run\") (param i32 i32) (result i64)
                    i64.const 4
                    i64.const 32
                    i64.shl
                    i64.const 32
                    i64.or))",
        );
        assert!(
            runtime
                .invoke_json_with_capabilities(
                    &invalid_json,
                    "run",
                    b"null",
                    &WasmCapabilities::default(),
                )
                .unwrap_err()
                .to_string()
                .contains("valid JSON")
        );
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
    fn runtime_rejects_memory_and_module_limits_above_process_budget() {
        assert!(
            WasmRuntime::new(WasmLimits {
                max_memory_bytes: WASM_MAX_MEMORY_BYTES + 1,
                ..WasmLimits::default()
            })
            .is_err()
        );
        assert!(
            WasmRuntime::new(WasmLimits {
                max_module_bytes: WASM_MAX_MODULE_BYTES + 1,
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
    fn guest_cannot_multiply_memory_budget_with_multiple_memories() {
        let runtime = WasmRuntime::new(WasmLimits {
            max_memory_bytes: 2 * 64 * 1024,
            ..WasmLimits::default()
        })
        .unwrap();
        let module = wasm(
            "(module
                (memory 1)
                (memory 1)
                (func (export \"run\")))",
        );
        assert!(runtime.invoke(&module, "run").is_err());
    }

    #[test]
    fn guest_tables_are_bounded_in_count_and_size() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let multiple_tables = wasm(
            "(module
                (table 1 funcref)
                (table 1 funcref)
                (func (export \"run\")))",
        );
        assert!(runtime.invoke(&multiple_tables, "run").is_err());

        let oversized_table = wasm(
            "(module
                (table 10001 funcref)
                (func (export \"run\")))",
        );
        assert!(runtime.invoke(&oversized_table, "run").is_err());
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
        let module = wasm(
            "(module
                (memory (export \"memory\") 1)
                (func (export \"alloc\") (param i32) (result i32) i32.const 32)
                (func (export \"run\") (param $pointer i32) (param $length i32) (result i64)
                    local.get $length
                    i64.extend_i32_u
                    i64.const 32
                    i64.shl
                    local.get $pointer
                    i64.extend_i32_u
                    i64.or))",
        );
        let plugin = WasmPlugin::new_with_options(
            "example.wasm",
            "Example WASM",
            "1.0.0",
            module,
            "run",
            WasmPluginOptions {
                invocation_abi_version: 2,
                ..WasmPluginOptions::default()
            },
        )
        .unwrap();
        assert!(matches!(plugin.metadata().tier, PluginTier::Wasm));
        assert_eq!(plugin.operations()[0].id, "run");
        assert_eq!(
            plugin.operations()[0].input_example,
            serde_json::json!({"payload":""})
        );
        let input = serde_json::json!({"message":"hello from the host"});
        assert_eq!(plugin.invoke("run", input.clone()).await.unwrap(), input);
        assert!(
            plugin
                .invoke("other", serde_json::Value::Null)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn legacy_v1_plugin_contract_remains_available() {
        let plugin = WasmPlugin::new(
            "legacy.wasm",
            "Legacy WASM",
            "1.0.0",
            wasm("(module (func (export \"run\")))"),
            "run",
            WasmCapabilities::default(),
            WasmLimits::default(),
        )
        .unwrap();
        assert!(plugin.operations()[0].input_example.is_null());
        assert_eq!(
            plugin.invoke("run", serde_json::Value::Null).await.unwrap(),
            serde_json::json!({"status":"completed"})
        );
        assert!(
            plugin
                .invoke("run", serde_json::json!({"payload":"not supported"}))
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
