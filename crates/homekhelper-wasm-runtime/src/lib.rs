use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationAuthorizationRequest, OperationKind, Plugin, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
pub use homekhelper_plugin_api::{WasmPluginResourceBinding, validate_wasm_resource_bindings};
use homekhelper_state::StateStore;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, RwLock};
use wasmi::{Config, Engine, Instance, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Wasmi compiles and interprets untrusted modules synchronously. Keep that work off the
/// daemon's async reactor, and cap concurrent guest executions across all registered plugins.
/// Tokio creates blocking workers only on demand; this semaphore prevents many enabled plugins
/// from turning that facility into an effectively unbounded execution pool.
static WASM_BLOCKING_INVOCATIONS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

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
/// Maximum UTF-8 key length for persistent plugin state.
pub const WASM_GUEST_MAX_STATE_KEY_BYTES: usize = 128;
/// Maximum persistent value size for one plugin state entry.
pub const WASM_GUEST_MAX_STATE_VALUE_BYTES: usize = 4096;
/// Maximum resource length accepted by the invocation-scoped authorizer bridge.
pub const WASM_GUEST_MAX_AUTHORIZATION_RESOURCE_BYTES: usize = 512;
/// Maximum action length accepted by the invocation-scoped authorizer bridge.
pub const WASM_GUEST_MAX_AUTHORIZATION_ACTION_BYTES: usize = 128;
/// Maximum dynamic authorization queries in one guest invocation.
pub const WASM_GUEST_MAX_AUTHORIZATION_CALLS: usize =
    homekhelper_plugin_api::MAX_INVOCATION_AUTHORIZATION_REQUESTS;
/// Maximum resource ACL bindings declared by one signed WASM plugin manifest.
pub const WASM_MAX_AUTHORIZATION_REQUIREMENTS: usize =
    homekhelper_plugin_api::MAX_INVOCATION_AUTHORIZATION_REQUESTS;
/// Maximum persistent entries per plugin and authenticated user.
pub const WASM_GUEST_MAX_STATE_ENTRIES: usize = 64;
/// Maximum combined value bytes per plugin and authenticated user.
pub const WASM_GUEST_MAX_STATE_TOTAL_BYTES: usize = 32 * 1024;
/// Maximum stored entries per plugin across all users, including state left by removed users.
pub const WASM_GUEST_MAX_PLUGIN_STATE_ENTRIES: usize = 512;
/// Maximum combined value bytes per plugin across all users.
pub const WASM_GUEST_MAX_PLUGIN_STATE_TOTAL_BYTES: usize = 256 * 1024;
/// Import module reserved for the stable, capability-limited WASM guest API.
pub const WASM_GUEST_IMPORT_MODULE: &str = "homekhelper";
/// Import exposed by the guest API to identify the host contract revision.
pub const WASM_GUEST_HOST_API_VERSION_IMPORT: &str = "host_api_version";
/// Import exposed by the guest API to test an explicitly granted capability.
pub const WASM_GUEST_CAPABILITY_GRANTED_IMPORT: &str = "capability_granted";
/// Import that asks the current invocation's central authorizer about a resource/action pair.
pub const WASM_GUEST_AUTHORIZATION_CAN_IMPORT: &str = "can";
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
/// Maximum package-declared UI contributions retained by one WASM plugin.
pub const WASM_MAX_UI_CONTRIBUTIONS: usize = 32;
/// Maximum serialized package-declared UI metadata retained by one WASM plugin.
pub const WASM_MAX_UI_METADATA_BYTES: usize = 64 * 1024;
/// Capability identifiers exposed to a WASM guest. Grants are checked again at every host call;
/// they never grant ambient filesystem, network, subprocess, or secret access. Unknown numeric
/// identifiers are denied.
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
        // `notifications` remains accepted in legacy manifests for compatibility, but no
        // notification host operation exists yet. Do not advertise that grant to the guest.
        code != WasmCapability::Notifications as i32
            && self
                .grants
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
    plugin_state: Option<WasmPluginState>,
    authorization: Option<tokio::sync::mpsc::Sender<AuthorizationQuery>>,
}

struct AuthorizationQuery {
    request: InvocationAuthorizationRequest,
    reply: std::sync::mpsc::SyncSender<i32>,
}

#[derive(Clone)]
struct WasmPluginState {
    store: StateStore,
    /// State belongs to exactly one plugin, operation, and authenticated user.
    namespace: String,
    /// Derived from the authenticated subject by the host; guest input cannot select a user.
    user_prefix: String,
    /// Serializes quota check plus write for concurrent calls on one registered plugin instance.
    mutation_lock: Arc<Mutex<()>>,
    read_allowed: bool,
    write_allowed: bool,
    delete_allowed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PluginStateCallError {
    Denied,
    Invalid,
    QuotaExceeded,
    Backend,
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
    authorization_requirements: Vec<WasmPluginResourceBinding>,
    ui_contributions: Vec<UiContribution>,
    runtime: WasmRuntime,
    state_store: Arc<RwLock<Option<StateStore>>>,
    state_mutation_lock: Arc<Mutex<()>>,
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
            || id.len() > 128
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
        if capabilities.contains(WasmCapability::PluginState) && invocation_abi_version < 2 {
            bail!("plugin.state requires invocation ABI v2 or newer")
        }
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
            authorization_requirements: Vec::new(),
            ui_contributions: Vec::new(),
            runtime: WasmRuntime::new(limits)?,
            state_store: Arc::new(RwLock::new(None)),
            state_mutation_lock: Arc::new(Mutex::new(())),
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

    /// Attach bounded declarative UI metadata from a signed package manifest. The UI remains
    /// data-only; core registration performs operation and resource-scope validation before the
    /// contribution becomes visible.
    pub fn with_ui_contributions(mut self, contributions: Vec<UiContribution>) -> Result<Self> {
        if contributions.len() > WASM_MAX_UI_CONTRIBUTIONS {
            bail!("WASM plugin declares too many UI contributions")
        }
        let encoded =
            serde_json::to_vec(&contributions).context("serialize WASM plugin UI metadata")?;
        if encoded.len() > WASM_MAX_UI_METADATA_BYTES {
            bail!("WASM plugin UI metadata exceeds its size limit")
        }
        self.ui_contributions = contributions;
        Ok(self)
    }

    /// Attach signed per-invocation ACL requirements. The host API evaluates them centrally
    /// before dispatching this plugin's `run` operation to the guest.
    pub fn with_authorization_requirements(
        mut self,
        requirements: Vec<WasmPluginResourceBinding>,
    ) -> Result<Self> {
        if !requirements.is_empty() && self.invocation_abi_version < 2 {
            bail!("WASM resource authorization bindings require invocation ABI v2 or v3")
        }
        validate_wasm_resource_bindings(&requirements)?;
        self.authorization_requirements = requirements;
        Ok(self)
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

    fn ui(&self) -> Vec<UiContribution> {
        self.ui_contributions.clone()
    }

    async fn init(&self, context: homekhelper_plugin_api::PluginContext) -> Result<()> {
        let mut state_store = self
            .state_store
            .write()
            .map_err(|_| anyhow::anyhow!("WASM plugin state lock is poisoned"))?;
        *state_store = Some(context.state);
        Ok(())
    }

    fn operation_input_schema(&self, operation: &str) -> Option<serde_json::Value> {
        (operation == "run")
            .then(|| self.input_schema.clone())
            .flatten()
    }

    async fn authorization_requirements(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> Result<Vec<InvocationAuthorizationRequest>> {
        if operation != "run" {
            bail!("unknown WASM plugin operation {operation}")
        }
        self.authorization_requirements
            .iter()
            .map(|binding| {
                let target = input
                    .pointer(&binding.json_pointer)
                    .and_then(serde_json::Value::as_str)
                    .filter(|target| !target.is_empty())
                    .ok_or_else(|| {
                        anyhow::anyhow!("WASM operation is missing a resource authorization target")
                    })?;
                let requirement = InvocationAuthorizationRequest {
                    resource: format!("{}{target}", binding.resource_prefix),
                    action: binding.action.clone(),
                };
                requirement.validate()?;
                Ok(requirement)
            })
            .collect()
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        self.invoke_guest(operation, input, None, None).await
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: homekhelper_plugin_api::InvocationContext,
    ) -> Result<serde_json::Value> {
        let state_store = self
            .state_store
            .read()
            .map_err(|_| anyhow::anyhow!("WASM plugin state lock is poisoned"))?
            .clone();
        let state = if self.capabilities.contains(WasmCapability::PluginState) {
            if let Some(store) = state_store {
                let resource = format!("plugin-state:{}:{operation}", self.metadata.id);
                let resource_request = InvocationAuthorizationRequest {
                    resource: resource.clone(),
                    action: "plugin.state.read".into(),
                };
                resource_request.validate()?;
                let read_allowed = context.can(&resource, "plugin.state.read").await?;
                let write_allowed = context.can(&resource, "plugin.state.write").await?;
                let delete_allowed = context.can(&resource, "plugin.state.delete").await?;
                Some(WasmPluginState {
                    store,
                    namespace: format!("wasm.plugin.{}.{}", self.metadata.id, operation),
                    user_prefix: format!("{}:", context.subject.id),
                    mutation_lock: self.state_mutation_lock.clone(),
                    read_allowed,
                    write_allowed,
                    delete_allowed,
                })
            } else {
                None
            }
        } else {
            None
        };
        self.invoke_guest(operation, input, state, Some(context))
            .await
    }
}

impl WasmPlugin {
    async fn invoke_guest(
        &self,
        operation: &str,
        input: serde_json::Value,
        state: Option<WasmPluginState>,
        authorization_context: Option<homekhelper_plugin_api::InvocationContext>,
    ) -> Result<serde_json::Value> {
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
            let _permit = WASM_BLOCKING_INVOCATIONS
                .acquire()
                .await
                .context("WASM invocation scheduler is closed")?;
            let runtime = self.runtime;
            let module = Arc::clone(&self.module);
            let export = self.export.clone();
            let capabilities = self.capabilities.clone();
            run_wasm_with_authorization(authorization_context, move |authorization| {
                runtime.invoke_with_authorization(&module, &export, &capabilities, authorization)
            })
            .await?;
            return Ok(serde_json::json!({"status":"completed"}));
        }
        let input = serde_json::to_vec(&input).context("serialize WASM operation input")?;
        if self.component_model {
            let seed = state
                .as_ref()
                .map(component_plugin_state_seed)
                .transpose()?;
            let (result, mutations) =
                component_worker::invoke_with_state(component_worker::ComponentInvocation {
                    component: &self.module,
                    input: &input,
                    invocation_abi_version: self.invocation_abi_version,
                    fuel: self.runtime.limits.fuel,
                    max_memory_bytes: self.runtime.limits.max_memory_bytes,
                    capabilities: self.capabilities.codes(),
                    plugin_state: seed,
                    authorization: authorization_context.clone(),
                })
                .await?;
            if let Some(access) = &state {
                let mutations = mutations
                    .as_deref()
                    .context("component worker omitted plugin-state updates")?;
                if mutations.len() > WASM_GUEST_MAX_STATE_ENTRIES {
                    bail!("component worker returned too many plugin-state updates")
                }
                component_plugin_state_commit(access, mutations)?;
            } else if mutations.is_some() {
                bail!("component worker returned undeclared plugin-state updates")
            }
            return Ok(result);
        }
        let _permit = WASM_BLOCKING_INVOCATIONS
            .acquire()
            .await
            .context("WASM invocation scheduler is closed")?;
        let runtime = self.runtime;
        let module = Arc::clone(&self.module);
        let export = self.export.clone();
        let capabilities = self.capabilities.clone();
        let output = run_wasm_with_authorization(authorization_context, move |authorization| {
            runtime.invoke_json_with_state_and_authorization(
                &module,
                &export,
                &input,
                &capabilities,
                state,
                authorization,
            )
        })
        .await?;
        serde_json::from_slice(&output).context("WASM operation returned invalid JSON")
    }
}

async fn run_wasm_with_authorization<T, F>(
    context: Option<homekhelper_plugin_api::InvocationContext>,
    invoke: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(Option<tokio::sync::mpsc::Sender<AuthorizationQuery>>) -> Result<T> + Send + 'static,
{
    let (sender, mut requests) = tokio::sync::mpsc::channel(1);
    let sender = context.as_ref().map(|_| sender);
    let task = tokio::task::spawn_blocking(move || invoke(sender));
    let Some(context) = context else {
        return task.await.context("WASM invocation worker failed")?;
    };
    tokio::pin!(task);
    let mut request_count = 0usize;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        tokio::select! {
            result = &mut task => {
                return result.context("WASM invocation worker failed")?;
            }
            request = requests.recv() => {
                let Some(request) = request else {
                    return task.await.context("WASM invocation worker failed")?;
                };
                request_count += 1;
                if request_count > WASM_GUEST_MAX_AUTHORIZATION_CALLS
                    || request.request.validate().is_err()
                {
                    let _ = request.reply.send(if request_count > WASM_GUEST_MAX_AUTHORIZATION_CALLS {
                        -3
                    } else {
                        -1
                    });
                    continue;
                }
                let result = tokio::time::timeout_at(
                    deadline,
                    context.can(&request.request.resource, &request.request.action),
                )
                .await;
                let status = match result {
                    Ok(Ok(true)) => 1,
                    Ok(Ok(false)) => 0,
                    Ok(Err(_)) | Err(_) => -2,
                };
                let _ = request.reply.send(status);
            }
        }
    }
}

fn is_component_binary(bytes: &[u8]) -> bool {
    // WebAssembly component binaries share the core magic and use binary version 0x0d000100.
    bytes.starts_with(b"\0asm\x0d\0\x01\0")
}

fn valid_plugin_state_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= WASM_GUEST_MAX_STATE_KEY_BYTES
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn plugin_state_write(
    access: &WasmPluginState,
    key: &str,
    value: &str,
) -> std::result::Result<(), PluginStateCallError> {
    if !access.write_allowed {
        return Err(PluginStateCallError::Denied);
    }
    if !valid_plugin_state_key(key) {
        return Err(PluginStateCallError::Invalid);
    }
    if value.len() > WASM_GUEST_MAX_STATE_VALUE_BYTES {
        return Err(PluginStateCallError::Invalid);
    }
    let _guard = access
        .mutation_lock
        .lock()
        .map_err(|_| PluginStateCallError::Backend)?;
    let entries = access
        .store
        .list(&access.namespace)
        .map_err(|_| PluginStateCallError::Backend)?;
    let scoped_key = format!("{}{key}", access.user_prefix);
    let existing = entries
        .iter()
        .find(|(candidate, _)| candidate == &scoped_key);
    let user_entries = entries
        .iter()
        .filter(|(candidate, _)| candidate.starts_with(&access.user_prefix))
        .collect::<Vec<_>>();
    if existing.is_none() && user_entries.len() >= WASM_GUEST_MAX_STATE_ENTRIES {
        return Err(PluginStateCallError::QuotaExceeded);
    }
    if existing.is_none() && entries.len() >= WASM_GUEST_MAX_PLUGIN_STATE_ENTRIES {
        return Err(PluginStateCallError::QuotaExceeded);
    }
    let user_bytes = user_entries
        .iter()
        .map(|(_, value)| value.len())
        .sum::<usize>();
    let total_bytes = entries.iter().map(|(_, value)| value.len()).sum::<usize>();
    let old_bytes = existing.map_or(0, |(_, value)| value.len());
    if user_bytes
        .saturating_sub(old_bytes)
        .saturating_add(value.len())
        > WASM_GUEST_MAX_STATE_TOTAL_BYTES
        || total_bytes
            .saturating_sub(old_bytes)
            .saturating_add(value.len())
            > WASM_GUEST_MAX_PLUGIN_STATE_TOTAL_BYTES
    {
        return Err(PluginStateCallError::QuotaExceeded);
    }
    access
        .store
        .put(&access.namespace, &scoped_key, value)
        .map_err(|_| PluginStateCallError::Backend)?;
    Ok(())
}

fn plugin_state_read(access: &WasmPluginState, key: &str) -> Result<Option<String>> {
    if !access.read_allowed {
        bail!("plugin state read permission denied")
    }
    if !valid_plugin_state_key(key) {
        bail!("plugin state key is invalid")
    }
    let scoped_key = format!("{}{key}", access.user_prefix);
    access.store.get(&access.namespace, &scoped_key)
}

fn plugin_state_delete(access: &WasmPluginState, key: &str) -> Result<()> {
    if !access.delete_allowed {
        bail!("plugin state delete permission denied")
    }
    if !valid_plugin_state_key(key) {
        bail!("plugin state key is invalid")
    }
    let _guard = access
        .mutation_lock
        .lock()
        .map_err(|_| anyhow::anyhow!("plugin state lock is poisoned"))?;
    let scoped_key = format!("{}{key}", access.user_prefix);
    access.store.delete(&access.namespace, &scoped_key)?;
    Ok(())
}

fn component_plugin_state_seed(
    access: &WasmPluginState,
) -> Result<component_worker::PluginStateSeed> {
    let entries = if access.read_allowed {
        access
            .store
            .list(&access.namespace)?
            .into_iter()
            .filter_map(|(key, value)| {
                key.strip_prefix(&access.user_prefix).map(|key| {
                    component_worker::PluginStateEntry {
                        key: key.to_owned(),
                        value,
                    }
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    Ok(component_worker::PluginStateSeed {
        read_allowed: access.read_allowed,
        write_allowed: access.write_allowed,
        delete_allowed: access.delete_allowed,
        entries,
    })
}

fn component_plugin_state_commit(
    access: &WasmPluginState,
    mutations: &[component_worker::PluginStateMutation],
) -> Result<()> {
    let mut unique = BTreeSet::new();
    for mutation in mutations {
        if !valid_plugin_state_key(&mutation.key) || !unique.insert(mutation.key.as_str()) {
            bail!("component worker returned invalid or repeated plugin-state keys")
        }
        match &mutation.value {
            Some(_) if !access.write_allowed => {
                bail!("component worker returned a write without plugin.state.write permission")
            }
            Some(value) if value.len() > WASM_GUEST_MAX_STATE_VALUE_BYTES => {
                bail!("component worker returned an oversized plugin-state value")
            }
            None if !access.delete_allowed => {
                bail!("component worker returned a delete without plugin.state.delete permission")
            }
            _ => {}
        }
    }
    if mutations.is_empty() {
        return Ok(());
    }

    let _guard = access
        .mutation_lock
        .lock()
        .map_err(|_| anyhow::anyhow!("plugin state lock is poisoned"))?;
    let entries = access.store.list(&access.namespace)?;
    let mut user_entries = entries
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix(&access.user_prefix)
                .map(|key| (key.to_owned(), value.clone()))
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    for mutation in mutations {
        match &mutation.value {
            Some(value) => {
                user_entries.insert(mutation.key.clone(), value.clone());
            }
            None => {
                user_entries.remove(&mutation.key);
            }
        }
    }
    if user_entries.len() > WASM_GUEST_MAX_STATE_ENTRIES
        || user_entries.values().map(String::len).sum::<usize>() > WASM_GUEST_MAX_STATE_TOTAL_BYTES
    {
        bail!("component plugin-state update exceeds the per-user quota")
    }
    let removed_count = entries
        .iter()
        .filter(|(key, _)| key.starts_with(&access.user_prefix))
        .count();
    let removed_bytes = entries
        .iter()
        .filter(|(key, _)| key.starts_with(&access.user_prefix))
        .map(|(_, value)| value.len())
        .sum::<usize>();
    let total_count = entries.len().saturating_sub(removed_count) + user_entries.len();
    let total_bytes = entries
        .iter()
        .map(|(_, value)| value.len())
        .sum::<usize>()
        .saturating_sub(removed_bytes)
        .saturating_add(user_entries.values().map(String::len).sum::<usize>());
    if total_count > WASM_GUEST_MAX_PLUGIN_STATE_ENTRIES
        || total_bytes > WASM_GUEST_MAX_PLUGIN_STATE_TOTAL_BYTES
    {
        bail!("component plugin-state update exceeds the plugin quota")
    }

    let namespace = &access.namespace;
    let user_prefix = &access.user_prefix;
    access.store.transaction(|transaction| {
        for mutation in mutations {
            let key = format!("{user_prefix}{}", mutation.key);
            if let Some(value) = &mutation.value {
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (namespace, key, value),
                )?;
            } else {
                transaction.execute("DELETE FROM kv WHERE namespace=?1 AND key=?2", (namespace, key))?;
            }
        }
        Ok(())
    })?;
    Ok(())
}

mod component_worker {
    use super::{InvocationAuthorizationRequest, WASM_GUEST_MAX_AUTHORIZATION_CALLS};
    use anyhow::{Context, Result, bail};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Serialize};
    use std::time::Duration;
    use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};

    pub(super) const MAX_REQUEST_BYTES: usize = 6 * 1024 * 1024;
    const MAX_RESPONSE_BYTES: usize = 256 * 1024;
    const SOCKET_PATH_ENV: &str = "HOMEKHELPER_WASM_COMPONENT_SOCKET";
    const DEFAULT_SOCKET_PATH: &str = "/run/homekhelper/wasm-component.sock";
    const AUTHORIZATION_SOCKET_DIRECTORY: &str = "/run/homekhelper-wasm-auth";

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
        #[serde(skip_serializing_if = "Option::is_none")]
        plugin_state: Option<PluginStateSeed>,
        #[serde(skip_serializing_if = "Option::is_none")]
        authorization_rpc: Option<AuthorizationRpc>,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AuthorizationRpc {
        socket_path: String,
        token: String,
    }

    #[derive(Clone, Debug, Serialize)]
    pub(super) struct PluginStateSeed {
        pub read_allowed: bool,
        pub write_allowed: bool,
        pub delete_allowed: bool,
        pub entries: Vec<PluginStateEntry>,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub(super) struct PluginStateEntry {
        pub key: String,
        pub value: String,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub(super) struct PluginStateMutation {
        pub key: String,
        pub value: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Response {
        result: Option<serde_json::Value>,
        error: Option<String>,
        #[serde(default)]
        plugin_state: Option<Vec<PluginStateMutation>>,
    }

    pub(super) struct ComponentInvocation<'a> {
        pub(super) component: &'a [u8],
        pub(super) input: &'a [u8],
        pub(super) invocation_abi_version: u32,
        pub(super) fuel: u64,
        pub(super) max_memory_bytes: usize,
        pub(super) capabilities: Vec<i32>,
        pub(super) plugin_state: Option<PluginStateSeed>,
        pub(super) authorization: Option<homekhelper_plugin_api::InvocationContext>,
    }

    #[cfg(unix)]
    pub(super) async fn invoke_with_state(
        invocation: ComponentInvocation<'_>,
    ) -> Result<(serde_json::Value, Option<Vec<PluginStateMutation>>)> {
        let socket_path = std::env::var_os(SOCKET_PATH_ENV)
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| DEFAULT_SOCKET_PATH.into());
        invoke_at_with_state(&socket_path, invocation).await
    }

    #[cfg(all(unix, test))]
    pub(super) async fn invoke_at(
        socket_path: &std::path::Path,
        invocation: ComponentInvocation<'_>,
    ) -> Result<serde_json::Value> {
        invoke_at_with_state(socket_path, invocation)
            .await
            .map(|(result, _)| result)
    }

    #[cfg(unix)]
    async fn invoke_at_with_state(
        socket_path: &std::path::Path,
        invocation: ComponentInvocation<'_>,
    ) -> Result<(serde_json::Value, Option<Vec<PluginStateMutation>>)> {
        let ComponentInvocation {
            component,
            input,
            invocation_abi_version,
            fuel,
            max_memory_bytes,
            capabilities,
            plugin_state,
            authorization,
        } = invocation;
        if component.is_empty() || component.len() > super::WASM_MAX_MODULE_BYTES {
            bail!("WASM component exceeds its byte limit")
        }
        if input.len() > super::WASM_MAX_INVOCATION_BYTES {
            bail!("component input exceeds its byte limit")
        }
        let input: serde_json::Value =
            serde_json::from_slice(input).context("component input must be valid JSON")?;
        let request_has_state = plugin_state.is_some();
        let (authorization_rpc, authorization_server, authorization_path) =
            prepare_authorization_rpc(authorization).await?;
        let request = Request {
            component_base64: STANDARD.encode(component),
            invocation_abi_version,
            input,
            fuel,
            max_memory_bytes,
            // wit-bindgen's canonical-ABI adapter may add one table alongside the guest table.
            max_tables: 2,
            max_table_elements: 10_000,
            // The WIT component toolchain may instantiate up to three bounded core modules for
            // the guest and generated canonical-ABI adapters. The worker independently caps this.
            max_instances: 3,
            max_component_handles: 1024,
            max_hostcall_fuel: super::WASM_MAX_INVOCATION_BYTES,
            capabilities: &capabilities,
            plugin_state,
            authorization_rpc,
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
        let response_result = tokio::time::timeout(Duration::from_secs(30), exchange)
            .await
            .map_err(|_| anyhow::anyhow!("component worker invocation timed out"))?;
        drop(authorization_server);
        drop(authorization_path);
        let response = response_result?;
        match (response.result, response.error) {
            (Some(result), None) if request_has_state => response
                .plugin_state
                .map(|mutations| (result, Some(mutations)))
                .context("component worker omitted the plugin-state delta"),
            (Some(result), None) if response.plugin_state.is_none() => Ok((result, None)),
            (Some(_), None) => Err(anyhow::anyhow!(
                "component worker returned an undeclared plugin-state delta"
            )),
            (None, Some(error)) => Err(anyhow::anyhow!(error)),
            _ => Err(anyhow::anyhow!("component worker response is malformed")),
        }
    }

    #[cfg(not(unix))]
    pub(super) async fn invoke_with_state(
        _: ComponentInvocation<'_>,
    ) -> Result<(serde_json::Value, Option<Vec<PluginStateMutation>>)> {
        bail!("component worker transport is supported only on Unix systems")
    }

    #[cfg(unix)]
    struct AuthorizationSocketPath(std::path::PathBuf);

    #[cfg(unix)]
    impl Drop for AuthorizationSocketPath {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[cfg(unix)]
    struct AuthorizationServer(tokio::task::JoinHandle<()>);

    #[cfg(unix)]
    impl Drop for AuthorizationServer {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    #[cfg(unix)]
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AuthorizationRequest {
        token: String,
        resource: String,
        action: String,
    }

    #[cfg(unix)]
    #[derive(Serialize)]
    struct AuthorizationResponse {
        allowed: Option<bool>,
        error: Option<&'static str>,
    }

    #[cfg(unix)]
    async fn prepare_authorization_rpc(
        context: Option<homekhelper_plugin_api::InvocationContext>,
    ) -> Result<(
        Option<AuthorizationRpc>,
        Option<AuthorizationServer>,
        Option<AuthorizationSocketPath>,
    )> {
        use std::os::unix::fs::PermissionsExt;

        let Some(context) = context else {
            return Ok((None, None, None));
        };
        let token = uuid::Uuid::new_v4().to_string();
        let path = std::path::Path::new(AUTHORIZATION_SOCKET_DIRECTORY).join(format!(
            "homekhelper-wasm-auth-{}.sock",
            uuid::Uuid::new_v4()
        ));
        let listener = tokio::net::UnixListener::bind(&path)
            .context("create invocation-scoped WASM authorizer socket")?;
        let path_guard = AuthorizationSocketPath(path.clone());
        // The systemd worker runs under a different UID and a separate PrivateTmp mount.
        // This socket lives in the shared, daemon-owned /run directory; the dedicated group
        // grants only the isolated worker access. The directory is setgid so the socket inherits
        // that group before its mode is restricted here.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))
            .context("restrict invocation-scoped WASM authorizer socket")?;
        let server_token = token.clone();
        let server = tokio::spawn(async move {
            let mut request_count = 0usize;
            while let Ok((stream, _)) = listener.accept().await {
                request_count += 1;
                if request_count > WASM_GUEST_MAX_AUTHORIZATION_CALLS {
                    let _ = write_authorization_response(
                        stream,
                        AuthorizationResponse {
                            allowed: None,
                            error: Some("too-many-requests"),
                        },
                    )
                    .await;
                    continue;
                }
                if let Err(error) =
                    handle_authorization_request(stream, &server_token, &context).await
                {
                    tracing::debug!(error = %error, "WASM guest authorization request failed");
                }
            }
        });
        Ok((
            Some(AuthorizationRpc {
                socket_path: path.to_string_lossy().into_owned(),
                token,
            }),
            Some(AuthorizationServer(server)),
            Some(path_guard),
        ))
    }

    #[cfg(unix)]
    async fn handle_authorization_request(
        stream: tokio::net::UnixStream,
        token: &str,
        context: &homekhelper_plugin_api::InvocationContext,
    ) -> Result<()> {
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read);
        let request_result =
            tokio::time::timeout(Duration::from_secs(5), read_bounded_line(&mut read, 2048)).await;
        let response = match request_result {
            Ok(Ok(frame)) if frame.last() == Some(&b'\n') => {
                match serde_json::from_slice::<AuthorizationRequest>(&frame[..frame.len() - 1]) {
                    Ok(request) if request.token == token => {
                        let policy_request = InvocationAuthorizationRequest {
                            resource: request.resource,
                            action: request.action,
                        };
                        if policy_request.validate().is_err() {
                            AuthorizationResponse {
                                allowed: None,
                                error: Some("invalid"),
                            }
                        } else {
                            match tokio::time::timeout(
                                Duration::from_secs(5),
                                context.can(&policy_request.resource, &policy_request.action),
                            )
                            .await
                            {
                                Ok(Ok(allowed)) => AuthorizationResponse {
                                    allowed: Some(allowed),
                                    error: None,
                                },
                                Ok(Err(_)) | Err(_) => AuthorizationResponse {
                                    allowed: None,
                                    error: Some("unavailable"),
                                },
                            }
                        }
                    }
                    _ => AuthorizationResponse {
                        allowed: None,
                        error: Some("invalid"),
                    },
                }
            }
            _ => AuthorizationResponse {
                allowed: None,
                error: Some("invalid"),
            },
        };
        write_authorization_response_to(&mut write, response).await
    }

    #[cfg(unix)]
    async fn write_authorization_response(
        stream: tokio::net::UnixStream,
        response: AuthorizationResponse,
    ) -> Result<()> {
        let (_, mut write) = stream.into_split();
        write_authorization_response_to(&mut write, response).await
    }

    #[cfg(unix)]
    async fn write_authorization_response_to(
        write: &mut (impl tokio::io::AsyncWrite + Unpin),
        response: AuthorizationResponse,
    ) -> Result<()> {
        use tokio::io::AsyncWriteExt;

        let mut frame = serde_json::to_vec(&response)?;
        if frame.len() > 256 {
            bail!("WASM authorization response exceeds its limit")
        }
        frame.push(b'\n');
        write.write_all(&frame).await?;
        write.flush().await?;
        Ok(())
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
    /// `homekhelper.host_api_version() -> i32` and `homekhelper.capability_granted(i32) -> i32`,
    /// plus capability-gated bounded logging and plugin-private state calls. State is available
    /// only to registered core-WASM ABI v2+ plugins with the signed `plugin.state` grant. There is
    /// deliberately no WASI, raw filesystem, network, subprocess, clock, random, or secret import.
    pub fn invoke_with_capabilities(
        &self,
        bytes: &[u8],
        export: &str,
        capabilities: &WasmCapabilities,
    ) -> Result<()> {
        self.invoke_with_authorization(bytes, export, capabilities, None)
    }

    fn invoke_with_authorization(
        &self,
        bytes: &[u8],
        export: &str,
        capabilities: &WasmCapabilities,
        authorization: Option<tokio::sync::mpsc::Sender<AuthorizationQuery>>,
    ) -> Result<()> {
        let (mut store, instance) =
            self.instantiate_with_authorization(bytes, capabilities, None, authorization)?;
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
    /// store-memory limits.
    pub fn invoke_json_with_capabilities(
        &self,
        bytes: &[u8],
        export: &str,
        input: &[u8],
        capabilities: &WasmCapabilities,
    ) -> Result<Vec<u8>> {
        self.invoke_json_with_state(bytes, export, input, capabilities, None)
    }

    fn invoke_json_with_state(
        &self,
        bytes: &[u8],
        export: &str,
        input: &[u8],
        capabilities: &WasmCapabilities,
        plugin_state: Option<WasmPluginState>,
    ) -> Result<Vec<u8>> {
        self.invoke_json_with_state_and_authorization(
            bytes,
            export,
            input,
            capabilities,
            plugin_state,
            None,
        )
    }

    fn invoke_json_with_state_and_authorization(
        &self,
        bytes: &[u8],
        export: &str,
        input: &[u8],
        capabilities: &WasmCapabilities,
        plugin_state: Option<WasmPluginState>,
        authorization: Option<tokio::sync::mpsc::Sender<AuthorizationQuery>>,
    ) -> Result<Vec<u8>> {
        if input.len() > WASM_MAX_INVOCATION_BYTES {
            bail!("WASM operation input exceeds the 64 KiB limit")
        }
        serde_json::from_slice::<serde_json::Value>(input)
            .context("WASM operation input must be valid JSON")?;
        let (mut store, instance) =
            self.instantiate_with_authorization(bytes, capabilities, plugin_state, authorization)?;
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

    fn instantiate_with_authorization(
        &self,
        bytes: &[u8],
        capabilities: &WasmCapabilities,
        plugin_state: Option<WasmPluginState>,
        authorization: Option<tokio::sync::mpsc::Sender<AuthorizationQuery>>,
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
                plugin_state,
                authorization,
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
                WASM_GUEST_AUTHORIZATION_CAN_IMPORT,
                |caller: wasmi::Caller<'_, HostState>,
                 resource_pointer: i32,
                 resource_length: i32,
                 action_pointer: i32,
                 action_length: i32|
                 -> i32 {
                    if resource_pointer < 0
                        || !(1..=WASM_GUEST_MAX_AUTHORIZATION_RESOURCE_BYTES as i32)
                            .contains(&resource_length)
                        || action_pointer < 0
                        || !(1..=WASM_GUEST_MAX_AUTHORIZATION_ACTION_BYTES as i32)
                            .contains(&action_length)
                    {
                        return -1;
                    }
                    let Some(memory) = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                    else {
                        return -1;
                    };
                    let mut resource_bytes = vec![0; resource_length as usize];
                    let mut action_bytes = vec![0; action_length as usize];
                    if memory
                        .read(&caller, resource_pointer as usize, &mut resource_bytes)
                        .is_err()
                        || memory
                            .read(&caller, action_pointer as usize, &mut action_bytes)
                            .is_err()
                    {
                        return -1;
                    }
                    let (Ok(resource), Ok(action)) = (
                        std::str::from_utf8(&resource_bytes),
                        std::str::from_utf8(&action_bytes),
                    ) else {
                        return -1;
                    };
                    let request = InvocationAuthorizationRequest {
                        resource: resource.to_owned(),
                        action: action.to_owned(),
                    };
                    if request.validate().is_err() {
                        return -1;
                    }
                    let Some(authorization) = caller.data().authorization.clone() else {
                        return -2;
                    };
                    let (reply, result) = std::sync::mpsc::sync_channel(1);
                    if authorization
                        .blocking_send(AuthorizationQuery { request, reply })
                        .is_err()
                    {
                        return -2;
                    }
                    match result.recv_timeout(std::time::Duration::from_secs(10)) {
                        Ok(1) => 1,
                        Ok(0) => 0,
                        Ok(-3) => -3,
                        _ => -2,
                    }
                },
            )
            .context("define invocation-scoped central authorizer host call")?;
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
        linker
            .func_wrap(
                WASM_GUEST_IMPORT_MODULE,
                "state_get",
                |mut caller: wasmi::Caller<'_, HostState>,
                 key_pointer: i32,
                 key_length: i32,
                 value_pointer: i32,
                 value_capacity: i32|
                 -> i32 {
                    if !caller
                        .data()
                        .capabilities
                        .contains(WasmCapability::PluginState)
                        || key_pointer < 0
                        || !(1..=128).contains(&key_length)
                        || value_pointer < 0
                        || !(0..=WASM_GUEST_MAX_STATE_VALUE_BYTES as i32).contains(&value_capacity)
                    {
                        return -1;
                    }
                    let Some(access) = caller.data().plugin_state.clone() else {
                        return -1;
                    };
                    if !access.read_allowed {
                        return -1;
                    }
                    let Some(memory) = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                    else {
                        return -1;
                    };
                    let mut key_bytes = vec![0; key_length as usize];
                    if memory
                        .read(&caller, key_pointer as usize, &mut key_bytes)
                        .is_err()
                    {
                        return -1;
                    }
                    let Ok(key) = std::str::from_utf8(&key_bytes) else {
                        return -1;
                    };
                    let value = match plugin_state_read(&access, key) {
                        Ok(Some(value)) => value,
                        Ok(None) => return -2,
                        Err(_) => return -4,
                    };
                    if value.len() > WASM_GUEST_MAX_STATE_VALUE_BYTES {
                        return -4;
                    }
                    if value.len() > value_capacity as usize {
                        return -3;
                    }
                    if value.is_empty() {
                        return 0;
                    }
                    if memory
                        .write(&mut caller, value_pointer as usize, value.as_bytes())
                        .is_err()
                    {
                        return -1;
                    }
                    value.len() as i32
                },
            )
            .context("define WASM persistent state read API")?;
        linker
            .func_wrap(
                WASM_GUEST_IMPORT_MODULE,
                "state_set",
                |caller: wasmi::Caller<'_, HostState>,
                 key_pointer: i32,
                 key_length: i32,
                 value_pointer: i32,
                 value_length: i32|
                 -> i32 {
                    if !caller
                        .data()
                        .capabilities
                        .contains(WasmCapability::PluginState)
                        || key_pointer < 0
                        || !(1..=128).contains(&key_length)
                        || value_pointer < 0
                        || !(0..=WASM_GUEST_MAX_STATE_VALUE_BYTES as i32).contains(&value_length)
                    {
                        return -1;
                    }
                    let Some(access) = caller.data().plugin_state.clone() else {
                        return -1;
                    };
                    let Some(memory) = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                    else {
                        return -1;
                    };
                    let mut key_bytes = vec![0; key_length as usize];
                    let mut value_bytes = vec![0; value_length as usize];
                    if memory
                        .read(&caller, key_pointer as usize, &mut key_bytes)
                        .is_err()
                        || memory
                            .read(&caller, value_pointer as usize, &mut value_bytes)
                            .is_err()
                    {
                        return -1;
                    }
                    let (Ok(key), Ok(value)) = (
                        std::str::from_utf8(&key_bytes),
                        std::str::from_utf8(&value_bytes),
                    ) else {
                        return -1;
                    };
                    if let Err(error) = plugin_state_write(&access, key, value) {
                        return match error {
                            PluginStateCallError::Denied => -1,
                            PluginStateCallError::Invalid => -1,
                            PluginStateCallError::QuotaExceeded => -2,
                            PluginStateCallError::Backend => -4,
                        };
                    }
                    0
                },
            )
            .context("define WASM persistent state write API")?;
        linker
            .func_wrap(
                WASM_GUEST_IMPORT_MODULE,
                "state_delete",
                |caller: wasmi::Caller<'_, HostState>, key_pointer: i32, key_length: i32| -> i32 {
                    if !caller
                        .data()
                        .capabilities
                        .contains(WasmCapability::PluginState)
                        || key_pointer < 0
                        || !(1..=128).contains(&key_length)
                    {
                        return -1;
                    }
                    let Some(access) = caller.data().plugin_state.clone() else {
                        return -1;
                    };
                    if !access.delete_allowed {
                        return -1;
                    }
                    let Some(memory) = caller
                        .get_export("memory")
                        .and_then(wasmi::Extern::into_memory)
                    else {
                        return -1;
                    };
                    let mut key_bytes = vec![0; key_length as usize];
                    if memory
                        .read(&caller, key_pointer as usize, &mut key_bytes)
                        .is_err()
                    {
                        return -1;
                    }
                    let Ok(key) = std::str::from_utf8(&key_bytes) else {
                        return -1;
                    };
                    if plugin_state_delete(&access, key).is_err() {
                        return -4;
                    }
                    0
                },
            )
            .context("define WASM persistent state delete API")?;
        let instance = linker
            .instantiate(&mut store, &module)
            .context("link WASM module; host imports are not permitted")?
            .start(&mut store)
            .context("start WASM module")?;
        Ok((store, instance))
    }
}

#[cfg(test)]
mod tests;
