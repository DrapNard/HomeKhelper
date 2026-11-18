use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationAuthorizationRequest, MAX_INVOCATION_AUTHORIZATION_REQUESTS, OperationKind, Plugin,
    PluginMetadata, PluginOperation, PluginTier, UiContribution,
};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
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
/// Maximum resource ACL bindings declared by one signed WASM plugin manifest.
pub const WASM_MAX_AUTHORIZATION_REQUIREMENTS: usize = MAX_INVOCATION_AUTHORIZATION_REQUESTS;

/// A signed mapping from one string in the operation JSON to a central ACL resource.
/// The API evaluates this requirement before calling the WASM guest.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WasmPluginResourceBinding {
    pub json_pointer: String,
    pub resource_prefix: String,
    pub action: String,
}

impl WasmPluginResourceBinding {
    fn validate(&self) -> Result<()> {
        if self.json_pointer.is_empty()
            || self.json_pointer.len() > 512
            || !self.json_pointer.starts_with('/')
            || self.json_pointer.chars().any(char::is_control)
            || !valid_json_pointer(&self.json_pointer)
            || self.resource_prefix.is_empty()
            || self.resource_prefix.len() > 512
            || self.resource_prefix.chars().any(char::is_control)
        {
            bail!("WASM resource authorization binding is invalid")
        }
        InvocationAuthorizationRequest {
            resource: format!("{}target", self.resource_prefix),
            action: self.action.clone(),
        }
        .validate()
        .context("WASM resource authorization action or prefix is invalid")
    }
}

pub fn validate_wasm_resource_bindings(requirements: &[WasmPluginResourceBinding]) -> Result<()> {
    if requirements.len() > WASM_MAX_AUTHORIZATION_REQUIREMENTS {
        bail!("WASM plugin declares too many resource authorization requirements")
    }
    let mut unique = BTreeSet::new();
    for requirement in requirements {
        requirement.validate()?;
        if !unique.insert((
            requirement.json_pointer.clone(),
            requirement.resource_prefix.clone(),
            requirement.action.clone(),
        )) {
            bail!("WASM plugin has duplicate resource authorization requirements")
        }
    }
    Ok(())
}

fn valid_json_pointer(pointer: &str) -> bool {
    let mut chars = pointer.chars();
    while let Some(character) = chars.next() {
        if character == '~' && !matches!(chars.next(), Some('0' | '1')) {
            return false;
        }
    }
    true
}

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
mod tests {
    use super::*;

    fn wasm(source: &str) -> Vec<u8> {
        wat::parse_str(source).unwrap()
    }

    #[test]
    fn source_wit_declares_the_flattened_state_imports_provided_by_the_runtime() {
        let wit = include_str!("../../homekhelper-wasm-sdk/wit/homekhelper-guest.wit");
        for import in [
            "state-get: func(\n        key-pointer: s32,\n        key-length: s32,\n        value-pointer: s32,\n        value-capacity: s32,\n    ) -> s32;",
            "state-set: func(\n        key-pointer: s32,\n        key-length: s32,\n        value-pointer: s32,\n        value-length: s32,\n    ) -> s32;",
            "state-delete: func(key-pointer: s32, key-length: s32) -> s32;",
        ] {
            assert!(wit.contains(import), "WIT contract is missing {import}");
        }
    }

    #[tokio::test]
    async fn wasm_can_uses_invocation_authority_and_fails_closed_without_it() {
        #[derive(Clone)]
        struct TestAuthorizer {
            answer: std::result::Result<bool, &'static str>,
            calls: Arc<Mutex<Vec<(String, String)>>>,
        }

        #[async_trait]
        impl homekhelper_plugin_api::InvocationAuthorizer for TestAuthorizer {
            async fn can(&self, resource: &str, action: &str) -> Result<bool> {
                self.calls
                    .lock()
                    .unwrap()
                    .push((resource.to_owned(), action.to_owned()));
                match self.answer {
                    Ok(answer) => Ok(answer),
                    Err(error) => anyhow::bail!("policy provider failed: {error}"),
                }
            }
        }

        let plugin = WasmPlugin::new_with_options(
            "example.central-can",
            "Central authorization query",
            "1.0.0",
            wasm(
                r#"(module
                  (import "homekhelper" "can"
                    (func $can (param i32 i32 i32 i32) (result i32)))
                  (memory (export "memory") 1)
                  (data (i32.const 0) "file:/private")
                  (data (i32.const 32) "file.read")
                  (data (i32.const 64) "true")
                  (data (i32.const 80) "false")
                  (func (export "alloc") (param i32) (result i32) i32.const 128)
                  (func (export "run") (param i32 i32) (result i64)
                    i32.const 0 i32.const 13 i32.const 32 i32.const 9 call $can
                    i32.const 1 i32.eq
                    if (result i64)
                      i64.const 17179869248
                    else
                      i64.const 21474836560
                    end))"#,
            ),
            "run",
            WasmPluginOptions {
                invocation_abi_version: 2,
                ..WasmPluginOptions::default()
            },
        )
        .unwrap();

        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut subject = homekhelper_auth::Subject::bootstrap_admin();
        subject.username = "alice".into();
        let invoke = |answer| {
            let authorizer = Arc::new(TestAuthorizer {
                answer,
                calls: calls.clone(),
            });
            homekhelper_plugin_api::InvocationContext::new(subject.clone(), authorizer)
        };
        assert_eq!(
            Plugin::invoke_with_context(&plugin, "run", serde_json::json!({}), invoke(Ok(true)),)
                .await
                .unwrap(),
            serde_json::json!(true)
        );
        assert_eq!(
            Plugin::invoke_with_context(&plugin, "run", serde_json::json!({}), invoke(Ok(false)),)
                .await
                .unwrap(),
            serde_json::json!(false)
        );
        assert_eq!(
            Plugin::invoke_with_context(
                &plugin,
                "run",
                serde_json::json!({}),
                invoke(Err("database offline")),
            )
            .await
            .unwrap(),
            serde_json::json!(false),
            "authorizer errors must never become an allow"
        );
        assert_eq!(
            plugin.invoke("run", serde_json::json!({})).await.unwrap(),
            serde_json::json!(false),
            "invocation without host authority must fail closed"
        );
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &[
                ("file:/private".into(), "file.read".into()),
                ("file:/private".into(), "file.read".into()),
                ("file:/private".into(), "file.read".into()),
            ]
        );
    }

    #[test]
    fn wasm_authorization_contract_is_bounded_and_does_not_accept_a_guest_subject() {
        let request =
            |resource: String, action: String| InvocationAuthorizationRequest { resource, action };
        assert!(
            request("file:/photos".into(), "file.read".into())
                .validate()
                .is_ok()
        );
        assert!(
            request(
                "r".repeat(WASM_GUEST_MAX_AUTHORIZATION_RESOURCE_BYTES + 1),
                "file.read".into()
            )
            .validate()
            .is_err()
        );
        assert!(
            request(
                "file:/photos".into(),
                "a".repeat(WASM_GUEST_MAX_AUTHORIZATION_ACTION_BYTES + 1)
            )
            .validate()
            .is_err()
        );
        let wit = include_str!("../../homekhelper-wasm-sdk/wit/homekhelper-guest.wit");
        assert!(wit.contains("can: func(target-resource: string, action: string)"));
        assert!(!wit.contains("can: func(subject:"));
        assert_eq!(
            WASM_GUEST_MAX_AUTHORIZATION_CALLS,
            homekhelper_plugin_api::MAX_INVOCATION_AUTHORIZATION_REQUESTS
        );
    }

    #[test]
    fn invokes_a_small_import_free_plugin() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        runtime
            .invoke(&wasm("(module (func (export \"run\")))"), "run")
            .unwrap();
    }

    #[tokio::test]
    async fn wasm_resource_bindings_resolve_targets_for_central_api_authorization() {
        let plugin = WasmPlugin::new_with_options(
            "example.resource-scope",
            "Resource scope",
            "1.0.0",
            wasm("(module (func (export \"run\")))"),
            "run",
            WasmPluginOptions {
                invocation_abi_version: 2,
                ..WasmPluginOptions::default()
            },
        )
        .unwrap()
        .with_authorization_requirements(vec![WasmPluginResourceBinding {
            json_pointer: "/target/id".into(),
            resource_prefix: "app:".into(),
            action: "app.view".into(),
        }])
        .unwrap();
        let input = serde_json::json!({"target":{"id":"media"}});

        assert_eq!(
            plugin
                .authorization_requirements("run", &input)
                .await
                .unwrap(),
            vec![InvocationAuthorizationRequest {
                resource: "app:media".into(),
                action: "app.view".into(),
            }]
        );
        assert!(
            plugin
                .authorization_requirements("run", &serde_json::json!({"target":{}}))
                .await
                .is_err()
        );
    }

    #[test]
    fn wasm_resource_bindings_reject_ambiguous_or_unbounded_contracts() {
        let plugin = || {
            WasmPlugin::new_with_options(
                "example.resource-scope",
                "Resource scope",
                "1.0.0",
                wasm("(module (func (export \"run\")))"),
                "run",
                WasmPluginOptions {
                    invocation_abi_version: 2,
                    ..WasmPluginOptions::default()
                },
            )
            .unwrap()
        };
        let valid = WasmPluginResourceBinding {
            json_pointer: "/target".into(),
            resource_prefix: "share:".into(),
            action: "share.connect".into(),
        };
        assert!(
            plugin()
                .with_authorization_requirements(vec![valid.clone(), valid.clone()])
                .is_err()
        );
        assert!(
            plugin()
                .with_authorization_requirements(vec![WasmPluginResourceBinding {
                    json_pointer: "/target/~2bad".into(),
                    ..valid.clone()
                }])
                .is_err()
        );
        assert!(
            plugin()
                .with_authorization_requirements(vec![WasmPluginResourceBinding {
                    action: "share.connect\n".into(),
                    ..valid.clone()
                }])
                .is_err()
        );
        let oversized = (0..=WASM_MAX_AUTHORIZATION_REQUIREMENTS)
            .map(|index| WasmPluginResourceBinding {
                json_pointer: format!("/target-{index}"),
                ..valid.clone()
            })
            .collect();
        assert!(plugin().with_authorization_requirements(oversized).is_err());
        let legacy = WasmPlugin::new_with_options(
            "example.legacy-resource-scope",
            "Legacy resource scope",
            "1.0.0",
            wasm("(module (func (export \"run\")))"),
            "run",
            WasmPluginOptions::default(),
        )
        .unwrap();
        assert!(legacy.with_authorization_requirements(vec![valid]).is_err());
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
    fn plugin_state_is_persistent_and_namespaced_by_plugin_operation() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let store = StateStore::open(":memory:").unwrap();
        let state = |namespace: &str| WasmPluginState {
            store: store.clone(),
            namespace: namespace.to_owned(),
            user_prefix: "user-1:".to_owned(),
            mutation_lock: Arc::new(Mutex::new(())),
            read_allowed: true,
            write_allowed: true,
            delete_allowed: true,
        };
        let capabilities = WasmCapabilities::new([WasmCapability::PluginState]);
        let set_module = wasm(
            r#"(module
              (import "homekhelper" "state_set"
                (func $set (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "name")
              (data (i32.const 16) "\22v1\22")
              (data (i32.const 64) "null")
              (func (export "alloc") (param i32) (result i32) i32.const 256)
              (func (export "run") (param i32 i32) (result i64)
                i32.const 0 i32.const 4 i32.const 16 i32.const 4 call $set
                if (result i64)
                  unreachable
                else
                  i64.const 4 i64.const 32 i64.shl i64.const 64 i64.or
                end))"#,
        );
        let get_module = wasm(
            r#"(module
              (import "homekhelper" "state_get"
                (func $get (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "name")
              (data (i32.const 64) "null")
              (func (export "alloc") (param i32) (result i32) i32.const 256)
              (func (export "run") (param i32 i32) (result i64)
                (local $length i32)
                i32.const 0 i32.const 4 i32.const 64 i32.const 32 call $get
                local.tee $length
                i32.const -2
                i32.eq
                if (result i64)
                  i64.const 4 i64.const 32 i64.shl i64.const 64 i64.or
                else
                  local.get $length
                  i64.extend_i32_u
                  i64.const 32
                  i64.shl
                  i64.const 64
                  i64.or
                end))"#,
        );
        let input = br#"{}"#;
        assert_eq!(
            runtime
                .invoke_json_with_state(
                    &set_module,
                    "run",
                    input,
                    &capabilities,
                    Some(state("wasm.plugin.example.one")),
                )
                .unwrap(),
            b"null"
        );
        let stored = runtime
            .invoke_json_with_state(
                &get_module,
                "run",
                input,
                &capabilities,
                Some(state("wasm.plugin.example.one")),
            )
            .unwrap();
        assert_eq!(stored, br#""v1""#);
        let isolated = runtime
            .invoke_json_with_state(
                &get_module,
                "run",
                input,
                &capabilities,
                Some(state("wasm.plugin.example.two")),
            )
            .unwrap();
        assert_eq!(isolated, b"null");
    }

    #[tokio::test]
    async fn registered_plugin_state_is_isolated_by_authenticated_user() {
        struct AllowAll;

        #[async_trait]
        impl homekhelper_plugin_api::InvocationAuthorizer for AllowAll {
            async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
                Ok(true)
            }
        }

        let options = || WasmPluginOptions {
            invocation_abi_version: 2,
            capabilities: WasmCapabilities::new([WasmCapability::PluginState]),
            ..WasmPluginOptions::default()
        };
        let writer = WasmPlugin::new_with_options(
            "example.user-state",
            "User state",
            "1.0.0",
            wasm(
                r#"(module
                  (import "homekhelper" "state_set"
                    (func $set (param i32 i32 i32 i32) (result i32)))
                  (memory (export "memory") 1)
                  (data (i32.const 0) "name")
                  (data (i32.const 16) "\22alice\22")
                  (data (i32.const 64) "null")
                  (func (export "alloc") (param i32) (result i32) i32.const 256)
                  (func (export "run") (param i32 i32) (result i64)
                    i32.const 0 i32.const 4 i32.const 16 i32.const 7 call $set
                    if (result i64)
                      unreachable
                    else
                      i64.const 4 i64.const 32 i64.shl i64.const 64 i64.or
                    end))"#,
            ),
            "run",
            options(),
        )
        .unwrap();
        let reader = WasmPlugin::new_with_options(
            "example.user-state",
            "User state",
            "1.0.0",
            wasm(
                r#"(module
                  (import "homekhelper" "state_get"
                    (func $get (param i32 i32 i32 i32) (result i32)))
                  (memory (export "memory") 1)
                  (data (i32.const 0) "name")
                  (data (i32.const 64) "null")
                  (func (export "alloc") (param i32) (result i32) i32.const 256)
                  (func (export "run") (param i32 i32) (result i64)
                    (local $length i32)
                    i32.const 0 i32.const 4 i32.const 64 i32.const 32 call $get
                    local.tee $length
                    i32.const -2
                    i32.eq
                    if (result i64)
                      i64.const 4 i64.const 32 i64.shl i64.const 64 i64.or
                    else
                      local.get $length
                      i64.extend_i32_u
                      i64.const 32
                      i64.shl
                      i64.const 64
                      i64.or
                    end))"#,
            ),
            "run",
            options(),
        )
        .unwrap();
        let state = StateStore::open(":memory:").unwrap();
        let context = homekhelper_plugin_api::PluginContext {
            events: homekhelper_events::EventBus::default(),
            state,
        };
        Plugin::init(&writer, context.clone()).await.unwrap();
        Plugin::init(&reader, context).await.unwrap();

        let mut alice = homekhelper_auth::Subject::bootstrap_admin();
        alice.id = uuid::Uuid::from_u128(1);
        let mut bob = homekhelper_auth::Subject::bootstrap_admin();
        bob.id = uuid::Uuid::from_u128(2);
        let alice_context =
            || homekhelper_plugin_api::InvocationContext::new(alice.clone(), Arc::new(AllowAll));
        let bob_context =
            || homekhelper_plugin_api::InvocationContext::new(bob.clone(), Arc::new(AllowAll));

        Plugin::invoke_with_context(&writer, "run", serde_json::json!({}), alice_context())
            .await
            .unwrap();
        let alice_value =
            Plugin::invoke_with_context(&reader, "run", serde_json::json!({}), alice_context())
                .await
                .unwrap();
        let bob_value =
            Plugin::invoke_with_context(&reader, "run", serde_json::json!({}), bob_context())
                .await
                .unwrap();
        assert_eq!(alice_value, serde_json::json!("alice"));
        assert_eq!(bob_value, serde_json::Value::Null);
    }

    #[tokio::test]
    async fn plugin_state_host_calls_require_daemon_acl_for_plugin_and_operation() {
        struct DenyState;

        #[async_trait]
        impl homekhelper_plugin_api::InvocationAuthorizer for DenyState {
            async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
                Ok(false)
            }
        }

        let plugin = WasmPlugin::new_with_options(
            "example.acl-state",
            "ACL state",
            "1.0.0",
            wasm(
                r#"(module
                  (import "homekhelper" "state_set"
                    (func $set (param i32 i32 i32 i32) (result i32)))
                  (memory (export "memory") 1)
                  (data (i32.const 0) "key")
                  (data (i32.const 16) "value")
                  (data (i32.const 64) "null")
                  (func (export "alloc") (param i32) (result i32) i32.const 256)
                  (func (export "run") (param i32 i32) (result i64)
                    i32.const 0 i32.const 3 i32.const 16 i32.const 5 call $set
                    i32.eqz
                    if unreachable end
                    i64.const 4 i64.const 32 i64.shl i64.const 64 i64.or))"#,
            ),
            "run",
            WasmPluginOptions {
                invocation_abi_version: 2,
                capabilities: WasmCapabilities::new([WasmCapability::PluginState]),
                ..WasmPluginOptions::default()
            },
        )
        .unwrap();
        let state = StateStore::open(":memory:").unwrap();
        Plugin::init(
            &plugin,
            homekhelper_plugin_api::PluginContext {
                events: homekhelper_events::EventBus::default(),
                state: state.clone(),
            },
        )
        .await
        .unwrap();
        let context = homekhelper_plugin_api::InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            Arc::new(DenyState),
        );
        let result = Plugin::invoke_with_context(&plugin, "run", serde_json::json!({}), context)
            .await
            .unwrap();
        assert_eq!(result, serde_json::Value::Null);
        assert!(
            state
                .list("wasm.plugin.example.acl-state.run")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn plugin_state_host_calls_fail_closed_without_grant_or_registered_state() {
        let runtime = WasmRuntime::new(WasmLimits::default()).unwrap();
        let module = wasm(
            r#"(module
              (import "homekhelper" "state_set"
                (func $set (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "x")
              (data (i32.const 8) "v")
              (func (export "run")
                i32.const 0 i32.const 1 i32.const 8 i32.const 1 call $set
                i32.const -1
                i32.ne
                if unreachable end))"#,
        );
        runtime
            .invoke_with_capabilities(&module, "run", &WasmCapabilities::default())
            .unwrap();
        runtime
            .invoke_with_capabilities(
                &module,
                "run",
                &WasmCapabilities::new([WasmCapability::PluginState]),
            )
            .unwrap();
    }

    #[test]
    fn plugin_state_enforces_key_value_and_namespace_quotas() {
        let store = StateStore::open(":memory:").unwrap();
        let access = WasmPluginState {
            store: store.clone(),
            namespace: "wasm.plugin.quota".into(),
            user_prefix: "user-1:".into(),
            mutation_lock: Arc::new(Mutex::new(())),
            read_allowed: true,
            write_allowed: true,
            delete_allowed: true,
        };
        for index in 0..WASM_GUEST_MAX_STATE_ENTRIES {
            plugin_state_write(&access, &format!("key-{index}"), "x").unwrap();
        }
        assert!(plugin_state_write(&access, "overflow", "x").is_err());
        plugin_state_write(&access, "key-0", "updated").unwrap();
        assert!(plugin_state_write(&access, "../escape", "x").is_err());
        assert!(plugin_state_write(&access, "too-large", &"x".repeat(4097)).is_err());
        plugin_state_delete(&access, "key-1").unwrap();
        plugin_state_write(&access, "replacement", "x").unwrap();

        let full = "x".repeat(WASM_GUEST_MAX_STATE_VALUE_BYTES);
        let byte_limited = WasmPluginState {
            store: StateStore::open(":memory:").unwrap(),
            namespace: "wasm.plugin.bytes".into(),
            user_prefix: "user-1:".into(),
            mutation_lock: Arc::new(Mutex::new(())),
            read_allowed: true,
            write_allowed: true,
            delete_allowed: true,
        };
        for index in 0..WASM_GUEST_MAX_STATE_TOTAL_BYTES / WASM_GUEST_MAX_STATE_VALUE_BYTES {
            plugin_state_write(&byte_limited, &format!("chunk-{index}"), &full).unwrap();
        }
        assert!(plugin_state_write(&byte_limited, "extra", "x").is_err());
        assert_eq!(
            store.list("wasm.plugin.quota").unwrap().len(),
            WASM_GUEST_MAX_STATE_ENTRIES
        );

        let global_limit_store = StateStore::open(":memory:").unwrap();
        for index in 0..WASM_GUEST_MAX_PLUGIN_STATE_ENTRIES {
            global_limit_store
                .put(
                    "wasm.plugin.global-count",
                    &format!("old-user-{index}:key"),
                    "x",
                )
                .unwrap();
        }
        let global_limit_access = WasmPluginState {
            store: global_limit_store,
            namespace: "wasm.plugin.global-count".into(),
            user_prefix: "new-user:".into(),
            mutation_lock: Arc::new(Mutex::new(())),
            read_allowed: true,
            write_allowed: true,
            delete_allowed: true,
        };
        assert!(plugin_state_write(&global_limit_access, "key", "x").is_err());

        let global_bytes_store = StateStore::open(":memory:").unwrap();
        for index in 0..WASM_GUEST_MAX_PLUGIN_STATE_TOTAL_BYTES / 1024 {
            global_bytes_store
                .put(
                    "wasm.plugin.global-bytes",
                    &format!("old-user-{}:key-{index}", index % 64),
                    &"x".repeat(1024),
                )
                .unwrap();
        }
        let global_bytes_access = WasmPluginState {
            store: global_bytes_store,
            namespace: "wasm.plugin.global-bytes".into(),
            user_prefix: "new-user:".into(),
            mutation_lock: Arc::new(Mutex::new(())),
            read_allowed: true,
            write_allowed: true,
            delete_allowed: true,
        };
        assert!(plugin_state_write(&global_bytes_access, "key", "x").is_err());
    }

    #[test]
    fn component_state_delta_is_validated_and_committed_atomically_in_its_operation_scope() {
        let store = StateStore::open(":memory:").unwrap();
        let access = WasmPluginState {
            store: store.clone(),
            namespace: "wasm.plugin.example.one.run".into(),
            user_prefix: "user-1:".into(),
            mutation_lock: Arc::new(Mutex::new(())),
            read_allowed: true,
            write_allowed: true,
            delete_allowed: true,
        };
        component_plugin_state_commit(
            &access,
            &[component_worker::PluginStateMutation {
                key: "token".into(),
                value: Some("bounded".into()),
            }],
        )
        .unwrap();
        assert_eq!(
            store.get(&access.namespace, "user-1:token").unwrap(),
            Some("bounded".into())
        );
        assert!(
            store
                .list("wasm.plugin.example.one.other")
                .unwrap()
                .is_empty()
        );

        let invalid_batch = [
            component_worker::PluginStateMutation {
                key: "safe".into(),
                value: Some("staged".into()),
            },
            component_worker::PluginStateMutation {
                key: "../escape".into(),
                value: Some("bad".into()),
            },
        ];
        assert!(component_plugin_state_commit(&access, &invalid_batch).is_err());
        assert_eq!(store.get(&access.namespace, "user-1:safe").unwrap(), None);

        let denied = WasmPluginState {
            write_allowed: false,
            ..access.clone()
        };
        assert!(
            component_plugin_state_commit(
                &denied,
                &[component_worker::PluginStateMutation {
                    key: "new".into(),
                    value: Some("blocked".into()),
                }]
            )
            .is_err()
        );
        assert_eq!(store.get(&access.namespace, "user-1:new").unwrap(), None);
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

        let component_state = WasmPlugin::new_with_options(
            "component.state",
            "Component state",
            "1.0.0",
            component_header.to_vec(),
            "run",
            WasmPluginOptions {
                invocation_abi_version: 2,
                capabilities: WasmCapabilities::new([WasmCapability::PluginState]),
                ..WasmPluginOptions::default()
            },
        );
        assert!(component_state.unwrap().component_model);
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
            component_worker::ComponentInvocation {
                component: b"\0asm\x0d\0\x01\0",
                input: b"{\"query\":\"status\"}",
                invocation_abi_version: 2,
                fuel: 1234,
                max_memory_bytes: 64 * 1024,
                capabilities: vec![1, 2],
                plugin_state: None,
                authorization: None,
            },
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
