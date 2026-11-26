use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    InvocationAuthorizationDecision, InvocationAuthorizationRequest, InvocationContext,
    MAX_NATIVE_PLUGIN_OPERATION_BYTES, NATIVE_PLUGIN_DESCRIPTOR_V1_SYMBOL,
    NATIVE_PLUGIN_HOST_ABI_V1, NATIVE_PLUGIN_HOST_ABI_V2, NATIVE_PLUGIN_HOST_CAPABILITY_LOG,
    NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME, NATIVE_PLUGIN_OPERATIONS_V1_SYMBOL,
    NATIVE_PLUGIN_OPERATIONS_V2_SYMBOL, NATIVE_PLUGIN_OPERATIONS_V3_SYMBOL,
    NATIVE_PLUGIN_OPERATIONS_V4_SYMBOL, NativeAbiBytes, NativeAbiString,
    NativePluginAuthorizationDecisionV1, NativePluginAuthorizationTableV1,
    NativePluginDescriptorV1Fn, NativePluginHostFunctionsV1, NativePluginHostFunctionsV2,
    NativePluginHostFunctionsV3, NativePluginLifecycleV1Fn, NativePluginOperationsV1Fn,
    NativePluginOperationsV2Fn, NativePluginOperationsV3Fn, NativePluginOperationsV4Fn,
    NativePluginRequestV1, NativePluginResponseV1, Plugin, PluginMetadata, PluginOperation,
    PluginTier, ValidatedNativePluginDescriptor, ValidatedNativePluginOperationsV1,
    ValidatedNativePluginOperationsV2, ValidatedNativePluginOperationsV3,
    ValidatedNativePluginOperationsV4, validate_native_plugin_descriptor_v1,
    validate_native_plugin_operations_v1, validate_native_plugin_operations_v2,
    validate_native_plugin_operations_v3, validate_native_plugin_operations_v4,
    validate_native_plugin_response_v1,
};
use libloading::Library;
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const MAX_NATIVE_PLUGIN_LOG_BYTES: usize = 4096;
const MAX_NATIVE_PLUGIN_LOG_MESSAGES_PER_INVOCATION: usize = 64;
const MAX_NATIVE_PLUGIN_LOG_BYTES_PER_INVOCATION: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct NativePluginLogBudget {
    messages_left: usize,
    bytes_left: usize,
}

thread_local! {
    // Native ABI log callbacks are synchronous and callback-scoped. A TLS budget bounds spam
    // without adding shared locks or a permanent worker to the single-threaded daemon.
    static NATIVE_PLUGIN_LOG_BUDGET: Cell<NativePluginLogBudget> = const {
        Cell::new(NativePluginLogBudget { messages_left: 0, bytes_left: 0 })
    };
}

struct NativePluginLogScope(NativePluginLogBudget);

impl NativePluginLogScope {
    fn begin() -> Self {
        let previous = NATIVE_PLUGIN_LOG_BUDGET.with(|budget| {
            budget.replace(NativePluginLogBudget {
                messages_left: MAX_NATIVE_PLUGIN_LOG_MESSAGES_PER_INVOCATION,
                bytes_left: MAX_NATIVE_PLUGIN_LOG_BYTES_PER_INVOCATION,
            })
        });
        Self(previous)
    }
}

impl Drop for NativePluginLogScope {
    fn drop(&mut self) {
        NATIVE_PLUGIN_LOG_BUDGET.with(|budget| budget.set(self.0));
    }
}

fn consume_native_plugin_log_budget(message_bytes: usize) -> bool {
    NATIVE_PLUGIN_LOG_BUDGET
        .try_with(|budget| {
            let current = budget.get();
            if current.messages_left == 0 || message_bytes > current.bytes_left {
                return false;
            }
            budget.set(NativePluginLogBudget {
                messages_left: current.messages_left - 1,
                bytes_left: current.bytes_left - message_bytes,
            });
            true
        })
        .unwrap_or(false)
}

unsafe extern "C" fn native_plugin_log_v1(level: u32, message: *const u8, len: usize) -> i32 {
    if len > MAX_NATIVE_PLUGIN_LOG_BYTES
        || (message.is_null() && len != 0)
        || !consume_native_plugin_log_budget(len)
    {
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
    V4(ValidatedNativePluginOperationsV4),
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
    started: std::sync::Arc<AtomicBool>,
    needs_stop: std::sync::Arc<AtomicBool>,
    lifecycle_lock: std::sync::Arc<std::sync::Mutex<()>>,
    // The library must remain alive for every function pointer or ABI string obtained from it.
    _library: std::sync::Arc<Library>,
}

#[derive(Clone, Copy)]
enum NativePluginLifecyclePhase {
    Initialize,
    Start,
    Stop,
}

fn run_native_plugin_lifecycle(
    phase: NativePluginLifecyclePhase,
    callback: Option<NativePluginLifecycleV1Fn>,
    started: &AtomicBool,
    needs_stop: &AtomicBool,
    lifecycle_lock: &std::sync::Mutex<()>,
    _library: &Library,
) -> Result<()> {
    transition_native_plugin_lifecycle(phase, callback, started, needs_stop, lifecycle_lock)
}

fn transition_native_plugin_lifecycle(
    phase: NativePluginLifecyclePhase,
    callback: Option<NativePluginLifecycleV1Fn>,
    started: &AtomicBool,
    needs_stop: &AtomicBool,
    lifecycle_lock: &std::sync::Mutex<()>,
) -> Result<()> {
    let _guard = lifecycle_lock
        .lock()
        .map_err(|_| anyhow::anyhow!("native plugin lifecycle lock is poisoned"))?;
    let is_started = started.load(Ordering::Acquire);
    match phase {
        NativePluginLifecyclePhase::Initialize => {
            if is_started || needs_stop.load(Ordering::Acquire) {
                bail!("cannot initialize a started or cleanup-pending native plugin")
            }
            call_lifecycle_callback("init", callback)
        }
        NativePluginLifecyclePhase::Start if is_started => Ok(()),
        NativePluginLifecyclePhase::Start => {
            if needs_stop.load(Ordering::Acquire) {
                bail!("native plugin start requires cleanup after an earlier failed start")
            }
            // The start callback may perform part of its work before returning an error. Keep a
            // cleanup obligation even when `started` remains false for operation dispatch.
            needs_stop.store(true, Ordering::Release);
            call_lifecycle_callback("start", callback)?;
            started.store(true, Ordering::Release);
            Ok(())
        }
        NativePluginLifecyclePhase::Stop if !is_started && !needs_stop.load(Ordering::Acquire) => {
            Ok(())
        }
        NativePluginLifecyclePhase::Stop => {
            // Keep the cleanup obligation after callback failure. The plugin manager retains
            // the plugin and can retry instead of unloading code with possible active work.
            call_lifecycle_callback("stop", callback)?;
            started.store(false, Ordering::Release);
            needs_stop.store(false, Ordering::Release);
            Ok(())
        }
    }
}

/// Maps a string field in the untrusted operation JSON to one central-policy resource. The
/// manifest is expected to be covered by the signed generation just like the native payload.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativePluginResourceBinding {
    pub json_pointer: String,
    #[serde(default)]
    pub resource_prefix: String,
    pub action: String,
}

/// Optional native host services a signed operation may receive for this invocation.
#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NativePluginHostCapability {
    Log,
    UnixTime,
}

/// Manifest declaration for a callable native operation. Policy requirements are derived from
/// typed fields in the submitted JSON, then evaluated by the API before the C callback runs.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativePluginOperationContract {
    pub operation: PluginOperation,
    /// Optional services; omitted/empty manifests receive no logging or clock callback.
    #[serde(default)]
    pub host_capabilities: Vec<NativePluginHostCapability>,
    #[serde(default)]
    pub primary_resource: Option<NativePluginResourceBinding>,
    #[serde(default)]
    pub authorization_requirements: Vec<NativePluginResourceBinding>,
}

/// Adapts a signed native operation contract to the normal plugin API. The C plugin sees only
/// immutable decisions produced by the API's Authorizer; it cannot call into the database or
/// assert a decision itself.
pub struct NativePluginAdapter {
    plugin: std::sync::Arc<LoadedNativePlugin>,
    contracts: BTreeMap<String, NativePluginOperationContract>,
    invocation_slot: std::sync::Arc<tokio::sync::Semaphore>,
}

impl NativePluginAdapter {
    pub fn new(
        plugin: std::sync::Arc<LoadedNativePlugin>,
        contracts: Vec<NativePluginOperationContract>,
    ) -> Result<Self> {
        if !matches!(plugin.operations, Some(NativeOperationTable::V4(_))) {
            bail!("native resource authorization requires the V4 callback ABI")
        }
        if contracts.is_empty() || contracts.len() > 128 {
            bail!("native plugin operation manifest is empty or exceeds limits")
        }
        let mut by_id = BTreeMap::new();
        for contract in contracts {
            let operation = &contract.operation;
            if operation.id.is_empty()
                || operation.id.len() > 128
                || !operation
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
                || operation.title.is_empty()
                || operation.title.len() > 128
                || operation.description.len() > 2048
                || operation.capability.is_empty()
                || operation.capability.len() > 128
                || contract.authorization_requirements.len()
                    > homekhelper_plugin_api::MAX_INVOCATION_AUTHORIZATION_REQUESTS
            {
                bail!("native plugin operation metadata is invalid")
            }
            if let Some(binding) = &contract.primary_resource {
                validate_resource_binding(binding)?;
            }
            for binding in &contract.authorization_requirements {
                validate_resource_binding(binding)?;
            }
            let mut host_capabilities = BTreeSet::new();
            if contract
                .host_capabilities
                .iter()
                .any(|capability| !host_capabilities.insert(*capability))
            {
                bail!("native plugin host capability is duplicated")
            }
            if by_id.insert(operation.id.clone(), contract).is_some() {
                bail!("native plugin operation id is duplicated")
            }
        }
        Ok(Self {
            plugin,
            contracts: by_id,
            invocation_slot: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        })
    }

    fn bound_resource(
        binding: &NativePluginResourceBinding,
        input: &serde_json::Value,
    ) -> Result<String> {
        let value = input
            .pointer(&binding.json_pointer)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .context("native plugin resource binding is missing")?;
        let resource = format!("{}{}", binding.resource_prefix, value);
        let request = InvocationAuthorizationRequest {
            resource: resource.clone(),
            action: binding.action.clone(),
        };
        request.validate()?;
        Ok(resource)
    }
}

fn validate_resource_binding(binding: &NativePluginResourceBinding) -> Result<()> {
    if binding.json_pointer.is_empty()
        || binding.json_pointer.len() > 512
        || !binding.json_pointer.starts_with('/')
        || binding.resource_prefix.len() > 256
        || binding.resource_prefix.chars().any(char::is_control)
    {
        bail!("native plugin resource binding is invalid")
    }
    InvocationAuthorizationRequest {
        resource: format!("{}bound-value", binding.resource_prefix),
        action: binding.action.clone(),
    }
    .validate()
}

impl LoadedNativePlugin {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Invoke an optional, versioned C request/response operation. Both input and output memory
    /// remain host-owned: the plugin receives borrowed pointers only for the duration of the call.
    /// This unrestricted helper exists only for low-level ABI tests. Production operation calls
    /// must go through `NativePluginAdapter` after the API authorizes the request.
    #[cfg(test)]
    fn invoke_operation(
        &self,
        operation: &str,
        payload: &[u8],
        output: &mut [u8],
    ) -> Result<NativeOperationResult> {
        self.invoke_operation_with_authorization(operation, payload, output, &[])
    }

    /// Invoke an operation with central-authorizer decisions prepared for this exact request.
    /// The V4 host table and its strings live only during the C callback; no authorization call
    /// can synchronously reach SQLite or mutate policy.
    #[cfg(test)]
    fn invoke_operation_with_authorization(
        &self,
        operation: &str,
        payload: &[u8],
        output: &mut [u8],
        decisions: &[InvocationAuthorizationDecision],
    ) -> Result<NativeOperationResult> {
        self.invoke_operation_with_host_capabilities(operation, payload, output, decisions, &[])
    }

    fn invoke_operation_with_host_capabilities(
        &self,
        operation: &str,
        payload: &[u8],
        output: &mut [u8],
        decisions: &[InvocationAuthorizationDecision],
        host_capabilities: &[NativePluginHostCapability],
    ) -> Result<NativeOperationResult> {
        let operations = self
            .operations
            .context("native plugin does not export an operation table")?;
        let mut unique_capabilities = BTreeSet::new();
        if host_capabilities
            .iter()
            .any(|capability| !unique_capabilities.insert(*capability))
        {
            bail!("native plugin host capability is duplicated")
        }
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
        let mut authorization_strings = decisions.to_vec();
        if authorization_strings.len()
            > homekhelper_plugin_api::MAX_INVOCATION_AUTHORIZATION_DECISIONS
        {
            bail!("native plugin authorization table exceeds limits")
        }
        let authorization_entries: Vec<_> = authorization_strings
            .iter_mut()
            .map(|decision| {
                let request = homekhelper_plugin_api::InvocationAuthorizationRequest {
                    resource: decision.resource.clone(),
                    action: decision.action.clone(),
                };
                request.validate()?;
                Ok(NativePluginAuthorizationDecisionV1 {
                    resource: NativeAbiString::borrowed_utf8(&decision.resource),
                    action: NativeAbiString::borrowed_utf8(&decision.action),
                    allowed: u32::from(decision.allowed),
                })
            })
            .collect::<Result<_>>()?;
        let authorization_table = NativePluginAuthorizationTableV1 {
            abi_version: homekhelper_plugin_api::NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
            struct_size: std::mem::size_of::<NativePluginAuthorizationTableV1>() as u32,
            decision_count: authorization_entries.len() as u32,
            decisions: if authorization_entries.is_empty() {
                std::ptr::null()
            } else {
                authorization_entries.as_ptr()
            },
        };
        let host_v3 = NativePluginHostFunctionsV3 {
            abi_version: homekhelper_plugin_api::NATIVE_PLUGIN_HOST_ABI_V3,
            struct_size: std::mem::size_of::<NativePluginHostFunctionsV3>() as u32,
            capabilities:
                homekhelper_plugin_api::NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS
                    | if host_capabilities.contains(&NativePluginHostCapability::Log) {
                        NATIVE_PLUGIN_HOST_CAPABILITY_LOG
                    } else {
                        0
                    }
                    | if host_capabilities.contains(&NativePluginHostCapability::UnixTime) {
                        NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME
                    } else {
                        0
                    },
            log: host_capabilities
                .contains(&NativePluginHostCapability::Log)
                .then_some(native_plugin_log_v1),
            unix_time_ms: host_capabilities
                .contains(&NativePluginHostCapability::UnixTime)
                .then_some(native_plugin_unix_time_ms_v2),
            authorization: &authorization_table,
        };
        let log_scope = NativePluginLogScope::begin();
        // SAFETY: the callback came from a validated operation table in a loaded library. Every
        // pointer passed below refers to stack-owned ABI structs or the host-owned output buffer,
        // all of which remain alive for the complete synchronous call; the ABI forbids retaining
        // these borrowed pointers after the callback returns.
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
                NativeOperationTable::V4(operations) => (operations.invoke)(
                    &host_v3,
                    &request,
                    &mut response,
                    output.as_mut_ptr(),
                    output.len(),
                ),
            }
        };
        drop(log_scope);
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
        run_native_plugin_lifecycle(
            NativePluginLifecyclePhase::Initialize,
            self.descriptor.lifecycle.init,
            &self.started,
            &self.needs_stop,
            &self.lifecycle_lock,
            &self._library,
        )
    }

    /// Start the trusted plugin after successful initialization.
    pub fn start(&self) -> Result<()> {
        run_native_plugin_lifecycle(
            NativePluginLifecyclePhase::Start,
            self.descriptor.lifecycle.start,
            &self.started,
            &self.needs_stop,
            &self.lifecycle_lock,
            &self._library,
        )
    }

    /// Stop the trusted plugin before unloading its library. Dropping a loaded library while a
    /// plugin has active work is prohibited by the lifecycle contract.
    pub fn stop(&self) -> Result<()> {
        run_native_plugin_lifecycle(
            NativePluginLifecyclePhase::Stop,
            self.descriptor.lifecycle.stop,
            &self.started,
            &self.needs_stop,
            &self.lifecycle_lock,
            &self._library,
        )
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
        let started = std::sync::Arc::clone(&self.started);
        let needs_stop = std::sync::Arc::clone(&self.needs_stop);
        let lifecycle_lock = std::sync::Arc::clone(&self.lifecycle_lock);
        let library = std::sync::Arc::clone(&self._library);
        let callback = self.descriptor.lifecycle.init;
        tokio::task::spawn_blocking(move || {
            run_native_plugin_lifecycle(
                NativePluginLifecyclePhase::Initialize,
                callback,
                &started,
                &needs_stop,
                &lifecycle_lock,
                &library,
            )
        })
        .await
        .context("native plugin init worker failed")?
    }

    async fn start(&self) -> Result<()> {
        let started = std::sync::Arc::clone(&self.started);
        let needs_stop = std::sync::Arc::clone(&self.needs_stop);
        let lifecycle_lock = std::sync::Arc::clone(&self.lifecycle_lock);
        let library = std::sync::Arc::clone(&self._library);
        let callback = self.descriptor.lifecycle.start;
        tokio::task::spawn_blocking(move || {
            run_native_plugin_lifecycle(
                NativePluginLifecyclePhase::Start,
                callback,
                &started,
                &needs_stop,
                &lifecycle_lock,
                &library,
            )
        })
        .await
        .context("native plugin start worker failed")?
    }

    async fn stop(&self) -> Result<()> {
        let started = std::sync::Arc::clone(&self.started);
        let needs_stop = std::sync::Arc::clone(&self.needs_stop);
        let lifecycle_lock = std::sync::Arc::clone(&self.lifecycle_lock);
        let library = std::sync::Arc::clone(&self._library);
        let callback = self.descriptor.lifecycle.stop;
        tokio::task::spawn_blocking(move || {
            run_native_plugin_lifecycle(
                NativePluginLifecyclePhase::Stop,
                callback,
                &started,
                &needs_stop,
                &lifecycle_lock,
                &library,
            )
        })
        .await
        .context("native plugin stop worker failed")?
    }
}

#[async_trait]
impl Plugin for NativePluginAdapter {
    fn metadata(&self) -> PluginMetadata {
        self.plugin.metadata()
    }

    async fn init(&self, context: homekhelper_plugin_api::PluginContext) -> Result<()> {
        Plugin::init(self.plugin.as_ref(), context).await
    }

    async fn start(&self) -> Result<()> {
        Plugin::start(self.plugin.as_ref()).await
    }

    async fn stop(&self) -> Result<()> {
        let invocation_permit = self
            .invocation_slot
            .clone()
            .acquire_owned()
            .await
            .context("native plugin invocation queue was closed")?;
        let plugin = self.plugin.clone();
        tokio::task::spawn_blocking(move || {
            let _invocation_permit = invocation_permit;
            plugin.stop()
        })
        .await
        .context("native plugin stop worker failed")?
    }

    fn operations(&self) -> Vec<PluginOperation> {
        self.contracts
            .values()
            .map(|contract| contract.operation.clone())
            .collect()
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        let contract = self
            .contracts
            .get(operation)
            .context("unknown native plugin operation")?;
        if let Some(binding) = &contract.primary_resource {
            if binding.action != contract.operation.capability {
                bail!("native primary resource action must match the operation capability")
            }
            Self::bound_resource(binding, input)
        } else {
            Ok(format!("plugin:{}", self.plugin.descriptor.id))
        }
    }

    async fn authorization_requirements(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> Result<Vec<InvocationAuthorizationRequest>> {
        let contract = self
            .contracts
            .get(operation)
            .context("unknown native plugin operation")?;
        contract
            .authorization_requirements
            .iter()
            .map(|binding| {
                Ok(InvocationAuthorizationRequest {
                    resource: Self::bound_resource(binding, input)?,
                    action: binding.action.clone(),
                })
            })
            .collect()
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        let contract = self
            .contracts
            .get(operation)
            .context("unknown native plugin operation")?;
        let payload = serde_json::to_vec(&input)?;
        if payload.len() > MAX_NATIVE_PLUGIN_OPERATION_BYTES {
            bail!("native plugin JSON input exceeds the ABI limit")
        }
        let decisions = context.authorized_decisions();
        // A signed manifest may request optional host services, but the request itself is not
        // an ACL grant. Ask the same central authorizer used for the operation before exposing
        // each service pointer to native code. A denial simply withholds that optional service;
        // an unavailable policy provider aborts the invocation.
        let plugin_resource = format!("plugin:{}", self.plugin.descriptor.id);
        let mut host_capabilities = Vec::with_capacity(contract.host_capabilities.len());
        for capability in &contract.host_capabilities {
            let action = match capability {
                NativePluginHostCapability::Log => "plugin.host.log",
                NativePluginHostCapability::UnixTime => "plugin.host.unix_time",
            };
            if context.can(&plugin_resource, action).await? {
                host_capabilities.push(*capability);
            }
        }
        let plugin = self.plugin.clone();
        let operation = operation.to_owned();
        let invocation_permit = self
            .invocation_slot
            .clone()
            .acquire_owned()
            .await
            .context("native plugin invocation queue was closed")?;
        if !self.plugin.started.load(Ordering::Acquire) {
            bail!("native plugin is stopped")
        }
        tokio::task::spawn_blocking(move || {
            let _invocation_permit = invocation_permit;
            let mut output = vec![0; MAX_NATIVE_PLUGIN_OPERATION_BYTES];
            let result = plugin.invoke_operation_with_host_capabilities(
                &operation,
                &payload,
                &mut output,
                &decisions,
                &host_capabilities,
            )?;
            if result.status != 0 {
                bail!("native plugin operation returned status {}", result.status)
            }
            serde_json::from_slice(&output[..result.payload_len])
                .context("native plugin returned invalid JSON")
        })
        .await
        .context("native plugin invocation worker failed")?
    }

    async fn invoke(
        &self,
        _operation: &str,
        _input: serde_json::Value,
    ) -> Result<serde_json::Value> {
        bail!("native plugin operation requires the API authorization context")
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
    let v4_symbol = format!("{NATIVE_PLUGIN_OPERATIONS_V4_SYMBOL}\0");
    // V4 is the first contract that receives immutable, centrally pre-authorized resource
    // decisions. A malformed newest table is a hard error rather than a downgrade opportunity.
    // SAFETY: the entrypoint is read only while the verified library remains loaded.
    if let Ok(entry) = unsafe { library.get::<NativePluginOperationsV4Fn>(v4_symbol.as_bytes()) } {
        // SAFETY: trusted plugin promises the V4 table-entry contract.
        let raw = unsafe { entry() };
        // SAFETY: the returned table remains owned by the loaded library during validation.
        return Ok(Some(NativeOperationTable::V4(unsafe {
            validate_native_plugin_operations_v4(raw)
        }?)));
    }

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
            started: std::sync::Arc::new(AtomicBool::new(false)),
            needs_stop: std::sync::Arc::new(AtomicBool::new(false)),
            lifecycle_lock: std::sync::Arc::new(std::sync::Mutex::new(())),
            _library: std::sync::Arc::new(library),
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

    static COUNTED_START_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    unsafe extern "C" fn lifecycle_counted_start() -> i32 {
        COUNTED_START_CALLS.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(20));
        0
    }

    fn call_native_log(message: &[u8]) -> i32 {
        // SAFETY: the callback receives the pointer and exact length of a live slice, and it
        // cannot retain that borrowed pointer after returning.
        unsafe { native_plugin_log_v1(4, message.as_ptr(), message.len()) }
    }

    #[test]
    fn native_log_callback_is_callback_scoped_and_bounded_per_invocation() {
        let message = vec![b'x'; MAX_NATIVE_PLUGIN_LOG_BYTES];
        // Even though the function pointer is static for ABI compatibility, a saved callback
        // cannot be used outside an active native operation callback.
        assert_eq!(call_native_log(&message), -1);

        let scope = NativePluginLogScope::begin();
        for _ in 0..MAX_NATIVE_PLUGIN_LOG_BYTES_PER_INVOCATION / message.len() {
            assert_eq!(call_native_log(&message), 0);
        }
        assert_eq!(call_native_log(&message), -1);
        drop(scope);

        let empty = [];
        let _scope = NativePluginLogScope::begin();
        for _ in 0..MAX_NATIVE_PLUGIN_LOG_MESSAGES_PER_INVOCATION {
            assert_eq!(call_native_log(&empty), 0);
        }
        assert_eq!(call_native_log(&empty), -1);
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

    #[test]
    fn native_lifecycle_serializes_duplicate_starts_and_keeps_failed_stops_retryable() {
        let started = std::sync::Arc::new(AtomicBool::new(false));
        let needs_stop = std::sync::Arc::new(AtomicBool::new(false));
        let lifecycle_lock = std::sync::Arc::new(std::sync::Mutex::new(()));

        assert!(
            transition_native_plugin_lifecycle(
                NativePluginLifecyclePhase::Start,
                Some(lifecycle_failure),
                &started,
                &needs_stop,
                &lifecycle_lock,
            )
            .is_err()
        );
        assert!(!started.load(Ordering::Acquire));
        assert!(needs_stop.load(Ordering::Acquire));
        assert!(
            transition_native_plugin_lifecycle(
                NativePluginLifecyclePhase::Stop,
                Some(lifecycle_failure),
                &started,
                &needs_stop,
                &lifecycle_lock,
            )
            .is_err()
        );
        assert!(needs_stop.load(Ordering::Acquire));
        transition_native_plugin_lifecycle(
            NativePluginLifecyclePhase::Stop,
            Some(lifecycle_success),
            &started,
            &needs_stop,
            &lifecycle_lock,
        )
        .unwrap();
        assert!(!needs_stop.load(Ordering::Acquire));

        COUNTED_START_CALLS.store(0, Ordering::SeqCst);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                let started = std::sync::Arc::clone(&started);
                let needs_stop = std::sync::Arc::clone(&needs_stop);
                let lifecycle_lock = std::sync::Arc::clone(&lifecycle_lock);
                scope.spawn(move || {
                    transition_native_plugin_lifecycle(
                        NativePluginLifecyclePhase::Start,
                        Some(lifecycle_counted_start),
                        &started,
                        &needs_stop,
                        &lifecycle_lock,
                    )
                    .unwrap();
                });
            }
        });
        assert_eq!(COUNTED_START_CALLS.load(Ordering::SeqCst), 1);
        assert!(started.load(Ordering::Acquire));

        assert!(
            transition_native_plugin_lifecycle(
                NativePluginLifecyclePhase::Stop,
                Some(lifecycle_failure),
                &started,
                &needs_stop,
                &lifecycle_lock,
            )
            .is_err()
        );
        assert!(started.load(Ordering::Acquire));
        assert!(needs_stop.load(Ordering::Acquire));

        transition_native_plugin_lifecycle(
            NativePluginLifecyclePhase::Stop,
            Some(lifecycle_success),
            &started,
            &needs_stop,
            &lifecycle_lock,
        )
        .unwrap();
        assert!(!started.load(Ordering::Acquire));
        assert!(!needs_stop.load(Ordering::Acquire));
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

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn native_adapter_binds_requirements_and_passes_only_prepared_v4_decisions() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!("homekhelper-native-v4-{nonce}"));
        fs::create_dir_all(&directory).unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/native_echo_v4.c");
        let library_path = directory.join("plugin.so");
        let include_directory =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../homekhelper-plugin-api/include");
        let output = Command::new("cc")
            .arg("-I")
            .arg(include_directory)
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library_path)
            .arg(&source)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "compile V4 policy fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let library_path = fs::canonicalize(library_path).unwrap();
        let trusted = BTreeMap::from([(
            library_path.clone(),
            format!("{:x}", Sha256::digest(fs::read(&library_path).unwrap())),
        )]);
        let loaded =
            NativePluginLoader::load(&library_path, &TrustedDigestVerifier::new(trusted)).unwrap();
        loaded.init().unwrap();
        loaded.start().unwrap();
        let input = serde_json::json!({"resource":"worker", "target":"private"});
        let adapter = NativePluginAdapter::new(
            std::sync::Arc::new(loaded),
            vec![
                NativePluginOperationContract {
                    operation: PluginOperation {
                        id: "check".into(),
                        title: "Check policy".into(),
                        description: "Return only prepared central policy decisions.".into(),
                        kind: homekhelper_plugin_api::OperationKind::Query,
                        capability: "app.open".into(),
                        input_example: input.clone(),
                    },
                    host_capabilities: vec![],
                    primary_resource: Some(NativePluginResourceBinding {
                        json_pointer: "/resource".into(),
                        resource_prefix: "app:".into(),
                        action: "app.open".into(),
                    }),
                    authorization_requirements: vec![NativePluginResourceBinding {
                        json_pointer: "/target".into(),
                        resource_prefix: "file:/".into(),
                        action: "file.read".into(),
                    }],
                },
                NativePluginOperationContract {
                    operation: PluginOperation {
                        id: "check-log".into(),
                        title: "Check with logging".into(),
                        description: "Receive only the signed logging capability.".into(),
                        kind: homekhelper_plugin_api::OperationKind::Query,
                        capability: "app.open".into(),
                        input_example: input.clone(),
                    },
                    host_capabilities: vec![NativePluginHostCapability::Log],
                    primary_resource: Some(NativePluginResourceBinding {
                        json_pointer: "/resource".into(),
                        resource_prefix: "app:".into(),
                        action: "app.open".into(),
                    }),
                    authorization_requirements: vec![NativePluginResourceBinding {
                        json_pointer: "/target".into(),
                        resource_prefix: "file:/".into(),
                        action: "file.read".into(),
                    }],
                },
            ],
        )
        .unwrap();
        assert_eq!(
            adapter.operation_resource("check", &input).unwrap(),
            "app:worker"
        );
        assert_eq!(
            adapter
                .authorization_requirements("check", &input)
                .await
                .unwrap(),
            vec![InvocationAuthorizationRequest {
                resource: "file:/private".into(),
                action: "file.read".into(),
            }]
        );

        let context = InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            std::sync::Arc::new(DenyUnpreparedAuthorizer),
        )
        .with_authorized_decisions([
            InvocationAuthorizationDecision {
                resource: "app:worker".into(),
                action: "app.open".into(),
                allowed: true,
            },
            InvocationAuthorizationDecision {
                resource: "file:/private".into(),
                action: "file.read".into(),
                allowed: true,
            },
        ])
        .unwrap();
        let response = adapter
            .invoke_with_context("check", input.clone(), context)
            .await
            .unwrap();
        assert_eq!(
            response,
            serde_json::json!({"allowed":true,"missing":false})
        );

        let log_context = InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            std::sync::Arc::new(DenyUnpreparedAuthorizer),
        )
        .with_authorized_decisions([
            InvocationAuthorizationDecision {
                resource: "app:worker".into(),
                action: "app.open".into(),
                allowed: true,
            },
            InvocationAuthorizationDecision {
                resource: "file:/private".into(),
                action: "file.read".into(),
                allowed: true,
            },
        ])
        .unwrap();
        let logged_response = adapter
            .invoke_with_context("check-log", input.clone(), log_context)
            .await
            .unwrap();
        assert_eq!(
            logged_response,
            serde_json::json!({"allowed":true,"missing":false,"logged":false})
        );

        let granted_log_context = InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            std::sync::Arc::new(AllowNativeLogAuthorizer),
        )
        .with_authorized_decisions([
            InvocationAuthorizationDecision {
                resource: "app:worker".into(),
                action: "app.open".into(),
                allowed: true,
            },
            InvocationAuthorizationDecision {
                resource: "file:/private".into(),
                action: "file.read".into(),
                allowed: true,
            },
        ])
        .unwrap();
        let granted_log_response = adapter
            .invoke_with_context("check-log", input.clone(), granted_log_context)
            .await
            .unwrap();
        assert_eq!(
            granted_log_response,
            serde_json::json!({"allowed":true,"missing":false,"logged":true})
        );

        let unavailable_policy_context = InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            std::sync::Arc::new(UnavailableNativeHostAuthorizer),
        )
        .with_authorized_decisions([
            InvocationAuthorizationDecision {
                resource: "app:worker".into(),
                action: "app.open".into(),
                allowed: true,
            },
            InvocationAuthorizationDecision {
                resource: "file:/private".into(),
                action: "file.read".into(),
                allowed: true,
            },
        ])
        .unwrap();
        assert!(
            adapter
                .invoke_with_context("check-log", input.clone(), unavailable_policy_context)
                .await
                .is_err()
        );

        let missing_decision = InvocationContext::new(
            homekhelper_auth::Subject::bootstrap_admin(),
            std::sync::Arc::new(DenyUnpreparedAuthorizer),
        )
        .with_authorized_decisions([InvocationAuthorizationDecision {
            resource: "app:worker".into(),
            action: "app.open".into(),
            allowed: true,
        }])
        .unwrap();
        assert!(
            adapter
                .invoke_with_context("check", input, missing_decision)
                .await
                .is_err()
        );
        adapter.plugin.stop().unwrap();
        drop(adapter);
        fs::remove_dir_all(directory).unwrap();
    }

    struct DenyUnpreparedAuthorizer;

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for DenyUnpreparedAuthorizer {
        async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
            Ok(false)
        }
    }

    struct AllowNativeLogAuthorizer;

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for AllowNativeLogAuthorizer {
        async fn can(&self, resource: &str, action: &str) -> Result<bool> {
            Ok(resource == "plugin:example.native-v4-policy" && action == "plugin.host.log")
        }
    }

    struct UnavailableNativeHostAuthorizer;

    #[async_trait]
    impl homekhelper_plugin_api::InvocationAuthorizer for UnavailableNativeHostAuthorizer {
        async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
            Err(anyhow::anyhow!("central policy is unavailable"))
        }
    }
}
