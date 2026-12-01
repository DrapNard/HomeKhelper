use anyhow::{Context, Result, anyhow};
use async_trait::async_trait;
use homekhelper_auth::Subject;
use homekhelper_events::EventBus;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The version of the stable C ABI used by trusted native plugins.
pub const NATIVE_PLUGIN_ABI_V1: u32 = 1;
/// Version of the optional C host-function table passed to V2 operation callbacks.
pub const NATIVE_PLUGIN_HOST_ABI_V1: u32 = 1;
/// Version of the extended C host-function table passed to V3 operation callbacks.
pub const NATIVE_PLUGIN_HOST_ABI_V2: u32 = 2;
/// Version of the callback-scoped host table carrying pre-authorized resource decisions.
pub const NATIVE_PLUGIN_HOST_ABI_V3: u32 = 3;
/// Version of the operation callback contract that receives a host-function table.
pub const NATIVE_PLUGIN_OPERATIONS_ABI_V2: u32 = 2;
/// Version of the operation callback contract that receives the extended host-function table.
pub const NATIVE_PLUGIN_OPERATIONS_ABI_V3: u32 = 3;
/// Version of the native operation contract that consumes callback-scoped policy decisions.
pub const NATIVE_PLUGIN_OPERATIONS_ABI_V4: u32 = 4;
/// Callback success. `response.status` is separate and carries the operation's plugin-defined
/// result code when this callback status is zero.
pub const NATIVE_PLUGIN_CALLBACK_OK_V1: i32 = 0;
/// Callback failure: the host must discard the response payload and report the invocation failed.
pub const NATIVE_PLUGIN_CALLBACK_ERROR_V1: i32 = -1;
/// Error returned by the Rust ABI adapter when a callback panics with unwinding enabled.
pub const NATIVE_PLUGIN_CALLBACK_PANIC_V1: i32 = -127;
/// Stable generic plugin host-operation API. This is deliberately distinct from package releases,
/// generation format, and the native C ABI: clients can identify host compatibility without
/// guessing from a plugin's semantic package version.
pub const PLUGIN_API_VERSION: u32 = 1;
pub const NATIVE_PLUGIN_DESCRIPTOR_V1_SYMBOL: &str = "homekhelper_plugin_descriptor_v1";
/// Optional symbol exporting the version-one request/response table for a native plugin.
///
/// It is separate from the descriptor symbol so existing lifecycle-only V1 plugins remain
/// compatible. A host must validate this table before calling it.
pub const NATIVE_PLUGIN_OPERATIONS_V1_SYMBOL: &str = "homekhelper_plugin_operations_v1";
/// Optional V2 request/response table. It is preferred over the legacy V1 table when present.
pub const NATIVE_PLUGIN_OPERATIONS_V2_SYMBOL: &str = "homekhelper_plugin_operations_v2";
/// Optional V3 request/response table using the extended versioned host API.
pub const NATIVE_PLUGIN_OPERATIONS_V3_SYMBOL: &str = "homekhelper_plugin_operations_v3";
pub const NATIVE_PLUGIN_OPERATIONS_V4_SYMBOL: &str = "homekhelper_plugin_operations_v4";
const MAX_NATIVE_ABI_STRING_BYTES: usize = 1024;
/// Input and output buffers are deliberately bounded by the host. A native plugin is trusted,
/// but this still prevents a malformed ABI table from asking the daemon to handle unbounded data.
pub const MAX_NATIVE_PLUGIN_OPERATION_BYTES: usize = 1024 * 1024;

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

    /// Borrow UTF-8 text for one ABI call.
    ///
    /// Keep `value` alive and unchanged until the native callback returns. The ABI struct stores
    /// only a pointer and length; it does not extend the borrow or transfer ownership.
    pub fn borrowed_utf8(value: &str) -> Self {
        Self {
            ptr: value.as_ptr(),
            len: value.len(),
        }
    }
}

/// An arbitrary byte slice that may cross the native plugin boundary. Unlike
/// [`NativeAbiString`], it has no UTF-8 requirement and no ownership transfer.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativeAbiBytes {
    pub ptr: *const u8,
    pub len: usize,
}

impl NativeAbiBytes {
    pub const fn empty() -> Self {
        Self {
            ptr: std::ptr::null(),
            len: 0,
        }
    }

    /// Borrow arbitrary bytes for one ABI call.
    ///
    /// Keep `value` alive and unchanged until the native callback returns. The ABI struct stores
    /// only a pointer and length; it does not extend the borrow or transfer ownership.
    pub fn from_slice(value: &[u8]) -> Self {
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

/// Request owned by the host for a single native-plugin operation. The plugin must not retain
/// either pointer after its callback returns.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginRequestV1 {
    pub struct_size: u32,
    pub operation: NativeAbiString,
    pub payload: NativeAbiBytes,
}

impl NativePluginRequestV1 {
    /// Construct a request borrowing one operation name and payload.
    ///
    /// The referenced text and bytes must stay alive and unchanged until the native callback
    /// returns. This helper does not transfer ownership across the C ABI.
    pub fn new(operation: &str, payload: &[u8]) -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>() as u32,
            operation: NativeAbiString::borrowed_utf8(operation),
            payload: NativeAbiBytes::from_slice(payload),
        }
    }
}

/// Response metadata written by the plugin. Response bytes themselves are written into the
/// caller-provided output buffer passed to [`NativePluginOperationV1Fn`]. This means neither side
/// transfers allocation ownership or crosses a Rust allocator boundary.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginResponseV1 {
    pub struct_size: u32,
    pub status: i32,
    pub payload_len: usize,
}

impl NativePluginResponseV1 {
    /// Initialize an empty host response for a native callback to fill.
    pub const fn new() -> Self {
        Self {
            struct_size: std::mem::size_of::<Self>() as u32,
            status: 0,
            payload_len: 0,
        }
    }
}

impl Default for NativePluginResponseV1 {
    fn default() -> Self {
        Self::new()
    }
}

/// Invoke one operation. Return zero for a valid response; use `response.status` for a
/// plugin-defined result. A nonzero return means the response is invalid and must be discarded.
pub type NativePluginOperationV1Fn = unsafe extern "C" fn(
    request: *const NativePluginRequestV1,
    response: *mut NativePluginResponseV1,
    output: *mut u8,
    output_capacity: usize,
) -> i32;

/// Optional V1 operation table for a native plugin. It is intentionally an independently
/// versioned capability table rather than an extension of the frozen descriptor layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginOperationsV1 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub invoke: Option<NativePluginOperationV1Fn>,
}

pub type NativePluginOperationsV1Fn = unsafe extern "C" fn() -> *const NativePluginOperationsV1;

/// Host logging callback. `message` is borrowed for this call only, must be UTF-8, and is limited
/// by the host. The callback returns zero on acceptance and nonzero on invalid input.
pub type NativePluginHostLogV1Fn =
    unsafe extern "C" fn(level: u32, message: *const u8, message_len: usize) -> i32;

/// Versioned C function table supplied by HomeKhelper to V2 native operation callbacks.
///
/// This table intentionally contains only a narrow logging capability. New host capabilities
/// require a new table version or a separately versioned extension table; fields must not be
/// appended to this frozen layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginHostFunctionsV1 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub log: Option<NativePluginHostLogV1Fn>,
}

/// Stable capabilities exposed by [`NativePluginHostFunctionsV2`].
pub const NATIVE_PLUGIN_HOST_CAPABILITY_LOG: u64 = 1 << 0;
pub const NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME: u64 = 1 << 1;
pub const NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS: u64 = 1 << 2;
pub const NATIVE_PLUGIN_HOST_CAPABILITY_MASK_V3: u64 = NATIVE_PLUGIN_HOST_CAPABILITY_LOG
    | NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME
    | NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS;
pub const NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1: u32 = 1;

/// Host Unix-time callback. On success, writes milliseconds since the Unix epoch to `output`.
pub type NativePluginHostUnixTimeV2Fn = unsafe extern "C" fn(output: *mut u64) -> i32;

/// Extended host-function table. This is a new type and version: the frozen V1 table is never
/// extended in place, so already-built V2 plugins retain their exact layout.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginHostFunctionsV2 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub capabilities: u64,
    pub log: Option<NativePluginHostLogV1Fn>,
    pub unix_time_ms: Option<NativePluginHostUnixTimeV2Fn>,
}

/// Ergonomic view of the immutable V3 policy table. It is callback scoped; a plugin cannot ask
/// HomeKhelper to perform a new check here, and an absent entry always returns `false`.
pub struct NativePluginHostApiV3<'a> {
    table: NativePluginHostFunctionsV3,
    decisions: Vec<InvocationAuthorizationDecision>,
    _callback: std::marker::PhantomData<&'a NativePluginHostFunctionsV3>,
}

impl<'a> NativePluginHostApiV3<'a> {
    /// Validate and wrap the host table for one synchronous native callback.
    ///
    /// # Safety
    /// `host` and all nested authorization pointers must remain readable until this function
    /// returns. The callback table and referenced bytes must not be concurrently mutated.
    pub unsafe fn from_abi(host: &'a NativePluginHostFunctionsV3) -> Result<Self> {
        // SAFETY: guaranteed by the caller; validation checks table versions, sizes and contents.
        let table = unsafe { validate_native_plugin_host_functions_v3(host) }?;
        // SAFETY: the same callback-scoped contract applies to this nested table.
        let decisions =
            unsafe { validate_native_plugin_authorization_table_v1(table.authorization) }?;
        Ok(Self {
            table,
            decisions,
            _callback: std::marker::PhantomData,
        })
    }

    pub fn can(&self, resource: &str, action: &str) -> bool {
        self.decisions.iter().any(|decision| {
            decision.resource == resource && decision.action == action && decision.allowed
        })
    }

    pub const fn supports_log(&self) -> bool {
        self.table.capabilities & NATIVE_PLUGIN_HOST_CAPABILITY_LOG != 0
    }

    pub const fn supports_unix_time(&self) -> bool {
        self.table.capabilities & NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME != 0
    }

    pub fn log(&self, level: NativePluginLogLevel, message: &str) -> Result<()> {
        if message.len() > 4096 {
            return Err(anyhow!("native plugin log message exceeds 4096 bytes"));
        }
        let callback = self
            .table
            .log
            .ok_or_else(|| anyhow!("HomeKhelper host does not provide logging"))?;
        // SAFETY: message remains borrowed until the validated host callback returns.
        let status = unsafe { callback(level.abi_value(), message.as_ptr(), message.len()) };
        if status != 0 {
            return Err(anyhow!(
                "HomeKhelper rejected the native plugin log message"
            ));
        }
        Ok(())
    }

    pub fn unix_time_ms(&self) -> Result<u64> {
        let callback = self
            .table
            .unix_time_ms
            .ok_or_else(|| anyhow!("HomeKhelper host does not provide Unix time"))?;
        let mut value = 0_u64;
        // SAFETY: value is writable for the duration of this synchronous callback.
        let status = unsafe { callback(&mut value) };
        if status != 0 {
            return Err(anyhow!("HomeKhelper Unix-time callback failed"));
        }
        Ok(value)
    }
}

/// Invoke one V2 operation. `host` points to a host-owned function table and all other pointer
/// lifetimes follow the V1 request/response contract.
pub type NativePluginOperationV2Fn = unsafe extern "C" fn(
    host: *const NativePluginHostFunctionsV1,
    request: *const NativePluginRequestV1,
    response: *mut NativePluginResponseV1,
    output: *mut u8,
    output_capacity: usize,
) -> i32;

/// Optional V2 operation table for plugins that consume the versioned host-function table.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginOperationsV2 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub invoke: Option<NativePluginOperationV2Fn>,
}

pub type NativePluginOperationsV2Fn = unsafe extern "C" fn() -> *const NativePluginOperationsV2;

/// V3 operation callback consumes the V2 host table and the unchanged V1 request/response data.
pub type NativePluginOperationV3Fn = unsafe extern "C" fn(
    host: *const NativePluginHostFunctionsV2,
    request: *const NativePluginRequestV1,
    response: *mut NativePluginResponseV1,
    output: *mut u8,
    output_capacity: usize,
) -> i32;

/// Optional V3 operation table for plugins that consume the extended host-function table.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginOperationsV3 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub invoke: Option<NativePluginOperationV3Fn>,
}

pub type NativePluginOperationsV3Fn = unsafe extern "C" fn() -> *const NativePluginOperationsV3;

/// One central-authorizer decision exposed to native code for a single operation callback.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginAuthorizationDecisionV1 {
    pub resource: NativeAbiString,
    pub action: NativeAbiString,
    /// Exactly zero or one. Values outside that range invalidate the complete table.
    pub allowed: u32,
}

/// Immutable authorization results checked by the API before invoking a native plugin.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginAuthorizationTableV1 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub decision_count: u32,
    pub decisions: *const NativePluginAuthorizationDecisionV1,
}

/// V3 callback-scoped host table. The authorization pointer is valid only until the operation
/// callback returns and contains only decisions evaluated by HomeKhelper's central policy engine.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginHostFunctionsV3 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub capabilities: u64,
    pub log: Option<NativePluginHostLogV1Fn>,
    pub unix_time_ms: Option<NativePluginHostUnixTimeV2Fn>,
    pub authorization: *const NativePluginAuthorizationTableV1,
}

pub type NativePluginOperationV4Fn = unsafe extern "C" fn(
    host: *const NativePluginHostFunctionsV3,
    request: *const NativePluginRequestV1,
    response: *mut NativePluginResponseV1,
    output: *mut u8,
    output_capacity: usize,
) -> i32;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativePluginOperationsV4 {
    pub abi_version: u32,
    pub struct_size: u32,
    pub invoke: Option<NativePluginOperationV4Fn>,
}

pub type NativePluginOperationsV4Fn = unsafe extern "C" fn() -> *const NativePluginOperationsV4;

#[derive(Clone, Copy)]
pub struct ValidatedNativePluginOperationsV4 {
    pub invoke: NativePluginOperationV4Fn,
}

/// Validate a V4 operation table before any operation callback is invoked.
///
/// # Safety
/// `operations` must point to a readable table owned by a loaded, trusted plugin library.
pub unsafe fn validate_native_plugin_operations_v4(
    operations: *const NativePluginOperationsV4,
) -> Result<ValidatedNativePluginOperationsV4> {
    if operations.is_null() {
        return Err(anyhow!("native plugin returned a null V4 operation table"));
    }
    // SAFETY: required by the caller; the pointer is checked for null above.
    let operations = unsafe { &*operations };
    if operations.abi_version != NATIVE_PLUGIN_OPERATIONS_ABI_V4
        || operations.struct_size != std::mem::size_of::<NativePluginOperationsV4>() as u32
    {
        return Err(anyhow!("native plugin V4 operation table is incompatible"));
    }
    let invoke = operations
        .invoke
        .ok_or_else(|| anyhow!("native plugin V4 operation table has no invoke callback"))?;
    Ok(ValidatedNativePluginOperationsV4 { invoke })
}

/// Validate the callback-scoped immutable authorization table supplied to V4 plugins.
///
/// # Safety
/// The table and each referenced byte range must remain readable for this callback.
pub unsafe fn validate_native_plugin_authorization_table_v1(
    table: *const NativePluginAuthorizationTableV1,
) -> Result<Vec<InvocationAuthorizationDecision>> {
    if table.is_null() {
        return Err(anyhow!("native plugin authorization table is null"));
    }
    // SAFETY: required by the caller; the pointer is checked for null above.
    let table = unsafe { &*table };
    if table.abi_version != NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1
        || table.struct_size != std::mem::size_of::<NativePluginAuthorizationTableV1>() as u32
        || table.decision_count as usize > MAX_INVOCATION_AUTHORIZATION_DECISIONS
        || (table.decision_count != 0 && table.decisions.is_null())
    {
        return Err(anyhow!("native plugin authorization table is incompatible"));
    }
    // SAFETY: the caller promises a readable array of `decision_count` entries.
    let entries = if table.decision_count == 0 {
        &[]
    } else {
        // SAFETY: the caller promises a readable array of `decision_count` entries.
        unsafe { std::slice::from_raw_parts(table.decisions, table.decision_count as usize) }
    };
    let mut decisions = Vec::with_capacity(entries.len());
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        if entry.allowed > 1 {
            return Err(anyhow!("native plugin authorization result is invalid"));
        }
        // SAFETY: this table came from a trusted native callback, and its ABI contract requires
        // each non-null bounded string pointer to remain readable for the callback's lifetime.
        let resource = unsafe {
            read_bounded_abi_utf8(entry.resource, MAX_INVOCATION_AUTHORIZATION_RESOURCE_BYTES)
        }?;
        // SAFETY: the table contract gives the action string the same callback-scoped lifetime.
        let action = unsafe {
            read_bounded_abi_utf8(entry.action, MAX_INVOCATION_AUTHORIZATION_ACTION_BYTES)
        }?;
        let request = InvocationAuthorizationRequest { resource, action };
        request.validate()?;
        if !seen.insert((request.resource.clone(), request.action.clone())) {
            return Err(anyhow!(
                "native plugin authorization table has duplicate decisions"
            ));
        }
        decisions.push(InvocationAuthorizationDecision {
            resource: request.resource,
            action: request.action,
            allowed: entry.allowed == 1,
        });
    }
    Ok(decisions)
}

/// Validate a V3 host table and its immutable authorization data.
///
/// # Safety
/// `host`, its authorization table, and all nested byte ranges must be readable for this callback.
pub unsafe fn validate_native_plugin_host_functions_v3(
    host: *const NativePluginHostFunctionsV3,
) -> Result<NativePluginHostFunctionsV3> {
    if host.is_null() {
        return Err(anyhow!("HomeKhelper supplied a null V3 host table"));
    }
    // SAFETY: required by the caller; the pointer is checked for null above.
    let host = unsafe { *host };
    if host.abi_version != NATIVE_PLUGIN_HOST_ABI_V3
        || host.struct_size != std::mem::size_of::<NativePluginHostFunctionsV3>() as u32
        || host.capabilities & !NATIVE_PLUGIN_HOST_CAPABILITY_MASK_V3 != 0
        || host.capabilities & NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS == 0
        || (host.capabilities & NATIVE_PLUGIN_HOST_CAPABILITY_LOG != 0) != host.log.is_some()
        || (host.capabilities & NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME != 0)
            != host.unix_time_ms.is_some()
    {
        return Err(anyhow!("HomeKhelper V3 host table is incompatible"));
    }
    // SAFETY: required by the function contract; this validates all borrowed table ranges.
    unsafe { validate_native_plugin_authorization_table_v1(host.authorization)? };
    Ok(host)
}

unsafe fn read_bounded_abi_utf8(value: NativeAbiString, maximum: usize) -> Result<String> {
    if value.len == 0 || value.len > maximum || value.ptr.is_null() {
        return Err(anyhow!("native plugin authorization field is invalid"));
    }
    // SAFETY: required by the parent ABI contract; the length is bounded and pointer non-null.
    let bytes = unsafe { std::slice::from_raw_parts(value.ptr, value.len) };
    Ok(std::str::from_utf8(bytes)?.to_owned())
}

#[derive(Clone, Copy)]
pub struct ValidatedNativePluginOperationsV3 {
    pub invoke: NativePluginOperationV3Fn,
}

/// Validate an operation V3 table before any operation callback is invoked.
///
/// # Safety
///
/// `operations` must point to a readable table owned by a loaded, trusted plugin library.
pub unsafe fn validate_native_plugin_operations_v3(
    operations: *const NativePluginOperationsV3,
) -> Result<ValidatedNativePluginOperationsV3> {
    if operations.is_null() {
        return Err(anyhow!("native plugin returned a null V3 operation table"));
    }
    // SAFETY: required by the caller; the pointer is checked for null above.
    let operations = unsafe { &*operations };
    if operations.abi_version != NATIVE_PLUGIN_OPERATIONS_ABI_V3 {
        return Err(anyhow!(
            "native plugin operations ABI {} is incompatible with host ABI {}",
            operations.abi_version,
            NATIVE_PLUGIN_OPERATIONS_ABI_V3
        ));
    }
    if operations.struct_size != std::mem::size_of::<NativePluginOperationsV3>() as u32 {
        return Err(anyhow!(
            "native plugin V3 operation table has an incompatible size"
        ));
    }
    let invoke = operations
        .invoke
        .ok_or_else(|| anyhow!("native plugin V3 operation table has no invoke callback"))?;
    Ok(ValidatedNativePluginOperationsV3 { invoke })
}

/// Validate a V2 host-function table supplied to an operation V3 callback.
///
/// # Safety
///
/// `host` must point to a readable table that remains valid for the duration of the callback.
pub unsafe fn validate_native_plugin_host_functions_v2(
    host: *const NativePluginHostFunctionsV2,
) -> Result<NativePluginHostFunctionsV2> {
    if host.is_null() {
        return Err(anyhow!(
            "HomeKhelper supplied a null V2 host function table"
        ));
    }
    // SAFETY: required by the caller; the pointer is checked for null above.
    let host = unsafe { *host };
    if host.abi_version != NATIVE_PLUGIN_HOST_ABI_V2 {
        return Err(anyhow!(
            "HomeKhelper host ABI {} is incompatible with plugin ABI {}",
            host.abi_version,
            NATIVE_PLUGIN_HOST_ABI_V2
        ));
    }
    if host.struct_size != std::mem::size_of::<NativePluginHostFunctionsV2>() as u32 {
        return Err(anyhow!(
            "HomeKhelper V2 host function table has an incompatible size"
        ));
    }
    if host.capabilities & NATIVE_PLUGIN_HOST_CAPABILITY_LOG == 0 || host.log.is_none() {
        return Err(anyhow!(
            "HomeKhelper V2 host table is missing its log capability"
        ));
    }
    if (host.capabilities & NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME != 0)
        != host.unix_time_ms.is_some()
    {
        return Err(anyhow!(
            "HomeKhelper V2 host time capability is inconsistent"
        ));
    }
    if host.capabilities
        & !(NATIVE_PLUGIN_HOST_CAPABILITY_LOG | NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME)
        != 0
    {
        return Err(anyhow!(
            "HomeKhelper V2 host table has unknown capability bits"
        ));
    }
    Ok(host)
}

/// Host log levels available to Rust V2 native plugins. This Rust enum is never part of the C ABI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativePluginLogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

impl NativePluginLogLevel {
    const fn abi_value(self) -> u32 {
        match self {
            Self::Error => 1,
            Self::Warn => 2,
            Self::Info => 3,
            Self::Debug => 4,
        }
    }
}

/// Ergonomic, callback-scoped view of the C host-function table.
///
/// The lifetime is tied to the operation callback. Keep this value inside the callback and never
/// use unsafe code to extend that lifetime; retaining the raw function pointer after the callback
/// returns is outside the ABI contract.
#[derive(Clone, Copy)]
pub struct NativePluginHostApi<'a> {
    log: NativePluginHostLogV1Fn,
    _callback: std::marker::PhantomData<&'a NativePluginHostFunctionsV1>,
}

impl<'a> NativePluginHostApi<'a> {
    /// Validate and wrap the host table for one callback.
    ///
    /// # Safety
    ///
    /// `host` must point to a readable table that remains valid until this callback returns. Its
    /// `log` callback must obey the C contract and must not unwind across the ABI boundary.
    pub unsafe fn from_abi(host: &'a NativePluginHostFunctionsV1) -> Result<Self> {
        // SAFETY: the caller guarantees that `host` is readable and callback-scoped.
        let validated = unsafe { validate_native_plugin_host_functions_v1(host) }?;
        let log = validated
            .log
            .ok_or_else(|| anyhow!("HomeKhelper host function table has no log callback"))?;
        Ok(Self {
            log,
            _callback: std::marker::PhantomData,
        })
    }

    /// Write a bounded UTF-8 message through HomeKhelper's host logging callback.
    pub fn log(&self, level: NativePluginLogLevel, message: &str) -> Result<()> {
        if message.len() > 4096 {
            return Err(anyhow!("native plugin log message exceeds 4096 bytes"));
        }
        // SAFETY: `message` remains borrowed until the synchronous callback returns. The host
        // table was validated when this wrapper was constructed.
        let status = unsafe { (self.log)(level.abi_value(), message.as_ptr(), message.len()) };
        if status != 0 {
            return Err(anyhow!(
                "HomeKhelper rejected the native plugin log message"
            ));
        }
        Ok(())
    }
}

/// Ergonomic, callback-scoped view of the extended V2 C host table.
#[derive(Clone, Copy)]
pub struct NativePluginHostApiV2<'a> {
    table: NativePluginHostFunctionsV2,
    _callback: std::marker::PhantomData<&'a NativePluginHostFunctionsV2>,
}

impl<'a> NativePluginHostApiV2<'a> {
    /// Validate and wrap the host table for one callback.
    ///
    /// # Safety
    ///
    /// `host` must point to a readable table whose function pointers remain valid until the
    /// callback returns. The callbacks must not unwind across the C ABI boundary.
    pub unsafe fn from_abi(host: &'a NativePluginHostFunctionsV2) -> Result<Self> {
        // SAFETY: the caller guarantees that `host` is readable and callback-scoped.
        let table = unsafe { validate_native_plugin_host_functions_v2(host) }?;
        Ok(Self {
            table,
            _callback: std::marker::PhantomData,
        })
    }

    pub const fn supports_log(&self) -> bool {
        self.table.capabilities & NATIVE_PLUGIN_HOST_CAPABILITY_LOG != 0
    }

    pub const fn supports_unix_time(&self) -> bool {
        self.table.capabilities & NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME != 0
    }

    pub fn log(&self, level: NativePluginLogLevel, message: &str) -> Result<()> {
        if message.len() > 4096 {
            return Err(anyhow!("native plugin log message exceeds 4096 bytes"));
        }
        let log = self
            .table
            .log
            .ok_or_else(|| anyhow!("HomeKhelper host does not provide logging"))?;
        // SAFETY: `message` remains borrowed until the synchronous, validated callback returns.
        let status = unsafe { log(level.abi_value(), message.as_ptr(), message.len()) };
        if status != 0 {
            return Err(anyhow!(
                "HomeKhelper rejected the native plugin log message"
            ));
        }
        Ok(())
    }

    pub fn unix_time_ms(&self) -> Result<u64> {
        let callback = self
            .table
            .unix_time_ms
            .ok_or_else(|| anyhow!("HomeKhelper host does not provide Unix time"))?;
        let mut value = 0_u64;
        // SAFETY: `value` is writable for the duration of this synchronous callback.
        let status = unsafe { callback(&mut value) };
        if status != 0 {
            return Err(anyhow!("HomeKhelper Unix-time callback failed"));
        }
        Ok(value)
    }
}

/// Safe Rust implementation surface for a native plugin using the V2 host-function table.
pub trait RustNativePluginV2: 'static {
    const ID: &'static str;
    const NAME: &'static str;
    const VERSION: &'static str;

    fn init() -> i32 {
        0
    }

    fn start() -> i32 {
        0
    }

    fn stop() -> i32 {
        0
    }

    fn invoke(
        host: &NativePluginHostApi<'_>,
        operation: &str,
        payload: &[u8],
        output: &mut [u8],
    ) -> NativePluginOutputV1;
}

/// Safe Rust implementation surface using the extended V2 host-function table.
pub trait RustNativePluginV3: 'static {
    const ID: &'static str;
    const NAME: &'static str;
    const VERSION: &'static str;

    fn init() -> i32 {
        0
    }

    fn start() -> i32 {
        0
    }

    fn stop() -> i32 {
        0
    }

    fn invoke(
        host: &NativePluginHostApiV2<'_>,
        operation: &str,
        payload: &[u8],
        output: &mut [u8],
    ) -> NativePluginOutputV1;
}

/// Safe Rust implementation surface for native ABI v4 plugins using callback-scoped ACL results.
///
/// The host precomputes each authorization decision through HomeKhelper's central authorizer and
/// supplies an immutable table for this one operation. `NativePluginHostApiV3::can` only queries
/// those results; it cannot request another decision or authorize later work.
pub trait RustNativePluginV4: 'static {
    const ID: &'static str;
    const NAME: &'static str;
    const VERSION: &'static str;

    fn init() -> i32 {
        0
    }

    fn start() -> i32 {
        0
    }

    fn stop() -> i32 {
        0
    }

    fn invoke(
        host: &NativePluginHostApiV3<'_>,
        operation: &str,
        payload: &[u8],
        output: &mut [u8],
    ) -> NativePluginOutputV1;
}

/// Export a native V2 plugin with a safe Rust implementation and C-compatible tables.
///
/// Invoke this macro once at the library root. The type must implement [`RustNativePluginV2`].
/// The generated adapter validates sizes, pointers, host-table version, and buffer limits before
/// entering the implementation. It also catches unwinding panics. As with every native plugin,
/// pointer readability and plugin trust remain the host's responsibility; this is not a sandbox.
#[macro_export]
macro_rules! export_native_plugin_v2 {
    ($plugin:ty) => {
        struct __HomekhelperNativeDescriptorV2Sync($crate::NativePluginDescriptorV1);

        // SAFETY: the descriptor is immutable and points only to static plugin metadata and
        // function pointers; the export does not expose mutable access.
        unsafe impl ::std::marker::Sync for __HomekhelperNativeDescriptorV2Sync {}

        static HOMEKHELPER_NATIVE_DESCRIPTOR_V2: __HomekhelperNativeDescriptorV2Sync =
            __HomekhelperNativeDescriptorV2Sync($crate::NativePluginDescriptorV1 {
                abi_version: $crate::NATIVE_PLUGIN_ABI_V1,
                struct_size: ::std::mem::size_of::<$crate::NativePluginDescriptorV1>() as u32,
                id: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV2>::ID,
                ),
                name: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV2>::NAME,
                ),
                version: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV2>::VERSION,
                ),
                lifecycle: $crate::NativePluginLifecycleV1 {
                    init: Some(__homekhelper_native_init_v2),
                    start: Some(__homekhelper_native_start_v2),
                    stop: Some(__homekhelper_native_stop_v2),
                },
            });

        static HOMEKHELPER_NATIVE_OPERATIONS_V2: $crate::NativePluginOperationsV2 =
            $crate::NativePluginOperationsV2 {
                abi_version: $crate::NATIVE_PLUGIN_OPERATIONS_ABI_V2,
                struct_size: ::std::mem::size_of::<$crate::NativePluginOperationsV2>() as u32,
                invoke: Some(__homekhelper_native_invoke_v2),
            };

        unsafe extern "C" fn __homekhelper_native_init_v2() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV2>::init())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }

        unsafe extern "C" fn __homekhelper_native_start_v2() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV2>::start())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }

        unsafe extern "C" fn __homekhelper_native_stop_v2() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV2>::stop())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }

        unsafe extern "C" fn __homekhelper_native_invoke_v2(
            host: *const $crate::NativePluginHostFunctionsV1,
            request: *const $crate::NativePluginRequestV1,
            response: *mut $crate::NativePluginResponseV1,
            output: *mut u8,
            output_capacity: usize,
        ) -> i32 {
            if host.is_null()
                || request.is_null()
                || response.is_null()
                || output_capacity > $crate::MAX_NATIVE_PLUGIN_OPERATION_BYTES
            {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            // SAFETY: the V2 host contract guarantees that all non-null tables and buffers remain
            // valid during this callback. Each structure size and pointer/length pair is checked
            // before dereferencing payloads or entering user code.
            let host_table = unsafe { &*host };
            let Ok(host_api) = (unsafe { $crate::NativePluginHostApi::from_abi(host_table) })
            else {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            };
            let request = unsafe { &*request };
            let response = unsafe { &mut *response };
            if request.struct_size != ::std::mem::size_of::<$crate::NativePluginRequestV1>() as u32
                || response.struct_size
                    != ::std::mem::size_of::<$crate::NativePluginResponseV1>() as u32
                || request.operation.ptr.is_null()
                || request.operation.len == 0
                || request.operation.len > 1024
                || request.payload.len > $crate::MAX_NATIVE_PLUGIN_OPERATION_BYTES
                || (request.payload.len != 0 && request.payload.ptr.is_null())
                || (output_capacity != 0 && output.is_null())
            {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            let operation_bytes = unsafe {
                ::std::slice::from_raw_parts(request.operation.ptr, request.operation.len)
            };
            let Ok(operation) = ::std::str::from_utf8(operation_bytes) else {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            };
            if !operation.is_ascii() {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            let payload: &[u8] = if request.payload.len == 0 {
                &[]
            } else {
                unsafe { ::std::slice::from_raw_parts(request.payload.ptr, request.payload.len) }
            };
            let output: &mut [u8] = if output_capacity == 0 {
                &mut []
            } else {
                unsafe { ::std::slice::from_raw_parts_mut(output, output_capacity) }
            };
            let Ok(result) = ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(|| {
                <$plugin as $crate::RustNativePluginV2>::invoke(
                    &host_api, operation, payload, output,
                )
            })) else {
                return $crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1;
            };
            if result.payload_len > output_capacity {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            response.status = result.status;
            response.payload_len = result.payload_len;
            0
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn homekhelper_plugin_descriptor_v1()
        -> *const $crate::NativePluginDescriptorV1 {
            &HOMEKHELPER_NATIVE_DESCRIPTOR_V2.0
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn homekhelper_plugin_operations_v2()
        -> *const $crate::NativePluginOperationsV2 {
            &HOMEKHELPER_NATIVE_OPERATIONS_V2
        }
    };
}

/// Export a native plugin using the extended, versioned host table.
#[macro_export]
macro_rules! export_native_plugin_v3 {
    ($plugin:ty) => {
        struct __HomekhelperNativeDescriptorV3Sync($crate::NativePluginDescriptorV1);
        // SAFETY: immutable static plugin metadata and function pointers only.
        unsafe impl ::std::marker::Sync for __HomekhelperNativeDescriptorV3Sync {}
        static HOMEKHELPER_NATIVE_DESCRIPTOR_V3: __HomekhelperNativeDescriptorV3Sync =
            __HomekhelperNativeDescriptorV3Sync($crate::NativePluginDescriptorV1 {
                abi_version: $crate::NATIVE_PLUGIN_ABI_V1,
                struct_size: ::std::mem::size_of::<$crate::NativePluginDescriptorV1>() as u32,
                id: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV3>::ID,
                ),
                name: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV3>::NAME,
                ),
                version: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV3>::VERSION,
                ),
                lifecycle: $crate::NativePluginLifecycleV1 {
                    init: Some(__homekhelper_native_init_v3),
                    start: Some(__homekhelper_native_start_v3),
                    stop: Some(__homekhelper_native_stop_v3),
                },
            });

        static HOMEKHELPER_NATIVE_OPERATIONS_V3: $crate::NativePluginOperationsV3 =
            $crate::NativePluginOperationsV3 {
                abi_version: $crate::NATIVE_PLUGIN_OPERATIONS_ABI_V3,
                struct_size: ::std::mem::size_of::<$crate::NativePluginOperationsV3>() as u32,
                invoke: Some(__homekhelper_native_invoke_v3),
            };

        unsafe extern "C" fn __homekhelper_native_init_v3() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV3>::init())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }
        unsafe extern "C" fn __homekhelper_native_start_v3() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV3>::start())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }
        unsafe extern "C" fn __homekhelper_native_stop_v3() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV3>::stop())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }
        unsafe extern "C" fn __homekhelper_native_invoke_v3(
            host: *const $crate::NativePluginHostFunctionsV2,
            request: *const $crate::NativePluginRequestV1,
            response: *mut $crate::NativePluginResponseV1,
            output: *mut u8,
            output_capacity: usize,
        ) -> i32 {
            if host.is_null()
                || request.is_null()
                || response.is_null()
                || output_capacity > $crate::MAX_NATIVE_PLUGIN_OPERATION_BYTES
            {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            // SAFETY: the trusted host keeps the request, response, table and output alive for
            // this synchronous call. Validate each ABI table and all ranges before constructing
            // Rust slices or entering plugin code.
            let Ok(host_api) = (unsafe { $crate::NativePluginHostApiV2::from_abi(&*host) }) else {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            };
            let request = unsafe { &*request };
            let response = unsafe { &mut *response };
            if request.struct_size != ::std::mem::size_of::<$crate::NativePluginRequestV1>() as u32
                || response.struct_size
                    != ::std::mem::size_of::<$crate::NativePluginResponseV1>() as u32
                || request.operation.ptr.is_null()
                || request.operation.len == 0
                || request.operation.len > 1024
                || request.payload.len > $crate::MAX_NATIVE_PLUGIN_OPERATION_BYTES
                || (request.payload.len != 0 && request.payload.ptr.is_null())
                || (output_capacity != 0 && output.is_null())
            {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            let operation_bytes = unsafe {
                ::std::slice::from_raw_parts(request.operation.ptr, request.operation.len)
            };
            let Ok(operation) = ::std::str::from_utf8(operation_bytes) else {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            };
            if !operation.is_ascii() {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            let payload: &[u8] = if request.payload.len == 0 {
                &[]
            } else {
                unsafe { ::std::slice::from_raw_parts(request.payload.ptr, request.payload.len) }
            };
            let output: &mut [u8] = if output_capacity == 0 {
                &mut []
            } else {
                unsafe { ::std::slice::from_raw_parts_mut(output, output_capacity) }
            };
            let Ok(result) = ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(|| {
                <$plugin as $crate::RustNativePluginV3>::invoke(
                    &host_api, operation, payload, output,
                )
            })) else {
                return $crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1;
            };
            if result.payload_len > output_capacity {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            response.status = result.status;
            response.payload_len = result.payload_len;
            0
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn homekhelper_plugin_descriptor_v1()
        -> *const $crate::NativePluginDescriptorV1 {
            &HOMEKHELPER_NATIVE_DESCRIPTOR_V3.0
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn homekhelper_plugin_operations_v3()
        -> *const $crate::NativePluginOperationsV3 {
            &HOMEKHELPER_NATIVE_OPERATIONS_V3
        }
    };
}

/// Export a native V4 plugin through the safe Rust host adapter.
///
/// The callback receives only the immutable, callback-scoped authorization decisions already
/// evaluated by HomeKhelper. ABI structures remain C-compatible and no Rust allocation crosses
/// the boundary. Native plugins remain trusted, unsandboxed code.
#[macro_export]
macro_rules! export_native_plugin_v4 {
    ($plugin:ty) => {
        struct __HomekhelperNativeDescriptorV4Sync($crate::NativePluginDescriptorV1);
        // SAFETY: the descriptor is immutable static metadata and function pointers only.
        unsafe impl ::std::marker::Sync for __HomekhelperNativeDescriptorV4Sync {}
        static HOMEKHELPER_NATIVE_DESCRIPTOR_V4: __HomekhelperNativeDescriptorV4Sync =
            __HomekhelperNativeDescriptorV4Sync($crate::NativePluginDescriptorV1 {
                abi_version: $crate::NATIVE_PLUGIN_ABI_V1,
                struct_size: ::std::mem::size_of::<$crate::NativePluginDescriptorV1>() as u32,
                id: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV4>::ID,
                ),
                name: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV4>::NAME,
                ),
                version: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV4>::VERSION,
                ),
                lifecycle: $crate::NativePluginLifecycleV1 {
                    init: Some(__homekhelper_native_init_v4),
                    start: Some(__homekhelper_native_start_v4),
                    stop: Some(__homekhelper_native_stop_v4),
                },
            });

        static HOMEKHELPER_NATIVE_OPERATIONS_V4: $crate::NativePluginOperationsV4 =
            $crate::NativePluginOperationsV4 {
                abi_version: $crate::NATIVE_PLUGIN_OPERATIONS_ABI_V4,
                struct_size: ::std::mem::size_of::<$crate::NativePluginOperationsV4>() as u32,
                invoke: Some(__homekhelper_native_invoke_v4),
            };

        unsafe extern "C" fn __homekhelper_native_init_v4() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV4>::init())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }

        unsafe extern "C" fn __homekhelper_native_start_v4() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV4>::start())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }

        unsafe extern "C" fn __homekhelper_native_stop_v4() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV4>::stop())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }

        unsafe extern "C" fn __homekhelper_native_invoke_v4(
            host: *const $crate::NativePluginHostFunctionsV3,
            request: *const $crate::NativePluginRequestV1,
            response: *mut $crate::NativePluginResponseV1,
            output: *mut u8,
            output_capacity: usize,
        ) -> i32 {
            if host.is_null()
                || request.is_null()
                || response.is_null()
                || output_capacity > $crate::MAX_NATIVE_PLUGIN_OPERATION_BYTES
            {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            // SAFETY: the trusted host keeps the callback-scoped policy table, request, response,
            // and output readable/writable until this synchronous call returns. The wrapper
            // validates ABI versions, table sizes, decision strings, and all request bounds.
            let Ok(host_api) = (unsafe { $crate::NativePluginHostApiV3::from_abi(&*host) }) else {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            };
            let request = unsafe { &*request };
            let response = unsafe { &mut *response };
            if request.struct_size != ::std::mem::size_of::<$crate::NativePluginRequestV1>() as u32
                || response.struct_size
                    != ::std::mem::size_of::<$crate::NativePluginResponseV1>() as u32
                || request.operation.ptr.is_null()
                || request.operation.len == 0
                || request.operation.len > 1024
                || request.payload.len > $crate::MAX_NATIVE_PLUGIN_OPERATION_BYTES
                || (request.payload.len != 0 && request.payload.ptr.is_null())
                || (output_capacity != 0 && output.is_null())
            {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            // SAFETY: validated ABI request guarantees a readable operation buffer of bounded
            // nonzero length for the duration of this callback.
            let operation_bytes = unsafe {
                ::std::slice::from_raw_parts(request.operation.ptr, request.operation.len)
            };
            let Ok(operation) = ::std::str::from_utf8(operation_bytes) else {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            };
            if !operation.is_ascii() {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            let payload: &[u8] = if request.payload.len == 0 {
                &[]
            } else {
                // SAFETY: the host contract guarantees the validated non-null payload remains
                // readable until the operation callback returns.
                unsafe { ::std::slice::from_raw_parts(request.payload.ptr, request.payload.len) }
            };
            let output: &mut [u8] = if output_capacity == 0 {
                &mut []
            } else {
                // SAFETY: the host contract guarantees this output range is writable for the
                // callback duration, and its size was capped above.
                unsafe { ::std::slice::from_raw_parts_mut(output, output_capacity) }
            };
            let Ok(result) = ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(|| {
                <$plugin as $crate::RustNativePluginV4>::invoke(
                    &host_api, operation, payload, output,
                )
            })) else {
                return $crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1;
            };
            if result.payload_len > output_capacity {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            response.status = result.status;
            response.payload_len = result.payload_len;
            0
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn homekhelper_plugin_descriptor_v1()
        -> *const $crate::NativePluginDescriptorV1 {
            &HOMEKHELPER_NATIVE_DESCRIPTOR_V4.0
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn homekhelper_plugin_operations_v4()
        -> *const $crate::NativePluginOperationsV4 {
            &HOMEKHELPER_NATIVE_OPERATIONS_V4
        }
    };
}

/// Safe Rust implementation surface for a native ABI v1 plugin.
///
/// This trait is intended for plugin libraries that export the stable C ABI with
/// [`export_native_plugin_v1!`]. The exported callbacks borrow host buffers for the duration of
/// one call and never transfer Rust allocations across the ABI. Native plugins remain trusted
/// in-process code; this wrapper improves ABI correctness but does not sandbox them.
pub trait RustNativePluginV1: 'static {
    const ID: &'static str;
    const NAME: &'static str;
    const VERSION: &'static str;

    fn init() -> i32 {
        0
    }

    fn start() -> i32 {
        0
    }

    fn stop() -> i32 {
        0
    }

    /// Handle one request using host-owned buffers. Return a payload length no greater than
    /// `output.len()`; return a nonzero status from the ABI callback to reject the response.
    fn invoke(operation: &str, payload: &[u8], output: &mut [u8]) -> NativePluginOutputV1;
}

/// Result metadata returned from a safe [`RustNativePluginV1::invoke`] implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativePluginOutputV1 {
    pub status: i32,
    pub payload_len: usize,
}

/// Define the two stable ABI exports for one Rust native plugin library.
///
/// Invoke this macro once at the library root. The type must implement [`RustNativePluginV1`].
/// Malformed pointer/length pairs and unwinding panics are converted to nonzero ABI errors.
/// Pointer validity itself remains the host's responsibility, as with every C ABI; native plugins
/// are trusted and are not a sandbox boundary. Builds configured with `panic=abort` still abort
/// the process on a panic.
#[macro_export]
macro_rules! export_native_plugin_v1 {
    ($plugin:ty) => {
        struct __HomekhelperNativeDescriptorSync($crate::NativePluginDescriptorV1);

        // SAFETY: the wrapper contains only the immutable descriptor initialized below. Its
        // string pointers refer to `'static` associated constants, and its other fields are
        // integers or function pointers. The export never provides mutable access.
        unsafe impl ::std::marker::Sync for __HomekhelperNativeDescriptorSync {}

        static HOMEKHELPER_NATIVE_DESCRIPTOR_V1: __HomekhelperNativeDescriptorSync =
            __HomekhelperNativeDescriptorSync($crate::NativePluginDescriptorV1 {
                abi_version: $crate::NATIVE_PLUGIN_ABI_V1,
                struct_size: ::std::mem::size_of::<$crate::NativePluginDescriptorV1>() as u32,
                id: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV1>::ID,
                ),
                name: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV1>::NAME,
                ),
                version: $crate::NativeAbiString::from_static(
                    <$plugin as $crate::RustNativePluginV1>::VERSION,
                ),
                lifecycle: $crate::NativePluginLifecycleV1 {
                    init: Some(__homekhelper_native_init_v1),
                    start: Some(__homekhelper_native_start_v1),
                    stop: Some(__homekhelper_native_stop_v1),
                },
            });

        static HOMEKHELPER_NATIVE_OPERATIONS_V1: $crate::NativePluginOperationsV1 =
            $crate::NativePluginOperationsV1 {
                abi_version: $crate::NATIVE_PLUGIN_ABI_V1,
                struct_size: ::std::mem::size_of::<$crate::NativePluginOperationsV1>() as u32,
                invoke: Some(__homekhelper_native_invoke_v1),
            };

        unsafe extern "C" fn __homekhelper_native_init_v1() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV1>::init())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }

        unsafe extern "C" fn __homekhelper_native_start_v1() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV1>::start())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }

        unsafe extern "C" fn __homekhelper_native_stop_v1() -> i32 {
            ::std::panic::catch_unwind(|| <$plugin as $crate::RustNativePluginV1>::stop())
                .unwrap_or($crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1)
        }

        unsafe extern "C" fn __homekhelper_native_invoke_v1(
            request: *const $crate::NativePluginRequestV1,
            response: *mut $crate::NativePluginResponseV1,
            output: *mut u8,
            output_capacity: usize,
        ) -> i32 {
            if request.is_null()
                || response.is_null()
                || output_capacity > $crate::MAX_NATIVE_PLUGIN_OPERATION_BYTES
            {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }

            // SAFETY: non-null pointers are required by the v1 host contract and their backing
            // buffers remain valid for this callback. Native plugins are trusted code.
            let request = unsafe { &*request };
            // SAFETY: the response is independently checked for null above; the host owns a
            // writable response object for the full duration of the ABI call.
            let response = unsafe { &mut *response };
            if request.struct_size != ::std::mem::size_of::<$crate::NativePluginRequestV1>() as u32
                || response.struct_size
                    != ::std::mem::size_of::<$crate::NativePluginResponseV1>() as u32
                || request.operation.ptr.is_null()
                || request.operation.len == 0
                || request.operation.len > 1024
                || request.payload.len > $crate::MAX_NATIVE_PLUGIN_OPERATION_BYTES
                || (request.payload.len != 0 && request.payload.ptr.is_null())
                || (output_capacity != 0 && output.is_null())
            {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }

            // SAFETY: pointer/length pairs are supplied by the trusted host for this callback;
            // zero-length payloads use an empty slice without dereferencing a null pointer.
            let operation_bytes = unsafe {
                ::std::slice::from_raw_parts(request.operation.ptr, request.operation.len)
            };
            let Ok(operation) = ::std::str::from_utf8(operation_bytes) else {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            };
            if !operation.is_ascii() {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            let payload: &[u8] = if request.payload.len == 0 {
                &[]
            } else {
                // SAFETY: non-empty payload pointer was checked above and is host-owned.
                unsafe { ::std::slice::from_raw_parts(request.payload.ptr, request.payload.len) }
            };
            let output: &mut [u8] = if output_capacity == 0 {
                &mut []
            } else {
                // SAFETY: non-empty output pointer was checked above and is host-owned.
                unsafe { ::std::slice::from_raw_parts_mut(output, output_capacity) }
            };

            let Ok(result) = ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(|| {
                <$plugin as $crate::RustNativePluginV1>::invoke(operation, payload, output)
            })) else {
                return $crate::NATIVE_PLUGIN_CALLBACK_PANIC_V1;
            };
            if result.payload_len > output_capacity {
                return $crate::NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            response.status = result.status;
            response.payload_len = result.payload_len;
            0
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn homekhelper_plugin_descriptor_v1()
        -> *const $crate::NativePluginDescriptorV1 {
            &HOMEKHELPER_NATIVE_DESCRIPTOR_V1.0
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn homekhelper_plugin_operations_v1()
        -> *const $crate::NativePluginOperationsV1 {
            &HOMEKHELPER_NATIVE_OPERATIONS_V1
        }
    };
}

#[derive(Clone, Copy, Debug)]
pub struct ValidatedNativePluginOperationsV1 {
    pub invoke: NativePluginOperationV1Fn,
}

#[derive(Clone, Copy)]
pub struct ValidatedNativePluginOperationsV2 {
    pub invoke: NativePluginOperationV2Fn,
}

/// Validate a V2 operation table before invoking any plugin operation callback.
///
/// # Safety
///
/// `operations` must point to a readable table owned by a loaded, trusted plugin library and
/// remain valid for this call.
pub unsafe fn validate_native_plugin_operations_v2(
    operations: *const NativePluginOperationsV2,
) -> Result<ValidatedNativePluginOperationsV2> {
    if operations.is_null() {
        return Err(anyhow!("native plugin returned a null V2 operation table"));
    }
    // SAFETY: required from the caller; the pointer is checked for null above.
    let operations = unsafe { &*operations };
    if operations.abi_version != NATIVE_PLUGIN_OPERATIONS_ABI_V2 {
        return Err(anyhow!(
            "native plugin operations ABI {} is incompatible with host ABI {}",
            operations.abi_version,
            NATIVE_PLUGIN_OPERATIONS_ABI_V2
        ));
    }
    if operations.struct_size != std::mem::size_of::<NativePluginOperationsV2>() as u32 {
        return Err(anyhow!(
            "native plugin V2 operation table has an incompatible size"
        ));
    }
    let invoke = operations
        .invoke
        .ok_or_else(|| anyhow!("native plugin V2 operation table has no invoke callback"))?;
    Ok(ValidatedNativePluginOperationsV2 { invoke })
}

/// Validate a host function table supplied to a V2 operation callback.
///
/// # Safety
///
/// `host` must point to a readable table for this call. A plugin must validate the table version
/// and exact size before calling any function pointer it contains.
pub unsafe fn validate_native_plugin_host_functions_v1(
    host: *const NativePluginHostFunctionsV1,
) -> Result<NativePluginHostFunctionsV1> {
    if host.is_null() {
        return Err(anyhow!("HomeKhelper supplied a null host function table"));
    }
    // SAFETY: required from the caller; the pointer is checked for null above.
    let host = unsafe { *host };
    if host.abi_version != NATIVE_PLUGIN_HOST_ABI_V1 {
        return Err(anyhow!(
            "HomeKhelper host ABI {} is incompatible with plugin ABI {}",
            host.abi_version,
            NATIVE_PLUGIN_HOST_ABI_V1
        ));
    }
    if host.struct_size != std::mem::size_of::<NativePluginHostFunctionsV1>() as u32 {
        return Err(anyhow!(
            "HomeKhelper host function table has an incompatible size"
        ));
    }
    if host.log.is_none() {
        return Err(anyhow!(
            "HomeKhelper host function table has no log callback"
        ));
    }
    Ok(host)
}

/// Validate the optional native operation table without loading any Rust-native type from the
/// plugin.
///
/// # Safety
///
/// `operations` must point to a readable table owned by a loaded plugin library.
pub unsafe fn validate_native_plugin_operations_v1(
    operations: *const NativePluginOperationsV1,
) -> Result<ValidatedNativePluginOperationsV1> {
    if operations.is_null() {
        return Err(anyhow!("native plugin returned a null operation table"));
    }
    // Safety: upheld by this function's caller contract after the null check above.
    let operations = unsafe { &*operations };
    if operations.abi_version != NATIVE_PLUGIN_ABI_V1 {
        return Err(anyhow!(
            "native plugin operation ABI {} is incompatible with host ABI {}",
            operations.abi_version,
            NATIVE_PLUGIN_ABI_V1
        ));
    }
    if operations.struct_size != std::mem::size_of::<NativePluginOperationsV1>() as u32 {
        return Err(anyhow!(
            "native plugin operation table has an incompatible size"
        ));
    }
    Ok(ValidatedNativePluginOperationsV1 {
        invoke: operations
            .invoke
            .context("native plugin operation table has no invoke callback")?,
    })
}

/// Validate a response returned through the native request/response contract.
pub fn validate_native_plugin_response_v1(
    response: NativePluginResponseV1,
    output_capacity: usize,
) -> Result<usize> {
    if response.struct_size != std::mem::size_of::<NativePluginResponseV1>() as u32 {
        return Err(anyhow!("native plugin response has an incompatible size"));
    }
    if response.payload_len > output_capacity {
        return Err(anyhow!(
            "native plugin response exceeds the supplied output buffer"
        ));
    }
    Ok(response.payload_len)
}

/// Decode a bounded JSON payload into a plugin-owned request type.
///
/// This helper is intended for implementations of [`RustNativePluginV1`]. It keeps JSON parsing
/// inside the trusted plugin while ensuring a payload cannot exceed the native ABI's 1 MiB
/// operation limit before parsing begins.
pub fn decode_native_json_input<T>(payload: &[u8]) -> Result<T>
where
    T: serde::de::DeserializeOwned,
{
    if payload.len() > MAX_NATIVE_PLUGIN_OPERATION_BYTES {
        return Err(anyhow!(
            "native plugin JSON input exceeds the ABI size limit"
        ));
    }
    serde_json::from_slice(payload).context("decode native plugin JSON input")
}

/// Decode a bounded JSON request, run a typed operation handler, and serialize its response into
/// the host-provided ABI buffer.
///
/// This is a convenience for native plugins whose operations are naturally typed. It does not
/// cross the ABI with Rust values: both JSON conversion steps stay within the plugin callback and
/// the response is written directly to the bounded host buffer. The caller remains responsible
/// for mapping errors to its operation's documented nonzero status.
pub fn invoke_native_json<I, O, F>(payload: &[u8], output: &mut [u8], handler: F) -> Result<usize>
where
    I: serde::de::DeserializeOwned,
    O: Serialize,
    F: FnOnce(I) -> Result<O>,
{
    let request = decode_native_json_input(payload)?;
    let response = handler(request).context("handle native plugin JSON operation")?;
    encode_native_json_output(&response, output)
}

/// Serialize a plugin-owned response into a caller-provided ABI buffer.
///
/// Serialization is streamed directly into the bounded output slice, so the response never
/// allocates an unbounded intermediate `Vec`. On insufficient capacity the function returns an
/// error; callers must report a nonzero ABI callback status and the host will discard the buffer.
pub fn encode_native_json_output<T>(value: &T, output: &mut [u8]) -> Result<usize>
where
    T: Serialize + ?Sized,
{
    let capacity = output.len().min(MAX_NATIVE_PLUGIN_OPERATION_BYTES);
    let mut writer = BoundedNativeJsonWriter {
        output: &mut output[..capacity],
        written: 0,
    };
    serde_json::to_writer(&mut writer, value).context("encode native plugin JSON output")?;
    Ok(writer.written)
}

struct BoundedNativeJsonWriter<'a> {
    output: &'a mut [u8],
    written: usize,
}

impl std::io::Write for BoundedNativeJsonWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let remaining = self.output.len().saturating_sub(self.written);
        if bytes.len() > remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "native plugin JSON output exceeds the ABI buffer",
            ));
        }
        let end = self.written + bytes.len();
        self.output[self.written..end].copy_from_slice(bytes);
        self.written = end;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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
/// `value.ptr` must be non-null, readable for `value.len` bytes, and remain valid throughout
/// this call. A non-null pointer is required even when `value.len` is zero.
unsafe fn decode_native_abi_string(value: NativeAbiString) -> Result<String> {
    // `slice::from_raw_parts` requires a non-null, properly aligned pointer even when
    // `len == 0`. Reject null unconditionally before constructing the slice; accepting
    // `{ ptr: null, len: 0 }` here would turn malformed plugin metadata into UB.
    if value.len > MAX_NATIVE_ABI_STRING_BYTES || value.ptr.is_null() {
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

/// A JSON field binding that resolves to a resource checked by the central authorizer before a
/// native plugin operation runs.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativePluginResourceBinding {
    pub json_pointer: String,
    #[serde(default)]
    pub resource_prefix: String,
    pub action: String,
}

/// Optional host services a generation-bound native operation may receive for one invocation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativePluginHostCapability {
    Log,
    UnixTime,
}

/// Operation metadata for a native ABI V4 plugin. The containing plugin manifest and this
/// contract are covered by the verified generation payload digest inventory.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativePluginOperationContract {
    pub operation: PluginOperation,
    #[serde(default)]
    pub host_capabilities: Vec<NativePluginHostCapability>,
    #[serde(default)]
    pub primary_resource: Option<NativePluginResourceBinding>,
    #[serde(default)]
    pub authorization_requirements: Vec<NativePluginResourceBinding>,
}

/// Validate native operation contracts independently of loading their library.
/// The runtime uses the same validator before adapting V4 operations; `corec` uses it before
/// publishing a plugin package or assembling a generation.
pub fn validate_native_plugin_operation_contracts(
    contracts: &[NativePluginOperationContract],
) -> Result<()> {
    if contracts.is_empty() || contracts.len() > 128 {
        return Err(anyhow!(
            "native plugin operation manifest is empty or exceeds limits"
        ));
    }
    let mut operation_ids = BTreeSet::new();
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
            || contract.authorization_requirements.len() > MAX_INVOCATION_AUTHORIZATION_REQUESTS
        {
            return Err(anyhow!("native plugin operation metadata is invalid"));
        }
        if let Some(binding) = &contract.primary_resource {
            validate_native_plugin_resource_binding(binding)?;
            if binding.action != operation.capability {
                return Err(anyhow!(
                    "native plugin primary resource action must match its operation capability"
                ));
            }
        }
        for binding in &contract.authorization_requirements {
            validate_native_plugin_resource_binding(binding)?;
        }
        let mut host_capabilities = BTreeSet::new();
        if contract
            .host_capabilities
            .iter()
            .any(|capability| !host_capabilities.insert(*capability))
        {
            return Err(anyhow!("native plugin host capability is duplicated"));
        }
        if !operation_ids.insert(operation.id.as_str()) {
            return Err(anyhow!("native plugin operation id is duplicated"));
        }
    }
    Ok(())
}

fn validate_native_plugin_resource_binding(binding: &NativePluginResourceBinding) -> Result<()> {
    if binding.json_pointer.is_empty()
        || binding.json_pointer.len() > 512
        || !binding.json_pointer.starts_with('/')
        || binding.json_pointer.chars().any(char::is_control)
        || !valid_json_pointer(&binding.json_pointer)
        || binding.resource_prefix.len() > 256
        || binding.resource_prefix.chars().any(char::is_control)
    {
        return Err(anyhow!("native plugin resource binding is invalid"));
    }
    InvocationAuthorizationRequest {
        resource: format!("{}bound-value", binding.resource_prefix),
        action: binding.action.clone(),
    }
    .validate()
}

/// Validate a JSON value against the bounded plugin operation schema subset used by guest
/// bindings. Schemas are closed objects and may contain bounded nested closed objects, primitive
/// fields, and arrays of primitives. This is deliberately narrower than general JSON Schema.
pub fn validate_operation_input_schema(schema: &serde_json::Value) -> Result<()> {
    if serde_json::to_vec(schema)?.len() > 64 * 1024 {
        return Err(anyhow!("plugin input schema exceeds 64 KiB"));
    }
    let root = schema
        .as_object()
        .context("plugin input schema must be an object")?;
    ensure_schema_keys(
        root,
        &[
            "$id",
            "$schema",
            "additionalProperties",
            "description",
            "properties",
            "required",
            "title",
            "type",
        ],
    )?;
    if root.get("type").and_then(serde_json::Value::as_str) != Some("object")
        || root
            .get("additionalProperties")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
    {
        return Err(anyhow!("plugin input schema must be a closed object"));
    }
    let properties = root
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .context("plugin input schema must declare properties")?;
    if properties.len() > MAX_OPERATION_INPUT_OBJECT_PROPERTIES {
        return Err(anyhow!("plugin input schema has too many properties"));
    }
    if properties
        .keys()
        .any(|name| name.is_empty() || name.len() > 128)
    {
        return Err(anyhow!("plugin input schema property name is invalid"));
    }
    let required = match root.get("required") {
        None => Vec::new(),
        Some(serde_json::Value::Array(names)) => names
            .iter()
            .map(|name| {
                name.as_str()
                    .context("plugin input schema required entries must be strings")
            })
            .collect::<Result<Vec<_>>>()?,
        Some(_) => return Err(anyhow!("plugin input schema required must be an array")),
    };
    for name in required {
        if !properties.contains_key(name) {
            return Err(anyhow!(
                "plugin input schema requires an undeclared property"
            ));
        }
    }
    let mut total_fields = properties.len();
    for property in properties.values() {
        validate_input_property_schema(property, 0, &mut total_fields, 0)?;
    }
    if total_fields > MAX_OPERATION_INPUT_SCHEMA_FIELDS {
        return Err(anyhow!("plugin input schema has too many total fields"));
    }
    Ok(())
}

/// Maximum number of nested closed object properties accepted by plugin operation schemas.
/// The root input object is not counted; this bounds both generated forms and recursive checks.
pub const MAX_OPERATION_INPUT_OBJECT_DEPTH: usize = 4;
/// Maximum consecutive array layers in an operation field, allowing one bounded nested list.
pub const MAX_OPERATION_INPUT_ARRAY_DEPTH: usize = 2;
/// Maximum declared fields in any single input object.
pub const MAX_OPERATION_INPUT_OBJECT_PROPERTIES: usize = 64;
/// Maximum declared fields counted across the root and all nested objects.
pub const MAX_OPERATION_INPUT_SCHEMA_FIELDS: usize = 256;

/// Validate untrusted operation JSON against a previously validated schema. Bounds cap work and
/// prevent deeply nested or oversized requests from turning validation into an unbounded walk.
pub fn validate_operation_input(
    schema: &serde_json::Value,
    input: &serde_json::Value,
) -> Result<()> {
    validate_operation_input_schema(schema)?;
    let mut budget = 4096usize;
    validate_input_value(schema, input, 0, &mut budget)
}

fn ensure_schema_keys(
    object: &serde_json::Map<String, serde_json::Value>,
    allowed: &[&str],
) -> Result<()> {
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(anyhow!("plugin input schema uses an unsupported keyword"));
    }
    Ok(())
}

fn validate_input_property_schema(
    schema: &serde_json::Value,
    depth: usize,
    total_fields: &mut usize,
    array_depth: usize,
) -> Result<()> {
    if depth > 8 {
        return Err(anyhow!("plugin input schema exceeds the nesting limit"));
    }
    let object = schema
        .as_object()
        .context("plugin input property schema must be an object")?;
    ensure_schema_keys(
        object,
        &[
            "additionalProperties",
            "description",
            "enum",
            "format",
            "items",
            "properties",
            "required",
            "title",
            "type",
        ],
    )?;
    if let Some(format) = object.get("format") {
        let format = format.as_str();
        let kind = object.get("type").and_then(serde_json::Value::as_str);
        let supported_integer_format = kind == Some("integer")
            && matches!(
                format,
                Some(
                    "int8" | "int16" | "int32" | "int64" | "uint8" | "uint16" | "uint32" | "uint64"
                )
            );
        let supported_number_format = kind == Some("number") && format == Some("float32");
        let supported_string_format = kind == Some("string") && format == Some("char");
        if !supported_integer_format && !supported_number_format && !supported_string_format {
            return Err(anyhow!("plugin input format is unsupported"));
        }
    }
    match object.get("type").and_then(serde_json::Value::as_str) {
        Some("string" | "boolean" | "integer" | "number") => {
            if object.contains_key("items") {
                return Err(anyhow!("scalar plugin input schema cannot declare items"));
            }
            if object.contains_key("enum") {
                if object.get("type").and_then(serde_json::Value::as_str) != Some("string") {
                    return Err(anyhow!("plugin input enums must contain strings"));
                }
                validate_string_enum(object.get("enum"))?;
            }
        }
        Some("array") => {
            if array_depth >= MAX_OPERATION_INPUT_ARRAY_DEPTH {
                return Err(anyhow!(
                    "plugin input schema exceeds the array nesting limit"
                ));
            }
            if object.contains_key("enum") {
                return Err(anyhow!(
                    "plugin input array schema cannot declare enum values"
                ));
            }
            let item = object
                .get("items")
                .context("plugin input array schema must declare items")?;
            let item_type = item
                .as_object()
                .and_then(|value| value.get("type"))
                .and_then(serde_json::Value::as_str);
            if !matches!(
                item_type,
                Some("string" | "boolean" | "integer" | "number" | "object" | "array")
            ) {
                return Err(anyhow!(
                    "plugin input arrays must contain primitive, bounded array, or closed object values"
                ));
            }
            validate_input_property_schema(item, depth + 1, total_fields, array_depth + 1)?;
        }
        Some("object") => {
            if depth >= MAX_OPERATION_INPUT_OBJECT_DEPTH {
                return Err(anyhow!(
                    "plugin input schema exceeds the object nesting limit"
                ));
            }
            if object
                .get("additionalProperties")
                .and_then(serde_json::Value::as_bool)
                != Some(false)
            {
                return Err(anyhow!("nested plugin input objects must be closed"));
            }
            if object.contains_key("enum") || object.contains_key("items") {
                return Err(anyhow!(
                    "nested plugin input object schema has invalid keywords"
                ));
            }
            let properties = object
                .get("properties")
                .and_then(serde_json::Value::as_object)
                .context("nested plugin input object must declare properties")?;
            if properties.len() > MAX_OPERATION_INPUT_OBJECT_PROPERTIES
                || properties
                    .keys()
                    .any(|name| name.is_empty() || name.len() > 128)
            {
                return Err(anyhow!("nested plugin input object properties are invalid"));
            }
            *total_fields += properties.len();
            if *total_fields > MAX_OPERATION_INPUT_SCHEMA_FIELDS {
                return Err(anyhow!("plugin input schema has too many total fields"));
            }
            let required = match object.get("required") {
                None => Vec::new(),
                Some(serde_json::Value::Array(names)) => names
                    .iter()
                    .map(|name| {
                        name.as_str()
                            .context("nested plugin input required entries must be strings")
                    })
                    .collect::<Result<Vec<_>>>()?,
                Some(_) => {
                    return Err(anyhow!(
                        "nested plugin input object required must be an array"
                    ));
                }
            };
            if required.iter().any(|name| !properties.contains_key(*name)) {
                return Err(anyhow!(
                    "nested plugin input object requires an undeclared property"
                ));
            }
            for property in properties.values() {
                validate_input_property_schema(property, depth + 1, total_fields, 0)?;
            }
        }
        _ => return Err(anyhow!("plugin input schema declares an unsupported type")),
    }
    Ok(())
}

fn validate_string_enum(values: Option<&serde_json::Value>) -> Result<()> {
    let values = values
        .and_then(serde_json::Value::as_array)
        .context("plugin input enum must be an array")?;
    if values.is_empty() || values.len() > 32 {
        return Err(anyhow!(
            "plugin input enum must contain between 1 and 32 values"
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for value in values {
        let value = value
            .as_str()
            .context("plugin input enum values must be strings")?;
        if value.is_empty() || value.len() > 128 || !seen.insert(value) {
            return Err(anyhow!(
                "plugin input enum values must be unique bounded strings"
            ));
        }
    }
    Ok(())
}

fn validate_input_value(
    schema: &serde_json::Value,
    input: &serde_json::Value,
    depth: usize,
    budget: &mut usize,
) -> Result<()> {
    if depth > 16 || *budget == 0 {
        return Err(anyhow!("plugin operation input exceeds validation limits"));
    }
    *budget -= 1;
    let object = schema.as_object().context("invalid validated schema")?;
    if object.get("type").and_then(serde_json::Value::as_str) == Some("object") {
        let input_object = input
            .as_object()
            .context("plugin operation input must be an object")?;
        let properties = object
            .get("properties")
            .and_then(serde_json::Value::as_object)
            .context("invalid validated properties")?;
        let required = object
            .get("required")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        for name in required.iter().filter_map(serde_json::Value::as_str) {
            if !input_object.contains_key(name) {
                return Err(anyhow!(
                    "plugin operation input is missing a required property"
                ));
            }
        }
        if input_object
            .keys()
            .any(|name| !properties.contains_key(name))
        {
            return Err(anyhow!(
                "plugin operation input contains an unknown property"
            ));
        }
        for (name, value) in input_object {
            let property_schema = properties.get(name).context("invalid validated property")?;
            validate_input_value(property_schema, value, depth + 1, budget)?;
        }
        return Ok(());
    }
    if let Some(values) = object.get("enum").and_then(serde_json::Value::as_array) {
        if input.as_str().is_some_and(|input| {
            values
                .iter()
                .any(|value| value.as_str().is_some_and(|value| value == input))
        }) {
            return Ok(());
        }
        return Err(anyhow!(
            "plugin operation input is not an allowed enum value"
        ));
    }
    match object.get("type").and_then(serde_json::Value::as_str) {
        Some("string")
            if input.as_str().is_some_and(|value| {
                value.len() <= 65_536
                    && (object.get("format").and_then(serde_json::Value::as_str) != Some("char")
                        || value.chars().count() == 1)
            }) =>
        {
            Ok(())
        }
        Some("boolean") if input.is_boolean() => Ok(()),
        Some("integer") if integer_input_matches_format(input, object) => Ok(()),
        Some("number")
            if input.as_f64().is_some_and(|value| {
                object.get("format").and_then(serde_json::Value::as_str) != Some("float32")
                    || value.abs() <= f32::MAX as f64
            }) =>
        {
            Ok(())
        }
        Some("array") => {
            let values = input
                .as_array()
                .context("plugin operation input field must be an array")?;
            if values.len() > 4096 {
                return Err(anyhow!(
                    "plugin operation input array exceeds the item limit"
                ));
            }
            let item_schema = object
                .get("items")
                .context("invalid validated array schema")?;
            for value in values {
                validate_input_value(item_schema, value, depth + 1, budget)?;
            }
            Ok(())
        }
        _ => Err(anyhow!(
            "plugin operation input field has the wrong type or exceeds limits"
        )),
    }
}

fn integer_input_matches_format(
    input: &serde_json::Value,
    schema: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    let format = schema.get("format").and_then(serde_json::Value::as_str);
    let signed_bounds = match format {
        None | Some("int64") => None,
        Some("int8") => Some((i8::MIN as i64, i8::MAX as i64)),
        Some("int16") => Some((i16::MIN as i64, i16::MAX as i64)),
        Some("int32") => Some((i32::MIN as i64, i32::MAX as i64)),
        _ => None,
    };
    if let Some(value) = input.as_i64() {
        return match format {
            Some("uint8") => (0..=u8::MAX as i64).contains(&value),
            Some("uint16") => (0..=u16::MAX as i64).contains(&value),
            Some("uint32") => (0..=u32::MAX as i64).contains(&value),
            Some("uint64") => value >= 0,
            _ => {
                signed_bounds.is_none_or(|(minimum, maximum)| (minimum..=maximum).contains(&value))
            }
        };
    }
    let Some(value) = input.as_u64() else {
        return false;
    };
    match format {
        Some("uint8") => value <= u8::MAX as u64,
        Some("uint16") => value <= u16::MAX as u64,
        Some("uint32") => value <= u32::MAX as u64,
        Some("uint64") => true,
        None | Some("int8" | "int16" | "int32" | "int64") => false,
        _ => false,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum UiContribution {
    Page {
        route: String,
        title: String,
        icon: String,
    },
    /// A detachable tool page placed in a declarative workspace.  `workspace_id` is a stable,
    /// portable identifier rather than a route: the shell creates the workspace the first time
    /// any visible plugin contributes to it, then groups every matching contribution there.
    /// This lets independent providers (for example Caddy and Traefik) share one coherent
    /// surface without the core knowing their implementation details.
    WorkspacePage {
        workspace_id: String,
        workspace_title: String,
        workspace_icon: String,
        route: String,
        title: String,
        icon: String,
    },
    Widget {
        id: String,
        title: String,
        kind: String,
    },
    /// Declares a file-opening action for the controlled HomeKhelper file surface. The host sends
    /// a managed-root-relative path to the operation. The API checks the declared access against
    /// the exact selected file before invocation. Plugins must still validate path confinement and
    /// check permissions for any additional resources through `InvocationContext`; this does not
    /// authorize sibling files or grant wider directory access.
    FileOpener {
        id: String,
        title: String,
        description: String,
        targets: Vec<FileOpenTarget>,
        /// Defaults to read-only when loading contributions written before this field existed.
        #[serde(default)]
        access: FileOpenAccess,
        extensions: Vec<String>,
        operation: String,
    },
    /// Declares a controlled action in the file explorer's context menu. The host supplies only
    /// the selected managed path; the plugin remains responsible for deriving and validating any
    /// destination path and for checking additional resource ACLs through `InvocationContext`.
    FileAction {
        id: String,
        title: String,
        description: String,
        targets: Vec<FileOpenTarget>,
        #[serde(default)]
        extensions: Vec<String>,
        #[serde(default)]
        directories: bool,
        /// Optional result field containing a managed file path the host should offer for
        /// download after the operation succeeds. The host still enforces file-read ACLs.
        #[serde(default)]
        download_result_field: Option<String>,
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

/// Access that a file opener needs to the selected file. The API enforces these ACL actions
/// against the selected managed file before invoking the plugin; it does not grant access to
/// siblings or to the containing directory.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileOpenAccess {
    #[default]
    ReadOnly,
    ReadWrite,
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

    /// Schedule a bounded, one-shot plugin command for the current subject. Scheduling is
    /// default-deny; the API implementation must validate the target operation and ACL.
    async fn schedule_plugin_operation(
        &self,
        _request: PluginOperationScheduleRequest,
    ) -> Result<String> {
        Err(anyhow!("scheduled plugin operations are unavailable"))
    }

    /// Cancel a job owned by the current subject. Implementations must not permit cross-user
    /// cancellation. Cancellation is default-deny for authorizers that do not implement it.
    async fn cancel_scheduled_plugin_operation(&self, _job_id: &str) -> Result<()> {
        Err(anyhow!("scheduled plugin operations are unavailable"))
    }

    /// Return the state of an operation owned by the current user. The result intentionally
    /// exposes only lifecycle state, never another user's identifier or job payload.
    async fn scheduled_plugin_operation_status(
        &self,
        _job_id: &str,
    ) -> Result<Option<ScheduledPluginOperationStatus>> {
        Err(anyhow!("scheduled plugin operation status is unavailable"))
    }

    /// Evaluate a nested authorization check with the same immutable, server-verified request
    /// context that was used at the API boundary. Implementations may ignore it only when their
    /// policy backend has no contextual rules. The context is never deserialized from plugin
    /// input or caller JSON.
    async fn can_with_context(
        &self,
        resource: &str,
        action: &str,
        _context: &TrustedPolicyContext,
    ) -> Result<bool> {
        self.can(resource, action).await
    }
}

/// A request from plugin code to run one declared command once in the future. The invoking
/// plugin does not choose an owner, resource, or capability; those are resolved and authorized
/// by the host from the selected plugin operation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PluginOperationScheduleRequest {
    pub plugin_id: String,
    pub operation_id: String,
    pub input: serde_json::Value,
    pub run_at_unix: u64,
}

/// Strict persisted job payload. Host code derives resource and capability from the registered
/// operation both when accepting a schedule and immediately before execution.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScheduledPluginOperation {
    pub version: u32,
    pub plugin_id: String,
    pub operation_id: String,
    pub resource: String,
    pub capability: String,
    pub input: serde_json::Value,
}

impl ScheduledPluginOperation {
    pub const VERSION: u32 = 1;
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledPluginOperationStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
    Interrupted,
}

/// A nested resource check requested by a plugin before its operation executes. The API resolves
/// these requests through the central policy engine and supplies the resulting immutable table to
/// the invocation. Native plugins use this two-phase contract instead of making blocking policy
/// callbacks across the C ABI.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct InvocationAuthorizationRequest {
    pub resource: String,
    pub action: String,
}

/// A central-policy result bound to one invocation. Plugins may inspect only decisions included
/// in this table; an absent query is denied by the native ABI helpers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvocationAuthorizationDecision {
    pub resource: String,
    pub action: String,
    pub allowed: bool,
}

pub const MAX_INVOCATION_AUTHORIZATION_REQUESTS: usize = 64;
pub const MAX_INVOCATION_AUTHORIZATION_DECISIONS: usize = MAX_INVOCATION_AUTHORIZATION_REQUESTS + 1;
pub const MAX_INVOCATION_AUTHORIZATION_RESOURCE_BYTES: usize = 512;
pub const MAX_INVOCATION_AUTHORIZATION_ACTION_BYTES: usize = 128;

/// A generation-bound mapping from one string in a WASM operation's JSON input to a central ACL resource.
/// The API evaluates this requirement before dispatching the guest operation.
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
            || self.json_pointer.len() > MAX_INVOCATION_AUTHORIZATION_RESOURCE_BYTES
            || !self.json_pointer.starts_with('/')
            || self.json_pointer.chars().any(char::is_control)
            || !valid_json_pointer(&self.json_pointer)
            || self.resource_prefix.is_empty()
            || self.resource_prefix.len() > MAX_INVOCATION_AUTHORIZATION_RESOURCE_BYTES
            || self.resource_prefix.chars().any(char::is_control)
        {
            return Err(anyhow!("WASM resource authorization binding is invalid"));
        }
        InvocationAuthorizationRequest {
            resource: format!("{}target", self.resource_prefix),
            action: self.action.clone(),
        }
        .validate()
        .context("WASM resource authorization action or prefix is invalid")
    }
}

/// Validate bounded, unique resource bindings before signing or loading a WASM package.
pub fn validate_wasm_resource_bindings(requirements: &[WasmPluginResourceBinding]) -> Result<()> {
    if requirements.len() > MAX_INVOCATION_AUTHORIZATION_REQUESTS {
        return Err(anyhow!(
            "WASM plugin declares too many resource authorization requirements"
        ));
    }
    let mut unique = std::collections::BTreeSet::new();
    for requirement in requirements {
        requirement.validate()?;
        if !unique.insert((
            requirement.json_pointer.clone(),
            requirement.resource_prefix.clone(),
            requirement.action.clone(),
        )) {
            return Err(anyhow!(
                "WASM plugin has duplicate resource authorization requirements"
            ));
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

impl InvocationAuthorizationRequest {
    pub fn validate(&self) -> Result<()> {
        if self.resource.is_empty()
            || self.resource.len() > MAX_INVOCATION_AUTHORIZATION_RESOURCE_BYTES
            || self.action.is_empty()
            || self.action.len() > MAX_INVOCATION_AUTHORIZATION_ACTION_BYTES
            || !self.action.is_ascii()
            || self.resource.chars().any(char::is_control)
            || self.action.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(anyhow!(
                "plugin authorization request is invalid or exceeds limits"
            ));
        }
        Ok(())
    }
}

/// Immutable attributes independently verified by the server for the current request, such as
/// the socket peer address or an address accepted from an explicitly trusted TLS proxy.
///
/// This value is created by trusted API/server code and passed by reference to nested policy
/// checks. It is intentionally not `Deserialize` and exposes no mutable map access.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedPolicyContext {
    values: BTreeMap<String, String>,
}

impl TrustedPolicyContext {
    /// Build a context after the server has independently verified every attribute. Never call
    /// this with a map decoded from request bodies, query parameters, or untrusted headers.
    pub fn from_verified(values: BTreeMap<String, String>) -> Self {
        Self { values }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }

    pub fn as_map(&self) -> &BTreeMap<String, String> {
        &self.values
    }
}

#[derive(Clone)]
pub struct InvocationContext {
    pub subject: Subject,
    authorizer: Arc<dyn InvocationAuthorizer>,
    trusted_policy_context: TrustedPolicyContext,
    authorized_decisions: Arc<BTreeMap<(String, String), bool>>,
}

impl InvocationContext {
    pub fn new(subject: Subject, authorizer: Arc<dyn InvocationAuthorizer>) -> Self {
        Self {
            subject,
            authorizer,
            trusted_policy_context: TrustedPolicyContext::default(),
            authorized_decisions: Arc::new(BTreeMap::new()),
        }
    }

    /// Construct an invocation policy view with server-verified request context. Plugins can
    /// inspect the context but cannot mutate it or provide context for another request.
    pub fn with_trusted_context(
        subject: Subject,
        authorizer: Arc<dyn InvocationAuthorizer>,
        trusted_policy_context: TrustedPolicyContext,
    ) -> Self {
        Self {
            subject,
            authorizer,
            trusted_policy_context,
            authorized_decisions: Arc::new(BTreeMap::new()),
        }
    }

    /// Attach decisions already evaluated by the central authorizer for this exact invocation.
    /// This is used to pass bounded, callback-scoped policy results to synchronous native code.
    pub fn with_authorized_decisions(
        mut self,
        decisions: impl IntoIterator<Item = InvocationAuthorizationDecision>,
    ) -> Result<Self> {
        let mut table = BTreeMap::new();
        for decision in decisions {
            let request = InvocationAuthorizationRequest {
                resource: decision.resource.clone(),
                action: decision.action.clone(),
            };
            request.validate()?;
            if table.len() >= MAX_INVOCATION_AUTHORIZATION_DECISIONS
                && !table.contains_key(&(decision.resource.clone(), decision.action.clone()))
            {
                return Err(anyhow!("invocation authorization table exceeds limits"));
            }
            let key = (decision.resource, decision.action);
            if table
                .insert(key.clone(), decision.allowed)
                .is_some_and(|previous| previous != decision.allowed)
            {
                return Err(anyhow!(
                    "invocation authorization table has conflicting decisions"
                ));
            }
        }
        self.authorized_decisions = Arc::new(table);
        Ok(self)
    }

    /// Decisions prepared by the server for this invocation. Native ABI adapters must keep the
    /// borrowed view within the synchronous operation callback and never retain it.
    pub fn authorized_decisions(&self) -> Vec<InvocationAuthorizationDecision> {
        self.authorized_decisions
            .iter()
            .map(
                |((resource, action), allowed)| InvocationAuthorizationDecision {
                    resource: resource.clone(),
                    action: action.clone(),
                    allowed: *allowed,
                },
            )
            .collect()
    }

    pub async fn can(&self, resource: &str, action: &str) -> Result<bool> {
        if let Some(allowed) = self
            .authorized_decisions
            .get(&(resource.to_owned(), action.to_owned()))
        {
            return Ok(*allowed);
        }
        self.authorizer
            .can_with_context(resource, action, &self.trusted_policy_context)
            .await
    }

    /// Re-evaluate a permission against current policy and authority state, bypassing the
    /// invocation's cached preflight decisions. Command plugins should call this immediately
    /// before committing a side effect that may occur after an await or other lengthy work.
    pub async fn revalidate(&self, resource: &str, action: &str) -> Result<bool> {
        let request = InvocationAuthorizationRequest {
            resource: resource.to_owned(),
            action: action.to_owned(),
        };
        request.validate()?;
        self.authorizer
            .can_with_context(resource, action, &self.trusted_policy_context)
            .await
    }

    /// Request a one-shot scheduled operation through the central host authorizer. The returned
    /// identifier can be retained by the plugin for later cancellation by the same user.
    pub async fn schedule_plugin_operation(
        &self,
        request: PluginOperationScheduleRequest,
    ) -> Result<String> {
        self.authorizer.schedule_plugin_operation(request).await
    }

    pub async fn cancel_scheduled_plugin_operation(&self, job_id: &str) -> Result<()> {
        self.authorizer
            .cancel_scheduled_plugin_operation(job_id)
            .await
    }

    pub async fn scheduled_plugin_operation_status(
        &self,
        job_id: &str,
    ) -> Result<Option<ScheduledPluginOperationStatus>> {
        self.authorizer
            .scheduled_plugin_operation_status(job_id)
            .await
    }

    /// Read immutable request attributes verified by the host, such as the source IP. Plugins
    /// may use these for request scoping or diagnostics, but callers cannot supply or mutate them.
    pub fn trusted_context(&self) -> &TrustedPolicyContext {
        &self.trusted_policy_context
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
    /// Explicitly opt a command into host-managed one-shot scheduling. Operations are not
    /// schedulable unless they are declared as commands and this method returns true.
    fn allows_scheduled_operation(&self, _operation: &str) -> bool {
        false
    }
    /// Optional schema for an operation's untrusted JSON input. The host validates declared
    /// schemas before resource resolution or invocation. `None` preserves the legacy contract.
    fn operation_input_schema(&self, _operation: &str) -> Option<serde_json::Value> {
        None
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
    /// Declare every additional resource/action pair the operation may need before it executes.
    /// The server validates and checks these against its central authorizer; plugins cannot mark
    /// their own requests as allowed. Native adapters must derive requests in a side-effect-free
    /// prepare phase, and the server bounds the returned list before invocation.
    async fn authorization_requirements(
        &self,
        _operation: &str,
        _input: &serde_json::Value,
    ) -> Result<Vec<InvocationAuthorizationRequest>> {
        Ok(Vec::new())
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    static V2_INVOKE_CALLS: AtomicUsize = AtomicUsize::new(0);

    struct RustSdkEcho;

    impl RustNativePluginV1 for RustSdkEcho {
        const ID: &'static str = "example.rust-echo";
        const NAME: &'static str = "Rust SDK Echo";
        const VERSION: &'static str = "1.0.0";

        fn invoke(operation: &str, payload: &[u8], output: &mut [u8]) -> NativePluginOutputV1 {
            if operation != "echo" || payload.len() > output.len() {
                return NativePluginOutputV1 {
                    status: 1,
                    payload_len: 0,
                };
            }
            output[..payload.len()].copy_from_slice(payload);
            NativePluginOutputV1 {
                status: 0,
                payload_len: payload.len(),
            }
        }
    }

    crate::export_native_plugin_v1!(RustSdkEcho);

    unsafe extern "C" fn lifecycle_success() -> i32 {
        0
    }

    unsafe extern "C" fn operation_success(
        _: *const NativePluginRequestV1,
        response: *mut NativePluginResponseV1,
        _: *mut u8,
        _: usize,
    ) -> i32 {
        // SAFETY: the test passes a valid response pointer for the callback duration.
        unsafe {
            (*response).struct_size = std::mem::size_of::<NativePluginResponseV1>() as u32;
            (*response).status = 0;
            (*response).payload_len = 2;
        }
        0
    }

    unsafe extern "C" fn operation_v2_counted(
        _: *const NativePluginHostFunctionsV1,
        _: *const NativePluginRequestV1,
        _: *mut NativePluginResponseV1,
        _: *mut u8,
        _: usize,
    ) -> i32 {
        V2_INVOKE_CALLS.fetch_add(1, Ordering::SeqCst);
        0
    }

    unsafe extern "C" fn operation_v3_counted(
        _: *const NativePluginHostFunctionsV2,
        _: *const NativePluginRequestV1,
        _: *mut NativePluginResponseV1,
        _: *mut u8,
        _: usize,
    ) -> i32 {
        V2_INVOKE_CALLS.fetch_add(1, Ordering::SeqCst);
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
    fn native_abi_helpers_keep_borrowed_views_and_initialize_exact_sizes() {
        assert_eq!(NATIVE_PLUGIN_CALLBACK_OK_V1, 0);
        assert_ne!(
            NATIVE_PLUGIN_CALLBACK_ERROR_V1,
            NATIVE_PLUGIN_CALLBACK_OK_V1
        );
        assert_ne!(
            NATIVE_PLUGIN_CALLBACK_PANIC_V1,
            NATIVE_PLUGIN_CALLBACK_OK_V1
        );

        let operation = String::from("status");
        let payload = [1_u8, 2, 3];
        let request = NativePluginRequestV1::new(&operation, &payload);
        assert_eq!(
            request.struct_size as usize,
            std::mem::size_of_val(&request)
        );
        assert_eq!(request.operation.ptr, operation.as_ptr());
        assert_eq!(request.operation.len, operation.len());
        assert_eq!(request.payload.ptr, payload.as_ptr());
        assert_eq!(request.payload.len, payload.len());

        let response = NativePluginResponseV1::new();
        assert_eq!(
            response.struct_size as usize,
            std::mem::size_of_val(&response)
        );
        assert_eq!(response.status, 0);
        assert_eq!(response.payload_len, 0);
        assert_eq!(
            NativePluginResponseV1::default().struct_size,
            response.struct_size
        );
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
    fn rust_sdk_macro_exports_v1_descriptor_and_bounded_operation_wrapper() {
        // SAFETY: the SDK macro returns static descriptors owned by this test library.
        let descriptor =
            unsafe { validate_native_plugin_descriptor_v1(homekhelper_plugin_descriptor_v1()) }
                .unwrap();
        assert_eq!(descriptor.id, "example.rust-echo");
        assert_eq!(descriptor.name, "Rust SDK Echo");
        assert_eq!(descriptor.version, "1.0.0");
        // SAFETY: the descriptor's lifecycle callbacks point into the loaded test library and
        // have the exact no-argument v1 ABI validated above.
        assert_eq!(unsafe { descriptor.lifecycle.init.unwrap()() }, 0);
        // SAFETY: same validated callback table and lifetime as the init callback above.
        assert_eq!(unsafe { descriptor.lifecycle.start.unwrap()() }, 0);
        // SAFETY: same validated callback table and lifetime as the init callback above.
        assert_eq!(unsafe { descriptor.lifecycle.stop.unwrap()() }, 0);

        // SAFETY: the operations table is static and exported by the SDK macro.
        let operations =
            unsafe { validate_native_plugin_operations_v1(homekhelper_plugin_operations_v1()) }
                .unwrap();
        let operation = b"echo";
        let payload = b"safe-rust-wrapper";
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
        let mut output = [0; 32];
        // SAFETY: all pointers reference correctly sized, live buffers for this call.
        let status = unsafe {
            (operations.invoke)(&request, &mut response, output.as_mut_ptr(), output.len())
        };
        assert_eq!(status, 0);
        assert_eq!(response.status, 0);
        assert_eq!(&output[..response.payload_len], payload);

        let mut invalid_request = request;
        invalid_request.operation = NativeAbiString {
            ptr: std::ptr::null(),
            len: operation.len(),
        };
        // SAFETY: the request/response objects are valid; the null text is intentionally invalid.
        let status = unsafe {
            (operations.invoke)(
                &invalid_request,
                &mut response,
                output.as_mut_ptr(),
                output.len(),
            )
        };
        assert_ne!(status, 0);

        let mut invalid_request = request;
        invalid_request.struct_size -= 1;
        // SAFETY: request/response objects remain valid; only the declared ABI size is invalid.
        let status = unsafe {
            (operations.invoke)(
                &invalid_request,
                &mut response,
                output.as_mut_ptr(),
                output.len(),
            )
        };
        assert_ne!(status, 0);

        let mut invalid_request = request;
        invalid_request.payload.len = MAX_NATIVE_PLUGIN_OPERATION_BYTES + 1;
        // SAFETY: the wrapper rejects the excessive length before dereferencing the payload.
        let status = unsafe {
            (operations.invoke)(
                &invalid_request,
                &mut response,
                output.as_mut_ptr(),
                output.len(),
            )
        };
        assert_ne!(status, 0);

        // SAFETY: all call pointers are live; the output capacity exceeds the ABI cap and is
        // rejected before the output pointer is dereferenced.
        let status = unsafe {
            (operations.invoke)(
                &request,
                &mut response,
                output.as_mut_ptr(),
                MAX_NATIVE_PLUGIN_OPERATION_BYTES + 1,
            )
        };
        assert_ne!(status, 0);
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

        let mut null_empty = descriptor();
        null_empty.name = NativeAbiString {
            ptr: std::ptr::null(),
            len: 0,
        };
        // SAFETY: all non-null fields point to valid static/local memory; the malformed
        // null/empty ABI string must be rejected before constructing a Rust slice.
        assert!(unsafe { validate_native_plugin_descriptor_v1(&null_empty) }.is_err());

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
    fn native_operation_table_requires_an_exact_c_layout() {
        let table = NativePluginOperationsV1 {
            abi_version: NATIVE_PLUGIN_ABI_V1,
            struct_size: std::mem::size_of::<NativePluginOperationsV1>() as u32,
            invoke: Some(operation_success),
        };
        // SAFETY: this local table remains valid for the validation call.
        assert!(unsafe { validate_native_plugin_operations_v1(&table) }.is_ok());

        let incompatible = NativePluginOperationsV1 {
            abi_version: NATIVE_PLUGIN_ABI_V1 + 1,
            ..table
        };
        // SAFETY: this local table remains valid for the validation call.
        assert!(unsafe { validate_native_plugin_operations_v1(&incompatible) }.is_err());

        let incomplete = NativePluginOperationsV1 {
            invoke: None,
            ..table
        };
        // SAFETY: this local table remains valid for the validation call.
        assert!(unsafe { validate_native_plugin_operations_v1(&incomplete) }.is_err());
    }

    #[test]
    fn native_v2_abi_mismatch_is_rejected_before_invoke() {
        V2_INVOKE_CALLS.store(0, Ordering::SeqCst);
        let table = NativePluginOperationsV2 {
            abi_version: NATIVE_PLUGIN_OPERATIONS_ABI_V2 + 1,
            struct_size: std::mem::size_of::<NativePluginOperationsV2>() as u32,
            invoke: Some(operation_v2_counted),
        };
        // SAFETY: the local table is readable for the validator call.
        assert!(unsafe { validate_native_plugin_operations_v2(&table) }.is_err());
        assert_eq!(V2_INVOKE_CALLS.load(Ordering::SeqCst), 0);

        let valid = NativePluginOperationsV2 {
            abi_version: NATIVE_PLUGIN_OPERATIONS_ABI_V2,
            ..table
        };
        // SAFETY: the local table is readable for the validator call.
        let validated = unsafe { validate_native_plugin_operations_v2(&valid) }.unwrap();
        // SAFETY: callback is a test function and the arguments match its contract.
        unsafe {
            (validated.invoke)(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            );
        }
        assert_eq!(V2_INVOKE_CALLS.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn native_v3_operation_table_checks_version_size_and_entrypoint() {
        let valid = NativePluginOperationsV3 {
            abi_version: NATIVE_PLUGIN_OPERATIONS_ABI_V3,
            struct_size: std::mem::size_of::<NativePluginOperationsV3>() as u32,
            invoke: Some(operation_v3_counted),
        };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_operations_v3(&valid) }.is_ok());

        let wrong_version = NativePluginOperationsV3 {
            abi_version: NATIVE_PLUGIN_OPERATIONS_ABI_V3 + 1,
            ..valid
        };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_operations_v3(&wrong_version) }.is_err());

        let wrong_size = NativePluginOperationsV3 {
            struct_size: valid.struct_size - 1,
            ..valid
        };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_operations_v3(&wrong_size) }.is_err());

        let missing_entrypoint = NativePluginOperationsV3 {
            invoke: None,
            ..valid
        };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_operations_v3(&missing_entrypoint) }.is_err());
    }

    #[test]
    fn host_function_table_requires_matching_version_size_and_callbacks() {
        let valid = NativePluginHostFunctionsV1 {
            abi_version: NATIVE_PLUGIN_HOST_ABI_V1,
            struct_size: std::mem::size_of::<NativePluginHostFunctionsV1>() as u32,
            log: Some(native_test_host_log),
        };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_host_functions_v1(&valid) }.is_ok());
        let wrong_version = NativePluginHostFunctionsV1 {
            abi_version: NATIVE_PLUGIN_HOST_ABI_V1 + 1,
            ..valid
        };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_host_functions_v1(&wrong_version) }.is_err());
        let missing_callback = NativePluginHostFunctionsV1 { log: None, ..valid };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_host_functions_v1(&missing_callback) }.is_err());
    }

    #[test]
    fn native_v3_host_table_negotiates_known_capabilities_and_rejects_mismatch() {
        let valid = NativePluginHostFunctionsV2 {
            abi_version: NATIVE_PLUGIN_HOST_ABI_V2,
            struct_size: std::mem::size_of::<NativePluginHostFunctionsV2>() as u32,
            capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_LOG
                | NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME,
            log: Some(native_test_host_log),
            unix_time_ms: Some(native_test_unix_time_ms),
        };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_host_functions_v2(&valid) }.is_ok());

        let missing_time = NativePluginHostFunctionsV2 {
            capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_LOG,
            unix_time_ms: None,
            ..valid
        };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_host_functions_v2(&missing_time) }.is_ok());

        let unknown_capability = NativePluginHostFunctionsV2 {
            capabilities: valid.capabilities | (1 << 63),
            ..valid
        };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_host_functions_v2(&unknown_capability) }.is_err());

        let inconsistent = NativePluginHostFunctionsV2 {
            unix_time_ms: None,
            ..valid
        };
        // SAFETY: local table is readable during validation.
        assert!(unsafe { validate_native_plugin_host_functions_v2(&inconsistent) }.is_err());
    }

    #[test]
    fn native_v3_policy_table_allows_only_explicit_optional_host_services() {
        let authorization = NativePluginAuthorizationTableV1 {
            abi_version: NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
            struct_size: std::mem::size_of::<NativePluginAuthorizationTableV1>() as u32,
            decision_count: 0,
            decisions: std::ptr::null(),
        };
        let auth_only = NativePluginHostFunctionsV3 {
            abi_version: NATIVE_PLUGIN_HOST_ABI_V3,
            struct_size: std::mem::size_of::<NativePluginHostFunctionsV3>() as u32,
            capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS,
            log: None,
            unix_time_ms: None,
            authorization: &authorization,
        };
        // SAFETY: both tables remain readable for the synchronous validation and wrapper.
        let host = unsafe { NativePluginHostApiV3::from_abi(&auth_only) }.unwrap();
        assert!(!host.supports_log());
        assert!(!host.supports_unix_time());
        assert!(host.log(NativePluginLogLevel::Info, "not granted").is_err());
        assert!(host.unix_time_ms().is_err());

        let undeclared_callback = NativePluginHostFunctionsV3 {
            log: Some(native_test_host_log),
            ..auth_only
        };
        // SAFETY: local tables remain readable during validation.
        assert!(unsafe { validate_native_plugin_host_functions_v3(&undeclared_callback) }.is_err());

        let unknown_capability = NativePluginHostFunctionsV3 {
            capabilities: auth_only.capabilities | (1 << 63),
            ..auth_only
        };
        // SAFETY: local tables remain readable during validation.
        assert!(unsafe { validate_native_plugin_host_functions_v3(&unknown_capability) }.is_err());
    }

    unsafe extern "C" fn native_test_unix_time_ms(output: *mut u64) -> i32 {
        if output.is_null() {
            return -1;
        }
        // SAFETY: the caller provides a writable u64 for this synchronous test callback.
        unsafe { *output = 123 };
        0
    }

    unsafe extern "C" fn native_test_host_log(_: u32, _: *const u8, _: usize) -> i32 {
        0
    }

    #[test]
    fn native_operation_response_stays_within_host_buffer() {
        let valid = NativePluginResponseV1 {
            struct_size: std::mem::size_of::<NativePluginResponseV1>() as u32,
            status: 0,
            payload_len: 2,
        };
        assert_eq!(validate_native_plugin_response_v1(valid, 2).unwrap(), 2);
        assert!(validate_native_plugin_response_v1(valid, 1).is_err());
        assert!(
            validate_native_plugin_response_v1(
                NativePluginResponseV1 {
                    struct_size: 0,
                    ..valid
                },
                2,
            )
            .is_err()
        );
    }

    #[test]
    fn native_json_helpers_round_trip_typed_payloads_within_abi_bounds() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Request {
            enabled: bool,
            retries: u32,
        }

        let request: Request = decode_native_json_input(br#"{"enabled":true,"retries":3}"#)
            .expect("decode bounded typed request");
        assert_eq!(
            request,
            Request {
                enabled: true,
                retries: 3,
            }
        );

        let mut output = [0_u8; 64];
        let length = encode_native_json_output(&request, &mut output).unwrap();
        assert_eq!(&output[..length], br#"{"enabled":true,"retries":3}"#);
    }

    #[test]
    fn native_json_operation_helper_runs_typed_handler_within_abi_bounds() {
        #[derive(Deserialize)]
        struct Request {
            value: u32,
        }

        #[derive(Serialize)]
        struct Response {
            doubled: u32,
        }

        let mut output = [0_u8; 32];
        let length = invoke_native_json::<Request, Response, _>(
            br#"{"value":21}"#,
            &mut output,
            |request| {
                Ok(Response {
                    doubled: request.value * 2,
                })
            },
        )
        .expect("typed native operation should succeed");
        assert_eq!(&output[..length], br#"{"doubled":42}"#);

        let mut short_output = [0_u8; 4];
        assert!(
            invoke_native_json::<Request, Response, _>(
                br#"{"value":21}"#,
                &mut short_output,
                |request| Ok(Response {
                    doubled: request.value * 2,
                }),
            )
            .is_err()
        );

        assert!(
            invoke_native_json::<Request, Response, _>(b"invalid", &mut output, |_request| Ok(
                Response { doubled: 0 }
            ),)
            .is_err()
        );
    }

    #[test]
    fn native_json_helpers_reject_invalid_or_oversized_input_and_output() {
        #[derive(Deserialize)]
        struct Request {
            _value: String,
        }

        assert!(decode_native_json_input::<Request>(b"not json").is_err());
        let oversized_input = vec![b' '; MAX_NATIVE_PLUGIN_OPERATION_BYTES + 1];
        assert!(decode_native_json_input::<serde_json::Value>(&oversized_input).is_err());

        let mut too_small = [0_u8; 4];
        assert!(encode_native_json_output(&"response", &mut too_small).is_err());

        let large_response = "x".repeat(MAX_NATIVE_PLUGIN_OPERATION_BYTES);
        let mut maximum_output = vec![0_u8; MAX_NATIVE_PLUGIN_OPERATION_BYTES + 1];
        assert!(encode_native_json_output(&large_response, &mut maximum_output).is_err());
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

    #[test]
    fn declared_operation_schema_accepts_valid_json_and_rejects_adversarial_inputs() {
        let schema = serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["name", "enabled"],
            "properties": {
                "name": {"type": "string"},
                "enabled": {"type": "boolean"},
                "attempts": {"type": "integer"},
                "labels": {"type": "array", "items": {"type": "string"}}
            }
        });
        validate_operation_input_schema(&schema).unwrap();
        validate_operation_input(
            &schema,
            &serde_json::json!({"name":"guest","enabled":true,"attempts":3,"labels":["one"]}),
        )
        .unwrap();
        for input in [
            serde_json::json!({"name":"guest"}),
            serde_json::json!({"name":"guest","enabled":"true"}),
            serde_json::json!({"name":"guest","enabled":true,"extra":1}),
            serde_json::json!({"name":"guest","enabled":true,"labels":"not-an-array"}),
        ] {
            assert!(
                validate_operation_input(&schema, &input).is_err(),
                "{input}"
            );
        }
    }

    #[test]
    fn declared_integer_formats_enforce_signedness_and_wit_widths() {
        let schema = serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "signed": {"type": "integer", "format": "int8"},
                "unsigned": {"type": "integer", "format": "uint32"},
                "wide": {"type": "integer", "format": "uint64"},
                "default_signed": {"type": "integer"}
            }
        });
        validate_operation_input_schema(&schema).unwrap();
        for input in [
            serde_json::json!({"signed": -128, "unsigned": 0, "wide": u64::MAX}),
            serde_json::json!({"signed": 127, "unsigned": 4_294_967_295u64, "wide": 9}),
        ] {
            validate_operation_input(&schema, &input).unwrap();
        }
        for input in [
            serde_json::json!({"signed": -129}),
            serde_json::json!({"signed": 128}),
            serde_json::json!({"unsigned": -1}),
            serde_json::json!({"unsigned": 4_294_967_296u64}),
            serde_json::json!({"wide": -1}),
            serde_json::json!({"default_signed": 9_223_372_036_854_775_808u64}),
        ] {
            assert!(
                validate_operation_input(&schema, &input).is_err(),
                "{input}"
            );
        }
        let invalid_format = serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"name": {"type": "string", "format": "int32"}}
        });
        assert!(validate_operation_input_schema(&invalid_format).is_err());
    }

    #[test]
    fn declared_float32_format_rejects_values_outside_the_wit_range() {
        let schema = serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "value": {"type": "number", "format": "float32"}
            }
        });
        validate_operation_input_schema(&schema).unwrap();
        validate_operation_input(&schema, &serde_json::json!({"value": f32::MAX})).unwrap();
        validate_operation_input(&schema, &serde_json::json!({"value": -f32::MAX})).unwrap();
        assert!(validate_operation_input(&schema, &serde_json::json!({"value": 3.5e38})).is_err());
        assert!(
            validate_operation_input_schema(&serde_json::json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {"value": {"type": "number", "format": "float16"}}
            }))
            .is_err()
        );
    }

    #[test]
    fn declared_operation_schema_validates_bounded_nested_objects() {
        let schema = serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["endpoint"],
            "properties": {
                "endpoint": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["host"],
                    "properties": {
                        "host": {"type": "string"},
                        "port": {"type": "integer"}
                    }
                }
            }
        });
        validate_operation_input_schema(&schema).unwrap();
        validate_operation_input(
            &schema,
            &serde_json::json!({"endpoint":{"host":"node.local","port":443}}),
        )
        .unwrap();
        for input in [
            serde_json::json!({}),
            serde_json::json!({"endpoint":{"port":443}}),
            serde_json::json!({"endpoint":{"host":"node.local","unknown":true}}),
            serde_json::json!({"endpoint":{"host":false}}),
        ] {
            assert!(
                validate_operation_input(&schema, &input).is_err(),
                "{input}"
            );
        }
        let open_nested_object = serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "endpoint": {
                    "type": "object",
                    "properties": {"host": {"type": "string"}}
                }
            }
        });
        assert!(validate_operation_input_schema(&open_nested_object).is_err());
    }

    #[test]
    fn declared_operation_schema_enforces_shared_nested_object_limits() {
        fn nested_schema(depth: usize) -> serde_json::Value {
            if depth == 0 {
                serde_json::json!({"type":"string"})
            } else {
                serde_json::json!({
                    "type":"object",
                    "additionalProperties":false,
                    "required":["child"],
                    "properties":{"child":nested_schema(depth - 1)}
                })
            }
        }

        let schema_at_depth = |depth| {
            serde_json::json!({
                "type":"object",
                "additionalProperties":false,
                "required":["nested"],
                "properties":{"nested":nested_schema(depth)}
            })
        };
        validate_operation_input_schema(&schema_at_depth(MAX_OPERATION_INPUT_OBJECT_DEPTH))
            .unwrap();
        assert!(
            validate_operation_input_schema(&schema_at_depth(MAX_OPERATION_INPUT_OBJECT_DEPTH + 1))
                .is_err()
        );

        let too_many_properties = serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "properties": (0..=MAX_OPERATION_INPUT_OBJECT_PROPERTIES)
                .map(|index| (format!("field_{index}"), serde_json::json!({"type":"string"})))
                .collect::<serde_json::Map<_, _>>()
        });
        assert!(validate_operation_input_schema(&too_many_properties).is_err());
    }

    #[test]
    fn declared_operation_string_enum_is_bounded_and_rejects_unknown_values() {
        let schema = serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "required":["mode"],
            "properties":{"mode":{"type":"string","enum":["read-only","read-write"]}}
        });
        validate_operation_input_schema(&schema).unwrap();
        validate_operation_input(&schema, &serde_json::json!({"mode":"read-only"})).unwrap();
        assert!(validate_operation_input(&schema, &serde_json::json!({"mode":"root"})).is_err());
        for values in [
            serde_json::json!([]),
            serde_json::json!(["same", "same"]),
            serde_json::json!(["x".repeat(129)]),
            serde_json::json!((0..33).map(|i| format!("v{i}")).collect::<Vec<_>>()),
            serde_json::json!(["string", 1]),
        ] {
            let schema = serde_json::json!({
                "type":"object",
                "additionalProperties":false,
                "properties":{"mode":{"type":"string","enum":values}}
            });
            assert!(
                validate_operation_input_schema(&schema).is_err(),
                "{schema}"
            );
        }
        let invalid = serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "properties":{"mode":{"type":"integer","enum":["one"]}}
        });
        assert!(validate_operation_input_schema(&invalid).is_err());
    }

    #[test]
    fn declared_operation_schema_rejects_open_or_unbounded_schema_constructs() {
        for schema in [
            serde_json::json!({"type":"object","properties":{},"additionalProperties":true}),
            serde_json::json!({"type":"object","properties":{"nested":{"type":"object"}},"additionalProperties":false}),
            serde_json::json!({"type":"object","properties":{"text":{"type":"string","pattern":".*"}},"additionalProperties":false}),
            serde_json::json!({"type":"object","properties":{},"additionalProperties":false,"$ref":"#/definitions/anything"}),
        ] {
            assert!(
                validate_operation_input_schema(&schema).is_err(),
                "{schema}"
            );
        }
    }

    #[test]
    fn declared_operation_schema_bounds_strings_arrays_and_schema_size() {
        let schema = serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "properties":{
                "text":{"type":"string"},
                "items":{"type":"array","items":{"type":"integer"}}
            }
        });
        assert!(
            validate_operation_input(&schema, &serde_json::json!({"text":"x".repeat(65_537)}))
                .is_err()
        );
        assert!(
            validate_operation_input(&schema, &serde_json::json!({"items":vec![1; 4097]})).is_err()
        );

        let oversized_schema = serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "properties":{"x":{"type":"string","description":"x".repeat(65_537)}}
        });
        assert!(validate_operation_input_schema(&oversized_schema).is_err());
    }

    #[test]
    fn declared_operation_schema_accepts_one_bounded_nested_array_level() {
        let schema = serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "required":["matrix"],
            "properties":{"matrix":{"type":"array","items":{"type":"array","items":{"type":"integer","format":"uint16"}}}}
        });
        validate_operation_input_schema(&schema).unwrap();
        validate_operation_input(
            &schema,
            &serde_json::json!({"matrix":[[0, 65535], [], [4]]}),
        )
        .unwrap();
        assert!(
            validate_operation_input(&schema, &serde_json::json!({"matrix":[[65536]]})).is_err()
        );
        assert!(
            validate_operation_input(&schema, &serde_json::json!({"matrix":[["not-a-number"]]}))
                .is_err()
        );

        let too_deep = serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "properties":{"matrix":{"type":"array","items":{"type":"array","items":{"type":"array","items":{"type":"integer"}}}}}
        });
        assert!(validate_operation_input_schema(&too_deep).is_err());
    }

    #[test]
    fn declared_operation_schema_supports_arrays_of_closed_objects() {
        let schema = serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "required":["endpoints"],
            "properties":{
                "endpoints":{
                    "type":"array",
                    "items":{
                        "type":"object",
                        "additionalProperties":false,
                        "required":["host", "port"],
                        "properties":{
                            "host":{"type":"string"},
                            "port":{"type":"integer", "format":"uint16"}
                        }
                    }
                }
            }
        });
        validate_operation_input_schema(&schema).unwrap();
        validate_operation_input(
            &schema,
            &serde_json::json!({"endpoints":[{"host":"nas.local", "port":8443}]}),
        )
        .unwrap();
        for invalid in [
            serde_json::json!({"endpoints":[{"host":"nas.local"}]}),
            serde_json::json!({"endpoints":[{"host":"nas.local", "port":8443, "admin":true}]}),
        ] {
            assert!(validate_operation_input(&schema, &invalid).is_err());
        }

        let open_item = serde_json::json!({
            "type":"object",
            "additionalProperties":true,
            "properties":{"host":{"type":"string"}}
        });
        let open_array_schema = serde_json::json!({
            "type":"object",
            "additionalProperties":false,
            "properties":{"endpoints":{"type":"array", "items":open_item}}
        });
        assert!(validate_operation_input_schema(&open_array_schema).is_err());
    }

    #[test]
    fn invocation_authorization_table_is_bounded_and_rejects_conflicts() {
        let decisions = (0..MAX_INVOCATION_AUTHORIZATION_DECISIONS).map(|index| {
            InvocationAuthorizationDecision {
                resource: format!("app:{index}"),
                action: "app.view".into(),
                allowed: index % 2 == 0,
            }
        });
        let context =
            InvocationContext::new(Subject::bootstrap_admin(), Arc::new(AllowNoneAuthorizer))
                .with_authorized_decisions(decisions)
                .unwrap();
        assert_eq!(
            context.authorized_decisions().len(),
            MAX_INVOCATION_AUTHORIZATION_DECISIONS
        );

        let too_many = (0..=MAX_INVOCATION_AUTHORIZATION_DECISIONS).map(|index| {
            InvocationAuthorizationDecision {
                resource: format!("app:{index}"),
                action: "app.view".into(),
                allowed: true,
            }
        });
        assert!(context.clone().with_authorized_decisions(too_many).is_err());

        let conflicting = [
            InvocationAuthorizationDecision {
                resource: "app:media".into(),
                action: "app.view".into(),
                allowed: true,
            },
            InvocationAuthorizationDecision {
                resource: "app:media".into(),
                action: "app.view".into(),
                allowed: false,
            },
        ];
        assert!(context.with_authorized_decisions(conflicting).is_err());
    }

    #[test]
    fn wasm_resource_bindings_reject_bad_json_pointers_and_duplicates() {
        let valid = WasmPluginResourceBinding {
            json_pointer: "/share_id".into(),
            resource_prefix: "share:".into(),
            action: "share.connect".into(),
        };
        assert!(validate_wasm_resource_bindings(std::slice::from_ref(&valid)).is_ok());

        let mut invalid_pointer = valid.clone();
        invalid_pointer.json_pointer = "/bad~escape".into();
        assert!(validate_wasm_resource_bindings(&[invalid_pointer]).is_err());

        assert!(validate_wasm_resource_bindings(&[valid.clone(), valid]).is_err());
    }

    #[test]
    fn native_operation_contracts_reject_bad_json_pointers() {
        let contract = NativePluginOperationContract {
            operation: PluginOperation {
                id: "inspect".into(),
                title: "Inspect".into(),
                description: "Inspect an app".into(),
                kind: OperationKind::Query,
                capability: "app.view".into(),
                input_example: serde_json::json!({"app_id": "media"}),
            },
            host_capabilities: Vec::new(),
            primary_resource: Some(NativePluginResourceBinding {
                json_pointer: "/bad~escape".into(),
                resource_prefix: "app:".into(),
                action: "app.view".into(),
            }),
            authorization_requirements: Vec::new(),
        };

        assert!(validate_native_plugin_operation_contracts(&[contract]).is_err());
    }

    struct AllowNoneAuthorizer;

    #[async_trait]
    impl InvocationAuthorizer for AllowNoneAuthorizer {
        async fn can(&self, _resource: &str, _action: &str) -> Result<bool> {
            Ok(false)
        }
    }

    #[test]
    fn native_authorization_abi_table_validates_and_preserves_unicode_resources() {
        let resource = "file:/media/été";
        let action = "file.read";
        let decision = NativePluginAuthorizationDecisionV1 {
            resource: NativeAbiString::borrowed_utf8(resource),
            action: NativeAbiString::borrowed_utf8(action),
            allowed: 1,
        };
        let table = NativePluginAuthorizationTableV1 {
            abi_version: NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
            struct_size: std::mem::size_of::<NativePluginAuthorizationTableV1>() as u32,
            decision_count: 1,
            decisions: &decision,
        };
        // SAFETY: every table pointer references live stack storage for the duration of validation.
        let decoded = unsafe { validate_native_plugin_authorization_table_v1(&table) }.unwrap();
        assert_eq!(decoded[0].resource, resource);
        assert!(decoded[0].allowed);

        let invalid = NativePluginAuthorizationDecisionV1 {
            allowed: 2,
            ..decision
        };
        let invalid_table = NativePluginAuthorizationTableV1 {
            decisions: &invalid,
            ..table
        };
        // SAFETY: the invalid-value case still points to a live, readable stack entry.
        assert!(unsafe { validate_native_plugin_authorization_table_v1(&invalid_table) }.is_err());

        let empty = NativePluginAuthorizationTableV1 {
            decision_count: 0,
            decisions: std::ptr::null(),
            ..table
        };
        assert!(
            // SAFETY: the empty table has no decision pointers to dereference.
            unsafe { validate_native_plugin_authorization_table_v1(&empty) }
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn native_v3_sdk_lookup_denies_absent_and_explicitly_denied_resources() {
        unsafe extern "C" fn log_noop(_: u32, _: *const u8, _: usize) -> i32 {
            NATIVE_PLUGIN_CALLBACK_OK_V1
        }
        unsafe extern "C" fn time_noop(output: *mut u64) -> i32 {
            if output.is_null() {
                return NATIVE_PLUGIN_CALLBACK_ERROR_V1;
            }
            // SAFETY: the callback contract guarantees a writable output pointer.
            unsafe { *output = 1 };
            NATIVE_PLUGIN_CALLBACK_OK_V1
        }

        let resource = "app:media";
        let action = "app.view";
        let denied_resource = "share:private";
        let denied_action = "share.connect";
        let entries = [
            NativePluginAuthorizationDecisionV1 {
                resource: NativeAbiString::borrowed_utf8(resource),
                action: NativeAbiString::borrowed_utf8(action),
                allowed: 1,
            },
            NativePluginAuthorizationDecisionV1 {
                resource: NativeAbiString::borrowed_utf8(denied_resource),
                action: NativeAbiString::borrowed_utf8(denied_action),
                allowed: 0,
            },
        ];
        let authorization = NativePluginAuthorizationTableV1 {
            abi_version: NATIVE_PLUGIN_AUTHORIZATION_TABLE_ABI_V1,
            struct_size: std::mem::size_of::<NativePluginAuthorizationTableV1>() as u32,
            decision_count: entries.len() as u32,
            decisions: entries.as_ptr(),
        };
        let host = NativePluginHostFunctionsV3 {
            abi_version: NATIVE_PLUGIN_HOST_ABI_V3,
            struct_size: std::mem::size_of::<NativePluginHostFunctionsV3>() as u32,
            capabilities: NATIVE_PLUGIN_HOST_CAPABILITY_LOG
                | NATIVE_PLUGIN_HOST_CAPABILITY_UNIX_TIME
                | NATIVE_PLUGIN_HOST_CAPABILITY_AUTHORIZATION_DECISIONS,
            log: Some(log_noop),
            unix_time_ms: Some(time_noop),
            authorization: &authorization,
        };
        // SAFETY: host, strings, entries and nested byte ranges remain alive for this callback.
        let api = unsafe { NativePluginHostApiV3::from_abi(&host) }.unwrap();
        assert!(api.can(resource, action));
        assert!(!api.can(denied_resource, denied_action));
        assert!(!api.can("app:unlisted", action));
    }
}
