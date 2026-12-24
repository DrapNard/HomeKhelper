#![no_std]

//! Tiny `no_std` guest bindings for HomeKhelper's WASM plugin contract.
//!
//! The guest can query the host contract version, ask whether a capability was explicitly
//! granted for the current invocation, and use bounded plugin-private state when granted. These
//! calls do not expose filesystem, network, subprocess, clock, randomness, or secret access.

extern crate alloc;

#[cfg(test)]
extern crate self as homekhelper_wasm_sdk;

/// Serde with allocation support for generated guest binding types. The SDK disables serde's
/// default `std` feature so derived request/response types remain usable in no-std guests.
pub use serde;

mod ui;
pub use ui::{
    BadgeTone, Component, ComponentTreeError, FormField, FormFieldType, SelectOption,
    StackDirection, TabItem, TextTone, encode_component_tree_result,
};

/// Optional canonical-ABI bindings for the component-model `plugin-ui` WIT world.
#[cfg(feature = "component-model")]
pub mod component_model;

/// Error returned when an operation JSON payload is invalid or exceeds the host ABI limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonPayloadError {
    /// The input or serialized output exceeded [`MAX_INVOCATION_BYTES`].
    TooLarge,
    /// The input was not valid JSON for the requested type.
    InvalidJson,
    /// The value could not be represented as JSON.
    SerializationFailed,
}

/// Decodes a bounded JSON operation input into a generated or handwritten guest type.
///
/// The host applies the same byte limit before copying input to guest memory. This helper repeats
/// the check at the SDK boundary so guest code can safely use it when called in native tests or
/// through another compatible host.
pub fn decode_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, JsonPayloadError> {
    if bytes.len() > MAX_INVOCATION_BYTES {
        return Err(JsonPayloadError::TooLarge);
    }
    serde_json::from_slice(bytes).map_err(|_| JsonPayloadError::InvalidJson)
}

/// Serializes an operation result as JSON and enforces the host ABI output limit.
///
/// The returned vector must be copied into guest linear memory before calling [`pack_result`].
/// Guests remain subject to the runtime's memory and fuel limits while serializing.
pub fn encode_json<T: serde::Serialize>(
    value: &T,
) -> Result<alloc::vec::Vec<u8>, JsonPayloadError> {
    let bytes = serde_json::to_vec(value).map_err(|_| JsonPayloadError::SerializationFailed)?;
    if bytes.len() > MAX_INVOCATION_BYTES {
        return Err(JsonPayloadError::TooLarge);
    }
    Ok(bytes)
}

/// Version of the guest contract supported by this SDK.
pub const GUEST_API_VERSION: i32 = 1;
/// Version of the bounded JSON request/result ABI used by plugin operations.
pub const INVOCATION_ABI_VERSION: i32 = 2;
/// Maximum UTF-8 JSON input or output size supported by one invocation.
pub const MAX_INVOCATION_BYTES: usize = 64 * 1024;
/// Maximum UTF-8 key length for persistent plugin state.
pub const MAX_PLUGIN_STATE_KEY_BYTES: usize = 128;
/// Maximum UTF-8 value length for persistent plugin state.
pub const MAX_PLUGIN_STATE_VALUE_BYTES: usize = 4096;
/// Maximum UTF-8 resource length accepted by a central authorization query.
pub const MAX_AUTHORIZATION_RESOURCE_BYTES: usize = 512;
/// Maximum ASCII action length accepted by a central authorization query.
pub const MAX_AUTHORIZATION_ACTION_BYTES: usize = 128;

/// Packs a guest-memory pointer and length into the `i64` returned by an operation export.
/// The low 32 bits hold the pointer and the high 32 bits hold the length.
pub const fn pack_result(pointer: u32, length: u32) -> i64 {
    (((length as u64) << 32) | pointer as u64) as i64
}

/// Decodes the packed pointer and length returned by an operation export.
pub const fn unpack_result(result: i64) -> (u32, u32) {
    let packed = result as u64;
    (packed as u32, (packed >> 32) as u32)
}

/// Capabilities currently understood by the host. Numeric values are part of the versioned ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Capability {
    /// Bounded plugin-private key/value state. Values are UTF-8 strings.
    PluginState = 1,
    /// Reserved for compatibility; no notification host operation is currently available.
    Notifications = 2,
    /// Bounded diagnostic messages. The host still rejects calls unless this grant is active.
    Logging = 3,
}

/// Stable diagnostic levels shared with the versioned host logging import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

/// A rejected bounded host logging call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostLogError {
    IncompatibleHost,
    CapabilityDenied,
    MessageTooLong,
    InvalidMessage,
}

/// A rejected bounded plugin-state host call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostStateError {
    IncompatibleHost,
    CapabilityDenied,
    InvalidKey,
    InvalidJson,
    SerializationFailed,
    ValueTooLong,
    BufferTooSmall,
    QuotaExceeded,
    HostFailure,
}

/// A rejected invocation-scoped query to the central HomeKhelper authorizer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostAuthorizationError {
    IncompatibleHost,
    InvalidRequest,
    Unavailable,
    TooManyRequests,
}

/// Maximum UTF-8 message length for a single host logging call.
pub const MAX_HOST_LOG_BYTES: usize = 4096;

#[cfg(target_arch = "wasm32")]
mod host {
    #[link(wasm_import_module = "homekhelper")]
    unsafe extern "C" {
        #[link_name = "host_api_version"]
        pub(super) fn host_api_version() -> i32;

        #[link_name = "capability_granted"]
        pub(super) fn capability_granted(capability: i32) -> i32;

        #[link_name = "can"]
        pub(super) fn can(
            resource_pointer: i32,
            resource_length: i32,
            action_pointer: i32,
            action_length: i32,
        ) -> i32;

        #[link_name = "invocation_abi_version"]
        pub(super) fn invocation_abi_version() -> i32;

        #[link_name = "log"]
        pub(super) fn log(level: i32, message_pointer: i32, message_length: i32) -> i32;

        #[link_name = "state_get"]
        pub(super) fn state_get(
            key_pointer: i32,
            key_length: i32,
            value_pointer: i32,
            value_capacity: i32,
        ) -> i32;

        #[link_name = "state_set"]
        pub(super) fn state_set(
            key_pointer: i32,
            key_length: i32,
            value_pointer: i32,
            value_length: i32,
        ) -> i32;

        #[link_name = "state_delete"]
        pub(super) fn state_delete(key_pointer: i32, key_length: i32) -> i32;
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    // Native builds of the SDK are useful for host-side unit tests and docs. They deliberately
    // behave as an unconnected host; grants can never be fabricated outside the WASM runtime.
    pub(super) unsafe fn host_api_version() -> i32 {
        0
    }

    pub(super) unsafe fn capability_granted(_: i32) -> i32 {
        0
    }

    pub(super) unsafe fn can(_: i32, _: i32, _: i32, _: i32) -> i32 {
        -2
    }

    pub(super) unsafe fn invocation_abi_version() -> i32 {
        0
    }

    pub(super) unsafe fn log(_: i32, _: i32, _: i32) -> i32 {
        -1
    }

    pub(super) unsafe fn state_get(_: i32, _: i32, _: i32, _: i32) -> i32 {
        -1
    }

    pub(super) unsafe fn state_set(_: i32, _: i32, _: i32, _: i32) -> i32 {
        -1
    }

    pub(super) unsafe fn state_delete(_: i32, _: i32) -> i32 {
        -1
    }
}

/// Returns the version of the host contract for this invocation.
pub fn host_api_version() -> i32 {
    // SAFETY: the runtime links this exact import with the documented `() -> i32` signature.
    // Native builds use a local fail-closed stub instead.
    unsafe { host::host_api_version() }
}

/// Returns true only when the host implements this SDK's required ABI revision.
pub fn is_host_compatible() -> bool {
    host_api_version() == GUEST_API_VERSION
}

/// Returns the bounded operation input/result ABI supported by the current host.
pub fn invocation_abi_version() -> i32 {
    // SAFETY: the runtime links this exact import with the documented `() -> i32` signature.
    // Native builds use a local fail-closed stub instead.
    unsafe { host::invocation_abi_version() }
}

/// Returns whether the host supports this SDK's bounded JSON operation ABI.
///
/// This is separate from [`is_host_compatible`]: the guest API version controls capability
/// discovery, while the invocation ABI controls the `alloc` plus `(i32, i32) -> i64` operation
/// contract. Component-model guests use their own WIT-defined call boundary.
pub fn is_invocation_abi_compatible() -> bool {
    invocation_abi_version() == INVOCATION_ABI_VERSION
}

/// Returns whether the host granted a known capability to this invocation.
///
/// A false result is returned for an incompatible host or any unknown future numeric result.
/// The host still performs authorization on each real service call; this query is only suitable
/// for deciding whether to render or offer an optional feature.
// TODO(plugins): expand generated WIT v3 guest host bindings and signed package test coverage.
pub fn has_capability(capability: Capability) -> bool {
    // SAFETY: the runtime links this exact import with the documented `(i32) -> i32` signature.
    // Native builds use a local fail-closed stub instead.
    is_host_compatible() && unsafe { host::capability_granted(capability as i32) == 1 }
}

/// Ask the central authorizer whether the authenticated subject for this invocation may perform
/// `action` on `resource`. The host binds the subject; guest code cannot choose it. Missing host
/// authority, invalid requests, and policy failures are errors and never imply access.
pub fn can(resource: &str, action: &str) -> Result<bool, HostAuthorizationError> {
    if !is_host_compatible() {
        return Err(HostAuthorizationError::IncompatibleHost);
    }
    validate_authorization_query(resource, action)?;
    let resource_length =
        i32::try_from(resource.len()).map_err(|_| HostAuthorizationError::InvalidRequest)?;
    let action_length =
        i32::try_from(action.len()).map_err(|_| HostAuthorizationError::InvalidRequest)?;
    // SAFETY: immutable UTF-8 slices remain alive for this synchronous bounded callback. The
    // runtime repeats memory-range and string validation before consulting the central policy.
    match unsafe {
        host::can(
            resource.as_ptr() as usize as i32,
            resource_length,
            action.as_ptr() as usize as i32,
            action_length,
        )
    } {
        1 => Ok(true),
        0 => Ok(false),
        -1 => Err(HostAuthorizationError::InvalidRequest),
        -3 => Err(HostAuthorizationError::TooManyRequests),
        _ => Err(HostAuthorizationError::Unavailable),
    }
}

fn validate_authorization_query(
    resource: &str,
    action: &str,
) -> Result<(), HostAuthorizationError> {
    if resource.is_empty()
        || resource.len() > MAX_AUTHORIZATION_RESOURCE_BYTES
        || resource.chars().any(char::is_control)
        || action.is_empty()
        || action.len() > MAX_AUTHORIZATION_ACTION_BYTES
        || !action.is_ascii()
        || action.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(HostAuthorizationError::InvalidRequest);
    }
    Ok(())
}

/// Send one bounded diagnostic message to HomeKhelper's tracing sink.
///
/// This host call requires the signed manifest grant `logging` for every invocation. The
/// capability query is only a convenience; the host independently enforces the grant and rejects
/// invalid levels, control characters, empty input, and messages over 4 KiB.
pub fn log(level: LogLevel, message: &str) -> Result<(), HostLogError> {
    if !is_host_compatible() {
        return Err(HostLogError::IncompatibleHost);
    }
    if !has_capability(Capability::Logging) {
        return Err(HostLogError::CapabilityDenied);
    }
    if message.is_empty() || message.chars().any(char::is_control) {
        return Err(HostLogError::InvalidMessage);
    }
    if message.len() > MAX_HOST_LOG_BYTES {
        return Err(HostLogError::MessageTooLong);
    }
    let length = i32::try_from(message.len()).map_err(|_| HostLogError::MessageTooLong)?;
    // SAFETY: the imported callback borrows this UTF-8 message synchronously and the host
    // validates the capability again before reading the pointer and length.
    let status = unsafe { host::log(level as i32, message.as_ptr() as usize as i32, length) };
    if status == 0 {
        Ok(())
    } else {
        Err(HostLogError::CapabilityDenied)
    }
}

/// Read one UTF-8 value from state scoped to this plugin and authenticated HomeKhelper user.
///
/// The key must contain 1–128 ASCII letters, digits, `.`, `_`, or `-`. Values are limited to
/// 4096 bytes. At most 64 keys and 32 KiB total value bytes are stored for each plugin/user pair.
/// Pass a sufficiently large output buffer; when it is too small, no bytes are copied and
/// [`HostStateError::BufferTooSmall`] is returned. The host independently checks the signed
/// `plugin.state` grant on every call.
pub fn state_get(key: &str, output: &mut [u8]) -> Result<Option<usize>, HostStateError> {
    validate_state_key(key)?;
    if !is_host_compatible() {
        return Err(HostStateError::IncompatibleHost);
    }
    if !has_capability(Capability::PluginState) {
        return Err(HostStateError::CapabilityDenied);
    }
    let output_capacity = output.len().min(MAX_PLUGIN_STATE_VALUE_BYTES);
    let output = &mut output[..output_capacity];
    let key_length = i32::try_from(key.len()).map_err(|_| HostStateError::InvalidKey)?;
    let output_capacity =
        i32::try_from(output.len()).map_err(|_| HostStateError::BufferTooSmall)?;
    // SAFETY: both buffers remain alive and writable for this synchronous callback. The host
    // checks their ranges against the exported linear memory before reading or writing them.
    let result = unsafe {
        host::state_get(
            key.as_ptr() as usize as i32,
            key_length,
            output.as_mut_ptr() as usize as i32,
            output_capacity,
        )
    };
    decode_state_get_result(result, output.len())
}

/// Read one UTF-8 state value into an owned string.
///
/// This convenience uses an allocation bounded by [`MAX_PLUGIN_STATE_VALUE_BYTES`]. Use
/// [`state_get`] directly when the guest avoids allocation or already owns a reusable buffer.
/// The host still checks the signed `plugin.state` grant and the `plugin.state.read` ACL.
pub fn state_get_string(key: &str) -> Result<Option<alloc::string::String>, HostStateError> {
    let mut output = alloc::vec![0; MAX_PLUGIN_STATE_VALUE_BYTES];
    let Some(length) = state_get(key, &mut output)? else {
        return Ok(None);
    };
    decode_plugin_state_string(output, length).map(Some)
}

fn decode_plugin_state_string(
    mut output: alloc::vec::Vec<u8>,
    length: usize,
) -> Result<alloc::string::String, HostStateError> {
    if length > output.len() {
        return Err(HostStateError::HostFailure);
    }
    output.truncate(length);
    alloc::string::String::from_utf8(output).map_err(|_| HostStateError::HostFailure)
}

fn decode_state_get_result(
    result: i32,
    output_capacity: usize,
) -> Result<Option<usize>, HostStateError> {
    match result {
        -1 => Err(HostStateError::CapabilityDenied),
        -2 => Ok(None),
        -3 => Err(HostStateError::BufferTooSmall),
        length if length >= 0 => {
            let length = length as usize;
            if length > output_capacity {
                return Err(HostStateError::HostFailure);
            }
            Ok(Some(length))
        }
        _ => Err(HostStateError::HostFailure),
    }
}

/// Store one UTF-8 value in state scoped to this plugin and authenticated HomeKhelper user.
pub fn state_set(key: &str, value: &str) -> Result<(), HostStateError> {
    validate_state_key(key)?;
    if value.len() > MAX_PLUGIN_STATE_VALUE_BYTES {
        return Err(HostStateError::ValueTooLong);
    }
    if !is_host_compatible() {
        return Err(HostStateError::IncompatibleHost);
    }
    if !has_capability(Capability::PluginState) {
        return Err(HostStateError::CapabilityDenied);
    }
    let key_length = i32::try_from(key.len()).map_err(|_| HostStateError::InvalidKey)?;
    let value_length = i32::try_from(value.len()).map_err(|_| HostStateError::ValueTooLong)?;
    // SAFETY: both immutable UTF-8 slices stay alive for this synchronous callback; the host
    // checks their ranges against the exported linear memory before reading them.
    let status = unsafe {
        host::state_set(
            key.as_ptr() as usize as i32,
            key_length,
            value.as_ptr() as usize as i32,
            value_length,
        )
    };
    match status {
        0 => Ok(()),
        -1 => Err(HostStateError::CapabilityDenied),
        -2 => Err(HostStateError::QuotaExceeded),
        _ => Err(HostStateError::HostFailure),
    }
}

/// Delete one key from persistent plugin/user-private state. Missing keys are a successful no-op.
pub fn state_delete(key: &str) -> Result<(), HostStateError> {
    validate_state_key(key)?;
    if !is_host_compatible() {
        return Err(HostStateError::IncompatibleHost);
    }
    if !has_capability(Capability::PluginState) {
        return Err(HostStateError::CapabilityDenied);
    }
    let key_length = i32::try_from(key.len()).map_err(|_| HostStateError::InvalidKey)?;
    // SAFETY: the immutable key slice remains alive for this synchronous callback; the host
    // checks its range against the exported linear memory before reading it.
    let status = unsafe { host::state_delete(key.as_ptr() as usize as i32, key_length) };
    match status {
        0 => Ok(()),
        -1 => Err(HostStateError::CapabilityDenied),
        _ => Err(HostStateError::HostFailure),
    }
}

/// Load one persistent plugin-state value as a generated or handwritten serde type.
///
/// This convenience allocates a fixed 4 KiB buffer, matching the host's per-value maximum.
/// The host still scopes the key to the active plugin and authenticated user and checks the
/// signed `plugin.state` grant on every invocation.
pub fn state_get_json<T: serde::de::DeserializeOwned>(
    key: &str,
) -> Result<Option<T>, HostStateError> {
    let mut output = alloc::vec![0; MAX_PLUGIN_STATE_VALUE_BYTES];
    let Some(length) = state_get(key, &mut output)? else {
        return Ok(None);
    };
    decode_plugin_state_json(&output[..length]).map(Some)
}

/// Store a generated or handwritten serde value as one bounded persistent plugin-state value.
pub fn state_set_json<T: serde::Serialize>(key: &str, value: &T) -> Result<(), HostStateError> {
    let encoded = encode_plugin_state_json(value)?;
    let value = core::str::from_utf8(&encoded).map_err(|_| HostStateError::SerializationFailed)?;
    state_set(key, value)
}

fn encode_plugin_state_json<T: serde::Serialize>(
    value: &T,
) -> Result<alloc::vec::Vec<u8>, HostStateError> {
    let encoded = serde_json::to_vec(value).map_err(|_| HostStateError::SerializationFailed)?;
    if encoded.len() > MAX_PLUGIN_STATE_VALUE_BYTES {
        return Err(HostStateError::ValueTooLong);
    }
    Ok(encoded)
}

fn decode_plugin_state_json<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, HostStateError> {
    if bytes.len() > MAX_PLUGIN_STATE_VALUE_BYTES {
        return Err(HostStateError::ValueTooLong);
    }
    serde_json::from_slice(bytes).map_err(|_| HostStateError::InvalidJson)
}

fn validate_state_key(key: &str) -> Result<(), HostStateError> {
    if key.is_empty()
        || key.len() > MAX_PLUGIN_STATE_KEY_BYTES
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(HostStateError::InvalidKey);
    }
    Ok(())
}

#[cfg(test)]
mod generated_operation_input {
    include!("generated_operation_input.rs");
}

#[cfg(test)]
mod generated_operation_result {
    include!("generated_operation_result.rs");
}

#[cfg(test)]
mod generated_optional_input {
    include!("generated_optional_input.rs");
}

#[cfg(test)]
mod generated_enum_input {
    include!("generated_enum_input.rs");
}

#[cfg(test)]
mod generated_integer_input {
    include!("generated_integer_input.rs");
}

#[cfg(test)]
mod generated_nested_list_input {
    include!("generated_nested_list_input.rs");
}

#[cfg(test)]
mod tests;
