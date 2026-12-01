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
mod tests {
    extern crate alloc;

    use super::generated_operation_result::OperationResult;
    use super::{
        Capability, GUEST_API_VERSION, HostAuthorizationError, HostLogError, HostStateError,
        INVOCATION_ABI_VERSION, LogLevel, MAX_AUTHORIZATION_ACTION_BYTES,
        MAX_AUTHORIZATION_RESOURCE_BYTES, MAX_HOST_LOG_BYTES, MAX_INVOCATION_BYTES,
        MAX_PLUGIN_STATE_VALUE_BYTES, can, decode_plugin_state_json, decode_plugin_state_string,
        decode_state_get_result, encode_plugin_state_json, has_capability, host_api_version,
        invocation_abi_version, is_host_compatible, is_invocation_abi_compatible, log, pack_result,
        unpack_result, validate_authorization_query,
    };

    #[test]
    fn native_host_stub_fails_closed() {
        assert_eq!(host_api_version(), 0);
        assert_eq!(invocation_abi_version(), 0);
        assert!(!is_host_compatible());
        assert!(!is_invocation_abi_compatible());
        assert!(!has_capability(Capability::PluginState));
        assert_eq!(
            log(LogLevel::Info, "guest initialized"),
            Err(HostLogError::IncompatibleHost)
        );
        assert_eq!(
            can("file:/private", "file.read"),
            Err(HostAuthorizationError::IncompatibleHost)
        );
    }

    #[test]
    fn authorization_resource_and_action_inputs_are_bounded_and_control_free() {
        assert_eq!(
            validate_authorization_query("file:/private", "file.read"),
            Ok(())
        );
        assert_eq!(
            validate_authorization_query("", "file.read"),
            Err(HostAuthorizationError::InvalidRequest)
        );
        assert_eq!(
            validate_authorization_query(
                &"r".repeat(MAX_AUTHORIZATION_RESOURCE_BYTES + 1),
                "file.read"
            ),
            Err(HostAuthorizationError::InvalidRequest)
        );
        assert_eq!(
            validate_authorization_query(
                "file:/private",
                &"a".repeat(MAX_AUTHORIZATION_ACTION_BYTES + 1)
            ),
            Err(HostAuthorizationError::InvalidRequest)
        );
        assert_eq!(
            validate_authorization_query("file:/private", "file.read\n"),
            Err(HostAuthorizationError::InvalidRequest)
        );
    }

    #[test]
    fn state_get_rejects_host_lengths_larger_than_the_guest_buffer() {
        assert_eq!(
            decode_state_get_result(5, 4),
            Err(HostStateError::HostFailure)
        );
        assert_eq!(decode_state_get_result(4, 4), Ok(Some(4)));
        assert_eq!(decode_state_get_result(-2, 4), Ok(None));
        assert_eq!(
            decode_state_get_result(-3, 4),
            Err(HostStateError::BufferTooSmall)
        );
    }

    #[test]
    fn state_get_string_decodes_only_the_reported_utf8_bytes() {
        assert_eq!(
            decode_plugin_state_string(alloc::vec![b'o', b'k', 0, 0], 2),
            Ok(alloc::string::String::from("ok"))
        );
        assert_eq!(
            decode_plugin_state_string(alloc::vec![0xff], 1),
            Err(HostStateError::HostFailure)
        );
        assert_eq!(
            decode_plugin_state_string(alloc::vec![b'o'], 2),
            Err(HostStateError::HostFailure)
        );
    }

    #[test]
    fn capability_ids_match_the_v1_contract() {
        assert_eq!(GUEST_API_VERSION, 1);
        assert_eq!(INVOCATION_ABI_VERSION, 2);
        assert_eq!(MAX_INVOCATION_BYTES, 64 * 1024);
        assert_eq!(Capability::PluginState as i32, 1);
        assert_eq!(Capability::Notifications as i32, 2);
        assert_eq!(Capability::Logging as i32, 3);
        assert_eq!(MAX_HOST_LOG_BYTES, 4096);
    }

    #[test]
    fn plugin_state_json_helpers_round_trip_generated_records_with_strict_bounds() {
        let record = OperationResult {
            json: alloc::string::String::from(r#"{"status":"ready"}"#),
        };
        let encoded = encode_plugin_state_json(&record).expect("record fits one state value");
        let decoded: OperationResult =
            decode_plugin_state_json(&encoded).expect("generated record decodes");
        assert_eq!(decoded, record);
        assert_eq!(
            decode_plugin_state_json::<OperationResult>(b"not-json"),
            Err(HostStateError::InvalidJson)
        );

        let oversized = OperationResult {
            json: alloc::string::String::from_utf8(alloc::vec![b'x'; MAX_PLUGIN_STATE_VALUE_BYTES])
                .unwrap(),
        };
        assert_eq!(
            encode_plugin_state_json(&oversized),
            Err(HostStateError::ValueTooLong)
        );
        assert_eq!(
            decode_plugin_state_json::<OperationResult>(&alloc::vec![
                b' ';
                MAX_PLUGIN_STATE_VALUE_BYTES + 1
            ]),
            Err(HostStateError::ValueTooLong)
        );
    }

    #[test]
    fn invocation_result_round_trips_pointer_and_length_without_sign_extension() {
        let packed = pack_result(0xfedc_ba98, 64 * 1024);
        assert_eq!(unpack_result(packed), (0xfedc_ba98, 64 * 1024));
    }

    #[test]
    fn generated_wit_guest_input_compiles_and_round_trips_json() {
        let input = super::generated_operation_input::OperationInput {
            payload: alloc::string::String::from("{\"query\":\"select 1\"}"),
        };
        let json = serde_json::to_string(&input).unwrap();
        assert_eq!(json, r#"{"payload":"{\"query\":\"select 1\"}"}"#);
        let decoded: super::generated_operation_input::OperationInput =
            serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, input);
    }

    #[test]
    fn generated_wit_guest_result_compiles_and_round_trips_json() {
        let result = super::generated_operation_result::OperationResult {
            json: alloc::string::String::from(r#"{"component_tree":{"type":"card"}}"#),
        };
        let json = serde_json::to_string(&result).unwrap();
        assert_eq!(
            json,
            r#"{"json":"{\"component_tree\":{\"type\":\"card\"}}"}"#
        );
        let decoded: super::generated_operation_result::OperationResult =
            serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, result);
        assert!(
            serde_json::from_str::<super::generated_operation_result::OperationResult>(
                r#"{"json":"{}","extra":true}"#
            )
            .is_err()
        );
    }

    #[test]
    fn generated_wit_enum_input_compiles_and_round_trips_json() {
        let input = super::generated_enum_input::AccessRequest {
            fallback: Some(super::generated_enum_input::Fallback::ReadOnly),
            mode: super::generated_enum_input::Mode::ReadWrite,
        };
        let json = serde_json::to_string(&input).unwrap();
        assert_eq!(json, r#"{"fallback":"read-only","mode":"read-write"}"#);
        let decoded: super::generated_enum_input::AccessRequest =
            serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, input);
        assert!(
            serde_json::from_str::<super::generated_enum_input::AccessRequest>(
                r#"{"fallback":"admin","mode":"read-write"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn generated_wit_integer_guest_binding_round_trips_all_widths_and_bounds() {
        let json = r#"{"signed-byte":-128,"signed-word":-32768,"signed-long":-2147483648,"signed-wide":-9223372036854775808,"unsigned-byte":255,"unsigned-word":65535,"unsigned-long":4294967295,"unsigned-wide":18446744073709551615,"maybe":0,"samples":[0,65535]}"#;
        let input =
            super::decode_json::<super::generated_integer_input::IntegerInput>(json.as_bytes())
                .expect("valid WIT integer boundaries decode into their exact guest widths");
        assert_eq!(input.signed_byte, i8::MIN);
        assert_eq!(input.signed_word, i16::MIN);
        assert_eq!(input.signed_long, i32::MIN);
        assert_eq!(input.signed_wide, i64::MIN);
        assert_eq!(input.unsigned_byte, u8::MAX);
        assert_eq!(input.unsigned_word, u16::MAX);
        assert_eq!(input.unsigned_long, u32::MAX);
        assert_eq!(input.unsigned_wide, u64::MAX);
        assert_eq!(input.maybe, Some(0));
        assert_eq!(input.samples, alloc::vec![0, u16::MAX]);

        for invalid in [
            json.replace("\"signed-byte\":-128", "\"signed-byte\":-129"),
            json.replace("\"unsigned-byte\":255", "\"unsigned-byte\":256"),
            json.replace(
                "\"unsigned-wide\":18446744073709551615",
                "\"unsigned-wide\":18446744073709551616",
            ),
        ] {
            assert!(
                super::decode_json::<super::generated_integer_input::IntegerInput>(
                    invalid.as_bytes()
                )
                .is_err(),
                "out-of-range generated WIT guest input must be rejected: {invalid}"
            );
        }
    }

    #[test]
    fn generated_optional_wit_fields_decode_when_omitted() {
        let input: super::generated_optional_input::OptionalInput =
            serde_json::from_str(r#"{"name":"backup"}"#).unwrap();
        assert_eq!(input.name, "backup");
        assert_eq!(input.retries, None);
        assert_eq!(input.tags, None);
        let round_trip = serde_json::to_string(&input).unwrap();
        assert_eq!(
            round_trip,
            r#"{"name":"backup","retries":null,"tags":null}"#
        );
    }

    #[test]
    fn generated_nested_wit_lists_round_trip_bounded_guest_json() {
        let input = super::generated_nested_list_input::NestedListInput {
            optional_batches: Some(alloc::vec![
                alloc::vec![alloc::string::String::from("first")],
                alloc::vec![],
            ]),
            rows: alloc::vec![alloc::vec![0, u16::MAX], alloc::vec![]],
        };
        let encoded = super::encode_json(&input).expect("nested typed input is under the limit");
        let decoded: super::generated_nested_list_input::NestedListInput =
            super::decode_json(&encoded).expect("generated nested list JSON should decode");
        assert_eq!(decoded, input);

        let omitted: super::generated_nested_list_input::NestedListInput =
            super::decode_json(br#"{"rows":[[0,65535],[]]}"#)
                .expect("optional nested-list field can be omitted");
        assert_eq!(omitted.optional_batches, None);
        assert_eq!(
            omitted.rows,
            alloc::vec![alloc::vec![0, u16::MAX], alloc::vec![]]
        );
    }

    #[test]
    fn bounded_json_helpers_round_trip_generated_guest_types() {
        let input = super::generated_operation_input::OperationInput {
            payload: alloc::string::String::from(r#"{"operation":"list"}"#),
        };
        let encoded = super::encode_json(&input).unwrap();
        assert!(encoded.len() <= MAX_INVOCATION_BYTES);
        let decoded: super::generated_operation_input::OperationInput =
            super::decode_json(&encoded).unwrap();
        assert_eq!(decoded, input);

        let result = super::generated_operation_result::OperationResult {
            json: alloc::string::String::from(r#"{"ok":true}"#),
        };
        let encoded = super::encode_json(&result).unwrap();
        let decoded: super::generated_operation_result::OperationResult =
            super::decode_json(&encoded).unwrap();
        assert_eq!(decoded, result);
    }

    #[test]
    fn bounded_json_helpers_reject_invalid_and_oversized_payloads() {
        assert_eq!(
            super::decode_json::<super::generated_operation_input::OperationInput>(b"{"),
            Err(super::JsonPayloadError::InvalidJson)
        );
        let oversized = alloc::vec![b' '; MAX_INVOCATION_BYTES + 1];
        assert_eq!(
            super::decode_json::<super::generated_operation_input::OperationInput>(&oversized),
            Err(super::JsonPayloadError::TooLarge)
        );

        let value =
            alloc::string::String::from_utf8(alloc::vec![b'x'; MAX_INVOCATION_BYTES]).unwrap();
        assert_eq!(
            super::encode_json(&value),
            Err(super::JsonPayloadError::TooLarge)
        );
    }

    #[test]
    fn plugin_state_sdk_fails_closed_in_native_builds_and_validates_keys() {
        let mut output = [0u8; 16];
        assert_eq!(
            super::state_get("valid-key", &mut output),
            Err(super::HostStateError::IncompatibleHost)
        );
        assert_eq!(
            super::state_set("../escape", "value"),
            Err(super::HostStateError::InvalidKey)
        );
        let large_value = alloc::string::String::from_utf8(alloc::vec![b'x'; 4097]).unwrap();
        assert_eq!(
            super::state_set("valid", &large_value),
            Err(super::HostStateError::ValueTooLong)
        );
        assert_eq!(
            super::state_delete(""),
            Err(super::HostStateError::InvalidKey)
        );
    }
}
