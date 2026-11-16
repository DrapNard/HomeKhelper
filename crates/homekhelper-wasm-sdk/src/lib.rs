#![no_std]

//! Tiny `no_std` guest bindings for HomeKhelper's WASM plugin contract.
//!
//! The guest can query the host contract version and ask whether a capability was explicitly
//! granted for the current invocation. These queries do not themselves expose filesystem,
//! network, subprocess, clock, randomness, or secret access.

extern crate alloc;

#[cfg(test)]
extern crate self as homekhelper_wasm_sdk;

/// Serde with allocation support for generated guest binding types. The SDK disables serde's
/// default `std` feature so derived request/response types remain usable in no-std guests.
pub use serde;

mod ui;
pub use ui::{
    BadgeTone, Component, ComponentTreeError, FormField, FormFieldType, StackDirection, TabItem,
    TextTone, encode_component_tree_result,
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
    /// Reserved for a future explicit plugin-state host operation.
    PluginState = 1,
    /// Reserved for a future explicit notification host operation.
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

        #[link_name = "invocation_abi_version"]
        pub(super) fn invocation_abi_version() -> i32;

        #[link_name = "log"]
        pub(super) fn log(level: i32, message_pointer: i32, message_length: i32) -> i32;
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

    pub(super) unsafe fn invocation_abi_version() -> i32 {
        0
    }

    pub(super) unsafe fn log(_: i32, _: i32, _: i32) -> i32 {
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
mod tests {
    extern crate alloc;

    use super::{
        Capability, GUEST_API_VERSION, HostLogError, INVOCATION_ABI_VERSION, LogLevel,
        MAX_HOST_LOG_BYTES, MAX_INVOCATION_BYTES, has_capability, host_api_version,
        invocation_abi_version, is_host_compatible, is_invocation_abi_compatible, log, pack_result,
        unpack_result,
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
}
