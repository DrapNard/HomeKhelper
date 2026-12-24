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
    let decoded: super::generated_enum_input::AccessRequest = serde_json::from_str(&json).unwrap();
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
    let input = super::decode_json::<super::generated_integer_input::IntegerInput>(json.as_bytes())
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
            super::decode_json::<super::generated_integer_input::IntegerInput>(invalid.as_bytes())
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

    let value = alloc::string::String::from_utf8(alloc::vec![b'x'; MAX_INVOCATION_BYTES]).unwrap();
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
