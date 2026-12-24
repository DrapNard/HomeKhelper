use super::{generate_record, validate_ui_input_schema, write_new_pair};
use std::{
    fs,
    sync::atomic::{AtomicU64, Ordering},
};

fn temporary_directory() -> std::path::PathBuf {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "homekhelper-corec-wit-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&path).unwrap();
    path
}

#[test]
fn generates_no_std_rust_types_and_closed_json_schema_from_wit() {
    let wit = include_str!("../../../../crates/homekhelper-wasm-sdk/wit/homekhelper-guest.wit");
    let (rust, schema) = generate_record(wit, "operation-input").unwrap();
    assert_eq!(
        rust,
        include_str!("../../../../crates/homekhelper-wasm-sdk/src/generated_operation_input.rs")
    );
    assert_eq!(
        schema.as_slice(),
        &include_bytes!("../../../../crates/homekhelper-wasm-sdk/src/operation-input.schema.json")
            [..]
    );
    assert!(rust.contains("pub struct OperationInput"));
    assert!(rust.contains("pub payload: String"));
    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["required"][0], "payload");
    assert_eq!(schema["properties"]["payload"]["type"], "string");
}

#[test]
fn generates_the_wit_operation_result_binding_and_schema_fixture() {
    let wit = include_str!("../../../../crates/homekhelper-wasm-sdk/wit/homekhelper-guest.wit");
    let (rust, schema) = generate_record(wit, "operation-result").unwrap();
    assert_eq!(
        rust,
        include_str!("../../../../crates/homekhelper-wasm-sdk/src/generated_operation_result.rs")
    );
    assert_eq!(
        schema.as_slice(),
        &include_bytes!("../../../../crates/homekhelper-wasm-sdk/src/operation-result.schema.json")
            [..]
    );
}

#[test]
fn resolves_named_type_aliases_to_ui_compatible_input_bindings() {
    let wit = include_str!("../../../../crates/homekhelper-wasm-sdk/wit/alias-input.wit");
    let (rust, schema) = generate_record(wit, "operation-input").unwrap();
    assert_eq!(
        rust,
        include_str!("../../../../crates/homekhelper-wasm-sdk/src/generated_alias_input.rs")
    );
    let generated_schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    let expected_schema: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../crates/homekhelper-wasm-sdk/src/alias-input.schema.json"
    ))
    .unwrap();
    assert_eq!(generated_schema, expected_schema);
    assert_eq!(
        generated_schema["required"],
        serde_json::json!(["name", "tags", "mode"])
    );
    validate_ui_input_schema(&schema).unwrap();

    let nested = br#"{"type":"object","additionalProperties":false,"properties":{"endpoint":{"type":"object","additionalProperties":false,"properties":{"host":{"type":"string"}}}},"required":["endpoint"]}"#;
    validate_ui_input_schema(nested).unwrap();
}

#[test]
fn generates_bounded_nested_object_bindings_schema_and_ui_fixture() {
    let wit = include_str!("../../../../crates/homekhelper-wasm-sdk/wit/nested-input.wit");
    let (rust, schema) = generate_record(wit, "operation-input").unwrap();
    assert_eq!(
        rust,
        include_str!("../../../../crates/homekhelper-wasm-sdk/src/generated_nested_input.rs")
    );
    assert!(rust.contains("pub struct OperationInputPrimaryTls"));
    assert!(rust.contains("pub struct OperationInputSecondaryTls"));
    assert!(!rust.contains("pub struct Tls {"));
    let generated_schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    let expected_schema: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../crates/homekhelper-wasm-sdk/src/nested-input.schema.json"
    ))
    .unwrap();
    assert_eq!(generated_schema, expected_schema);
    assert_eq!(generated_schema["required"], serde_json::json!(["primary"]));
    assert_eq!(
        generated_schema["properties"]["primary"]["required"],
        serde_json::json!(["host"])
    );
    assert_eq!(
        generated_schema["properties"]["primary"]["properties"]["tls"]["required"],
        serde_json::json!(["enabled"])
    );
    validate_ui_input_schema(&schema).unwrap();

    let too_deep = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "one": {"type":"object", "additionalProperties":false, "properties": {
                "two": {"type":"object", "additionalProperties":false, "properties": {
                    "three": {"type":"object", "additionalProperties":false, "properties": {
                        "four": {"type":"object", "additionalProperties":false, "properties": {
                            "five": {"type":"object", "additionalProperties":false, "properties": {}}
                        }, "required": []}
                    }, "required": []}
                }, "required": []}
            }, "required": []}
        },
        "required": []
    });
    assert!(validate_ui_input_schema(&serde_json::to_vec(&too_deep).unwrap()).is_err());
}

#[test]
fn generates_one_bounded_nested_wit_list_and_rejects_deeper_lists() {
    let wit = "package x:y; interface i { record input { matrix: list<list<u16>>, } }";
    let (rust, schema) = generate_record(wit, "input").unwrap();
    assert!(rust.contains("pub matrix: Vec<Vec<u16>>"), "{rust}");
    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(schema["properties"]["matrix"]["type"], "array");
    assert_eq!(schema["properties"]["matrix"]["items"]["type"], "array");
    assert_eq!(
        schema["properties"]["matrix"]["items"]["items"]["format"],
        "uint16"
    );
    homekhelper_plugin_api::validate_operation_input_schema(&schema).unwrap();
    assert!(validate_ui_input_schema(&serde_json::to_vec(&schema).unwrap()).is_err());

    for wit in [
        "package x:y; interface i { record input { data: option<option<string>>, } }",
        "package x:y; interface i { record input { data: list<list<list<string>>>, } }",
        "package x:y; interface i { record input { data: list<option<string>>, } }",
        "package x:y; interface i { record input { data: option<string, } }",
    ] {
        assert!(generate_record(wit, "input").is_err());
    }
}

#[test]
fn generates_optional_wit_fields_as_optional_json_properties_and_rust_options() {
    let wit = "package x:y; interface i { record optional-input { name: string, tags: option<list<string>>, retries: option<s64>, } }";
    let (rust, schema) = generate_record(wit, "optional-input").unwrap();
    assert_eq!(
        rust,
        include_str!("../../../../crates/homekhelper-wasm-sdk/src/generated_optional_input.rs")
    );
    assert!(rust.contains("pub name: String"));
    assert!(rust.contains("pub tags: Option<Vec<String>>"));
    assert!(rust.contains("pub retries: Option<i64>"));
    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(schema["required"], serde_json::json!(["name"]));
    assert_eq!(schema["properties"]["tags"]["type"], "array");
    assert_eq!(schema["properties"]["retries"]["type"], "integer");
    assert!(homekhelper_plugin_api::validate_operation_input_schema(&schema).is_ok());
}

#[test]
fn generates_bounded_wit_enum_fields_and_optional_enum_bindings() {
    let wit = include_str!("../../../../crates/homekhelper-wasm-sdk/wit/enum-guest.wit");
    let (rust, schema) = generate_record(wit, "access-request").unwrap();
    assert_eq!(
        rust,
        include_str!("../../../../crates/homekhelper-wasm-sdk/src/generated_enum_input.rs")
    );
    assert_eq!(
        schema.as_slice(),
        &include_bytes!("../../../../crates/homekhelper-wasm-sdk/src/enum-input.schema.json")[..]
    );
    assert!(rust.contains("pub enum Mode {"));
    assert!(rust.contains("pub mode: Mode"));
    assert!(rust.contains("pub fallback: Option<Fallback>"));
    assert!(rust.contains("#[serde(rename = \"read-only\")]\n    ReadOnly,"));
    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(schema["required"], serde_json::json!(["mode"]));
    assert_eq!(
        schema["properties"]["mode"]["enum"],
        serde_json::json!(["read-only", "read-write"])
    );
    assert_eq!(schema["properties"]["fallback"]["type"], "string");
    assert!(
        generate_record(
            "package x:y; interface i { enum mode { read, read, } record input { value: mode, } }",
            "input"
        )
        .is_err()
    );
}

#[test]
fn generates_primitive_array_schema_and_guest_collection_type() {
    let wit = "package x:y; interface i { record input { tags: list<string>, retries: s64, } }";
    let (rust, schema) = generate_record(wit, "Input").unwrap();
    assert!(rust.contains("pub tags: Vec<String>"));
    assert!(rust.contains("pub retries: i64"));
    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(schema["properties"]["tags"]["items"]["type"], "string");
    assert_eq!(schema["properties"]["retries"]["type"], "integer");
}

#[test]
fn generated_nested_list_guest_binding_and_schema_match_fixtures() {
    let wit = include_str!("../../../../crates/homekhelper-wasm-sdk/wit/nested-list-input.wit");
    let (rust, schema) = generate_record(wit, "nested-list-input").unwrap();
    assert_eq!(
        rust,
        include_str!("../../../../crates/homekhelper-wasm-sdk/src/generated_nested_list_input.rs")
    );
    assert_eq!(
        schema.as_slice(),
        &include_bytes!(
            "../../../../crates/homekhelper-wasm-sdk/src/nested-list-input.schema.json"
        )[..]
    );
    let schema_value: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    homekhelper_plugin_api::validate_operation_input_schema(&schema_value).unwrap();
    assert!(validate_ui_input_schema(&schema).is_err());
}

#[test]
fn generates_bounded_record_array_bindings_and_schema() {
    let wit = "package x:y; interface i { record endpoint { host: string, port: u16, } record input { endpoints: list<endpoint>, optional-endpoints: option<list<endpoint>>, } }";
    let (rust, schema) = generate_record(wit, "input").unwrap();
    assert!(rust.contains("pub struct EndpointsItem {"), "{rust}");
    assert!(rust.contains("pub endpoints: Vec<EndpointsItem>"));
    assert!(rust.contains("pub optional_endpoints: Option<Vec<OptionalEndpointsItem>>"));
    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(schema["required"], serde_json::json!(["endpoints"]));
    assert_eq!(schema["properties"]["endpoints"]["type"], "array");
    assert_eq!(
        schema["properties"]["endpoints"]["items"]["properties"]["port"]["format"],
        "uint16"
    );
    validate_ui_input_schema(&serde_json::to_vec(&schema).unwrap()).unwrap();
}

#[test]
fn generates_exact_signed_and_unsigned_wit_integer_bindings() {
    let wit = "package x:y; interface i { record input { signed-byte: s8, signed-word: s16, signed-long: s32, signed-wide: s64, unsigned-byte: u8, unsigned-word: u16, unsigned-long: u32, unsigned-wide: u64, maybe: option<u8>, samples: list<u16>, } }";
    let (rust, schema) = generate_record(wit, "input").unwrap();
    for field in [
        "pub signed_byte: i8",
        "pub signed_word: i16",
        "pub signed_long: i32",
        "pub signed_wide: i64",
        "pub unsigned_byte: u8",
        "pub unsigned_word: u16",
        "pub unsigned_long: u32",
        "pub unsigned_wide: u64",
        "pub maybe: Option<u8>",
        "pub samples: Vec<u16>",
    ] {
        assert!(rust.contains(field), "missing generated field {field}");
    }
    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(schema["properties"]["signed-byte"]["format"], "int8");
    assert_eq!(schema["properties"]["signed-wide"]["format"], "int64");
    assert_eq!(schema["properties"]["unsigned-long"]["format"], "uint32");
    assert_eq!(schema["properties"]["samples"]["items"]["format"], "uint16");
    homekhelper_plugin_api::validate_operation_input_schema(&schema).unwrap();
    homekhelper_plugin_api::validate_operation_input(
        &schema,
        &serde_json::json!({
            "signed-byte": -128,
            "signed-word": 32767,
            "signed-long": -2147483648,
            "signed-wide": i64::MAX,
            "unsigned-byte": 255,
            "unsigned-word": 65535,
            "unsigned-long": 4294967295u64,
            "unsigned-wide": u64::MAX,
            "samples": [0, 65535]
        }),
    )
    .unwrap();
    assert!(
        homekhelper_plugin_api::validate_operation_input(
            &schema,
            &serde_json::json!({"unsigned-byte": -1}),
        )
        .is_err()
    );
    assert!(
        homekhelper_plugin_api::validate_operation_input(
            &schema,
            &serde_json::json!({"signed-byte": 128}),
        )
        .is_err()
    );
}

#[test]
fn generates_exact_wit_float32_guest_bindings_and_ui_schema() {
    let wit = "package x:y; interface i { record input { weight: f32, weights: list<f32>, precise: f64, } }";
    let (rust, schema) = generate_record(wit, "input").unwrap();
    assert!(rust.contains("pub weight: f32"), "{rust}");
    assert!(rust.contains("pub weights: Vec<f32>"), "{rust}");
    assert!(rust.contains("pub precise: f64"), "{rust}");
    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(schema["properties"]["weight"]["format"], "float32");
    assert_eq!(
        schema["properties"]["weights"]["items"]["format"],
        "float32"
    );
    validate_ui_input_schema(&serde_json::to_vec(&schema).unwrap()).unwrap();
}

#[test]
fn generates_sdk_wit_integer_fixture_with_exact_guest_widths() {
    let wit = include_str!("../../../../crates/homekhelper-wasm-sdk/wit/integer-input.wit");
    let (rust, schema) = generate_record(wit, "integer-input").unwrap();
    assert_eq!(
        rust,
        include_str!("../../../../crates/homekhelper-wasm-sdk/src/generated_integer_input.rs")
    );
    assert_eq!(
        schema.as_slice(),
        &include_bytes!("../../../../crates/homekhelper-wasm-sdk/src/integer-input.schema.json")[..]
    );
    for field in [
        "pub signed_byte: i8",
        "pub signed_word: i16",
        "pub signed_long: i32",
        "pub signed_wide: i64",
        "pub unsigned_byte: u8",
        "pub unsigned_word: u16",
        "pub unsigned_long: u32",
        "pub unsigned_wide: u64",
        "pub maybe: Option<u8>",
        "pub samples: Vec<u16>",
    ] {
        assert!(
            rust.contains(field),
            "missing generated integer type {field}"
        );
    }
    homekhelper_plugin_api::validate_operation_input_schema(
        &serde_json::from_slice(&schema).expect("fixture is valid JSON"),
    )
    .expect("generated integer schema is accepted by the plugin input validator");
}

#[test]
fn generates_unicode_scalar_bindings_and_rejects_multi_scalar_values() {
    let wit = "package x:y; interface i { record input { initial: char, optional-mark: option<char>, marks: list<char>, } }";
    let (rust, schema) = generate_record(wit, "input").unwrap();
    assert!(rust.contains("pub initial: char"), "{rust}");
    assert!(rust.contains("pub optional_mark: Option<char>"), "{rust}");
    assert!(rust.contains("pub marks: Vec<char>"), "{rust}");

    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(schema["properties"]["initial"]["format"], "char");
    assert_eq!(schema["properties"]["optional-mark"]["format"], "char");
    assert_eq!(schema["properties"]["marks"]["items"]["format"], "char");
    validate_ui_input_schema(&serde_json::to_vec(&schema).unwrap()).unwrap();

    homekhelper_plugin_api::validate_operation_input(
        &schema,
        &serde_json::json!({"initial":"🦀", "optional-mark":"é", "marks":["x", "𝄞"]}),
    )
    .unwrap();
    for invalid in [
        serde_json::json!({"initial":"ab"}),
        serde_json::json!({"initial":""}),
        serde_json::json!({"initial":"a", "marks":["too long"]}),
    ] {
        assert!(
            homekhelper_plugin_api::validate_operation_input(&schema, &invalid).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn generates_enum_array_schema_guest_type_and_host_validation() {
    let wit = "package x:y; interface i { enum permission { view, edit, } record input { permissions: list<permission>, } }";
    let (rust, schema) = generate_record(wit, "input").unwrap();
    assert!(rust.contains("pub enum PermissionsItem {"));
    assert!(rust.contains("pub permissions: Vec<PermissionsItem>"));
    assert!(rust.contains("#[serde(rename = \"view\")]\n    View,"));
    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(
        schema,
        serde_json::json!({
            "title": "input",
            "type": "object",
            "additionalProperties": false,
            "required": ["permissions"],
            "properties": {
                "permissions": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["view", "edit"]}
                }
            }
        })
    );
    homekhelper_plugin_api::validate_operation_input_schema(&schema).unwrap();
    homekhelper_plugin_api::validate_operation_input(
        &schema,
        &serde_json::json!({"permissions":["view", "edit"]}),
    )
    .unwrap();
    assert!(
        homekhelper_plugin_api::validate_operation_input(
            &schema,
            &serde_json::json!({"permissions":["admin"]}),
        )
        .is_err()
    );
}

#[test]
fn generates_bounded_nested_named_wit_records_for_guest_and_host() {
    let wit = "package x:y; interface i { enum transport { tcp, udp, } record endpoint { host: string, port: option<s64>, transport: transport, } record operation-input { endpoint: endpoint, backup-endpoint: option<endpoint>, } }";
    let (rust, schema) = generate_record(wit, "operation-input").unwrap();
    assert!(rust.contains("pub struct OperationInputEndpoint {"));
    assert!(rust.contains("pub struct OperationInputBackupEndpoint {"));
    assert!(rust.contains("pub enum OperationInputEndpointTransport {"));
    assert!(rust.contains("pub endpoint: OperationInputEndpoint"));
    assert!(rust.contains("pub backup_endpoint: Option<OperationInputBackupEndpoint>"));
    let schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
    assert_eq!(schema["properties"]["endpoint"]["type"], "object");
    assert_eq!(
        schema["properties"]["endpoint"]["required"],
        serde_json::json!(["host", "transport"])
    );
    assert_eq!(
        schema["properties"]["endpoint"]["properties"]["transport"]["enum"],
        serde_json::json!(["tcp", "udp"])
    );
    assert!(homekhelper_plugin_api::validate_operation_input_schema(&schema).is_ok());
    homekhelper_plugin_api::validate_operation_input(
        &schema,
        &serde_json::json!({
            "endpoint": {"host": "server.local", "transport": "tcp", "port": 443},
            "backup-endpoint": {"host": "backup.local", "transport": "udp"}
        }),
    )
    .unwrap();
    assert!(
        homekhelper_plugin_api::validate_operation_input(
            &schema,
            &serde_json::json!({"endpoint":{"host":"server.local","transport":"icmp"}})
        )
        .is_err()
    );
    assert!(
        homekhelper_plugin_api::validate_operation_input(
            &schema,
            &serde_json::json!({"endpoint":{"host":"server.local","transport":"tcp","extra":1}})
        )
        .is_err()
    );
}

#[test]
fn rejects_recursive_and_excessively_deep_named_wit_records() {
    let recursive = "package x:y; interface i { record recursive { child: option<recursive>, } }";
    assert!(generate_record(recursive, "recursive").is_err());

    let deep = "package x:y; interface i { record a { child: b, } record b { child: c, } record c { child: d, } record d { child: e, } record e { child: f, } record f { child: g, } record g { child: h, } record h { child: i, } record i { child: j, } record j { value: string, } }";
    assert!(generate_record(deep, "a").is_err());
}

#[test]
fn rejects_ambiguous_record_selectors_after_normalization() {
    let wit = "package x:y; interface i { record input-data { value: string, } record inputdata { value: string, } }";
    assert!(generate_record(wit, "input-data").is_err());
}

#[test]
fn output_pair_is_no_overwrite_and_rolls_back_partial_publication() {
    let directory = temporary_directory();
    let rust_path = directory.join("input.rs");
    let schema_path = directory.join("schema.json");
    write_new_pair(&rust_path, b"type Input = ();", &schema_path, b"{}").unwrap();
    assert!(write_new_pair(&rust_path, b"changed", &schema_path, b"changed").is_err());
    assert_eq!(fs::read(&rust_path).unwrap(), b"type Input = ();");
    assert_eq!(fs::read(&schema_path).unwrap(), b"{}");
    fs::remove_file(rust_path).unwrap();
    fs::remove_file(schema_path).unwrap();

    let schema_path = directory.join("existing.json");
    fs::write(&schema_path, b"keep").unwrap();
    let rust_path = directory.join("partial.rs");
    assert!(write_new_pair(&rust_path, b"partial", &schema_path, b"replace").is_err());
    assert!(!rust_path.exists());
    assert_eq!(fs::read(schema_path).unwrap(), b"keep");
    fs::remove_dir_all(directory).unwrap();
}
