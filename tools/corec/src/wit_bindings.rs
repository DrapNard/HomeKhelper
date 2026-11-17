//! Fail-closed WIT record binding and operation-schema generator for the flat core-Wasm JSON ABI.
//!
//! This is deliberately a parser for a small source subset, not a WebAssembly component parser.
//! It extracts named WIT records composed of primitive fields, optional fields, lists of
//! primitives or simple WIT enums, and bounded acyclic references to named WIT records.

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

pub fn generate_record(wit: &str, requested: &str) -> Result<(String, Vec<u8>)> {
    let tokens = tokenize(wit)?;
    let requested = normalize_type_name(requested)?;
    let enums = parse_enums(&tokens)?;
    let record_names = parse_record_names(&tokens)?;
    if record_names.iter().any(|name| enums.contains_key(name)) {
        bail!("WIT enum and record names must be unique")
    }
    let records = parse_records(&tokens, &enums, &record_names)?;
    let records: BTreeMap<_, _> = records
        .into_iter()
        .map(|record| (record.name.clone(), record))
        .collect();
    let mut matching_records = records.values().filter(|record| {
        normalize_type_name(&record.name).is_ok_and(|normalized| normalized == requested)
    });
    let record = matching_records
        .next()
        .with_context(|| format!("WIT record {requested:?} was not found"))?;
    if matching_records.next().is_some() {
        bail!("WIT record selector {requested:?} is ambiguous after normalization")
    }
    let schema = record_schema(&record.name, &records, &mut BTreeSet::new(), 0)?;
    let schema_bytes = serde_json::to_vec_pretty(&schema)?;
    let source = super::schema_bindings::generate_rust_value(&schema)?;
    Ok((source, schema_bytes))
}

fn record_schema(
    name: &str,
    records: &BTreeMap<String, WitRecord>,
    visiting: &mut BTreeSet<String>,
    depth: usize,
) -> Result<Value> {
    if depth > 8 {
        bail!("nested WIT records exceed the supported depth")
    }
    if !visiting.insert(name.to_owned()) {
        bail!("recursive WIT record references are not supported")
    }
    let record = records
        .get(name)
        .with_context(|| format!("referenced WIT record {name:?} was not found"))?;
    let mut properties = Map::new();
    let mut required = Vec::new();
    for (field, ty) in &record.fields {
        let (field_type, is_required) = match ty {
            ValueType::Optional(inner) => (inner.as_ref(), false),
            field_type => (field_type, true),
        };
        properties.insert(
            field.clone(),
            value_type_schema(field_type, records, visiting, depth)?,
        );
        if is_required {
            required.push(Value::String(field.clone()));
        }
    }
    visiting.remove(name);
    Ok(json!({
        // Keep the WIT spelling as the schema title. The shared Rust generator performs the
        // kebab-case to CamelCase conversion once; pre-normalizing here would collapse word
        // boundaries (for example, `operation-input` into `Operationinput`).
        "title": record.name,
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties,
    }))
}

/// Create both outputs without replacing existing paths. If the second publication fails, remove
/// the first file only when this call created it, so a partial generator run leaves no half-pair.
pub fn write_new_pair(
    rust_path: &Path,
    rust: &[u8],
    schema_path: &Path,
    schema: &[u8],
) -> Result<()> {
    if rust_path == schema_path {
        bail!("WIT Rust output and JSON Schema output must be different paths")
    }
    super::schema_bindings::write_new_file(rust_path, rust)?;
    if let Err(error) = super::schema_bindings::write_new_file(schema_path, schema) {
        let _ = fs::remove_file(rust_path);
        return Err(error).context("publish WIT JSON Schema output");
    }
    Ok(())
}

struct WitRecord {
    name: String,
    fields: Vec<(String, ValueType)>,
}

fn parse_enums(tokens: &[String]) -> Result<BTreeMap<String, Vec<String>>> {
    let mut enums = BTreeMap::new();
    let mut cursor = 0;
    while cursor < tokens.len() {
        if tokens[cursor] != "enum" {
            cursor += 1;
            continue;
        }
        let name = tokens
            .get(cursor + 1)
            .context("WIT enum is missing its name")?
            .clone();
        validate_wit_identifier(&name)?;
        if tokens.get(cursor + 2).map(String::as_str) != Some("{") {
            bail!("WIT enum {name:?} must use a value block")
        }
        cursor += 3;
        let mut values = Vec::new();
        let mut seen = BTreeSet::new();
        while tokens.get(cursor).map(String::as_str) != Some("}") {
            let value = tokens
                .get(cursor)
                .context("unterminated WIT enum value block")?
                .clone();
            validate_wit_identifier(&value)?;
            if !seen.insert(value.clone()) {
                bail!("duplicate value {value:?} in WIT enum {name:?}")
            }
            values.push(value);
            cursor += 1;
            if tokens.get(cursor).map(String::as_str) == Some(",") {
                cursor += 1;
            } else if tokens.get(cursor).map(String::as_str) != Some("}") {
                bail!("WIT enum values must be comma-separated")
            }
        }
        if values.is_empty() || values.len() > 32 {
            bail!("WIT enum {name:?} must declare between 1 and 32 values")
        }
        if enums.insert(name.clone(), values).is_some() {
            bail!("duplicate WIT enum {name:?}")
        }
        cursor += 1;
    }
    Ok(enums)
}

fn parse_records(
    tokens: &[String],
    enums: &BTreeMap<String, Vec<String>>,
    record_names: &BTreeSet<String>,
) -> Result<Vec<WitRecord>> {
    let mut records = Vec::new();
    let mut seen_records = BTreeSet::new();
    let mut cursor = 0;
    while cursor < tokens.len() {
        if tokens[cursor] != "record" {
            cursor += 1;
            continue;
        }
        let name = tokens
            .get(cursor + 1)
            .context("WIT record is missing its name")?
            .clone();
        validate_wit_identifier(&name)?;
        if !seen_records.insert(name.clone()) {
            bail!("duplicate WIT record {name:?}")
        }
        if tokens.get(cursor + 2).map(String::as_str) != Some("{") {
            bail!("WIT record {name:?} must use a field block")
        }
        cursor += 3;
        let mut fields = Vec::new();
        let mut seen_fields = BTreeSet::new();
        while tokens.get(cursor).map(String::as_str) != Some("}") {
            let field = tokens
                .get(cursor)
                .context("unterminated WIT record field block")?
                .clone();
            validate_wit_identifier(&field)?;
            if !seen_fields.insert(field.clone()) {
                bail!("duplicate WIT field {field:?} in {name:?}")
            }
            if tokens.get(cursor + 1).map(String::as_str) != Some(":") {
                bail!("WIT field {field:?} in {name:?} is missing its type")
            }
            let (field_type, next) = parse_field_type(tokens, cursor + 2, enums, record_names)?;
            fields.push((field, field_type));
            cursor = next;
            if tokens.get(cursor).map(String::as_str) == Some(",") {
                cursor += 1;
            } else if tokens.get(cursor).map(String::as_str) != Some("}") {
                bail!("WIT fields must be comma-separated")
            }
        }
        if fields.is_empty() {
            bail!("WIT record {name:?} must declare at least one field")
        }
        records.push(WitRecord { name, fields });
        cursor += 1;
    }
    Ok(records)
}

fn parse_record_names(tokens: &[String]) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let mut cursor = 0;
    while cursor < tokens.len() {
        if tokens[cursor] == "record" {
            let name = tokens
                .get(cursor + 1)
                .context("WIT record is missing its name")?
                .clone();
            validate_wit_identifier(&name)?;
            if tokens.get(cursor + 2).map(String::as_str) != Some("{") {
                bail!("WIT record {name:?} must use a field block")
            }
            names.insert(name);
        }
        cursor += 1;
    }
    if names.len() > 128 {
        bail!("WIT source declares too many records")
    }
    Ok(names)
}

#[derive(Clone, Debug)]
enum ValueType {
    String,
    Boolean,
    Integer,
    Number,
    Enum(Vec<String>),
    Record(String),
    Array(Box<ValueType>),
    Optional(Box<ValueType>),
}

impl ValueType {
    fn json_schema_name(&self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Boolean => "boolean",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Enum(_) => "string",
            Self::Record(_) => "object",
            Self::Array(_) => "array",
            Self::Optional(_) => unreachable!("optional fields are represented by omission"),
        }
    }
}

fn value_type_schema(
    ty: &ValueType,
    records: &BTreeMap<String, WitRecord>,
    visiting: &mut BTreeSet<String>,
    depth: usize,
) -> Result<Value> {
    match ty {
        ValueType::Array(item) => Ok(json!({
            "type": "array",
            "items": value_type_schema(item, records, visiting, depth + 1)?,
        })),
        ValueType::Optional(_) => unreachable!("optional fields are represented by omission"),
        ValueType::Enum(values) => Ok(json!({"type": "string", "enum": values})),
        ValueType::Record(name) => record_schema(name, records, visiting, depth + 1),
        primitive => Ok(json!({"type": primitive.json_schema_name()})),
    }
}

fn parse_field_type(
    tokens: &[String],
    cursor: usize,
    enums: &BTreeMap<String, Vec<String>>,
    record_names: &BTreeSet<String>,
) -> Result<(ValueType, usize)> {
    let token = tokens.get(cursor).context("WIT field type is missing")?;
    let primitive = match token.as_str() {
        "string" => Some(ValueType::String),
        "bool" => Some(ValueType::Boolean),
        // The JSON schema subset maps integer to i64 and number to f64. Accept only matching WIT
        // widths so the generated guest type and host-side range validation cannot disagree.
        "s64" => Some(ValueType::Integer),
        "f64" => Some(ValueType::Number),
        _ => None,
    };
    if let Some(ty) = primitive {
        return Ok((ty, cursor + 1));
    }
    if let Some(values) = enums.get(token) {
        return Ok((ValueType::Enum(values.clone()), cursor + 1));
    }
    if record_names.contains(token) {
        return Ok((ValueType::Record(token.clone()), cursor + 1));
    }
    if token == "list" {
        if tokens.get(cursor + 1).map(String::as_str) != Some("<") {
            bail!("WIT list field must use list<primitive-or-enum>")
        }
        let (item, next) = parse_field_type(tokens, cursor + 2, enums, record_names)?;
        if matches!(
            item,
            ValueType::Array(_) | ValueType::Optional(_) | ValueType::Record(_)
        ) {
            bail!("nested WIT lists and lists of records are not supported")
        }
        if tokens.get(next).map(String::as_str) != Some(">") {
            bail!("WIT list field is missing its closing angle bracket")
        }
        return Ok((ValueType::Array(Box::new(item)), next + 1));
    }
    if token == "option" {
        if tokens.get(cursor + 1).map(String::as_str) != Some("<") {
            bail!("WIT option field must use option<supported-type>")
        }
        let (inner, next) = parse_field_type(tokens, cursor + 2, enums, record_names)?;
        if matches!(inner, ValueType::Optional(_)) {
            bail!("nested WIT options are not supported in generated operation schemas")
        }
        if tokens.get(next).map(String::as_str) != Some(">") {
            bail!("WIT option field is missing its closing angle bracket")
        }
        return Ok((ValueType::Optional(Box::new(inner)), next + 1));
    }
    bail!("unsupported WIT operation input type {token:?}")
}

fn tokenize(source: &str) -> Result<Vec<String>> {
    if source.len() > 256 * 1024 {
        bail!("WIT source exceeds the 256 KiB parser limit")
    }
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if bytes[index..].starts_with(b"//") {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        if bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_' || bytes[index] == b'-' {
            let start = index;
            index += 1;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric()
                    || matches!(bytes[index], b'_' | b'-' | b'.' | b'@'))
            {
                index += 1;
            }
            tokens.push(String::from_utf8(bytes[start..index].to_vec())?);
            continue;
        }
        if matches!(bytes[index], b'{' | b'}' | b':' | b',' | b'<' | b'>' | b';') {
            tokens.push(char::from(bytes[index]).to_string());
        }
        index += 1;
    }
    Ok(tokens)
}

fn normalize_type_name(value: &str) -> Result<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() {
            current.push((byte as char).to_ascii_lowercase());
        } else if !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    if words.is_empty() {
        bail!("WIT record selector must contain an identifier")
    }
    Ok(words.join(""))
}

fn validate_wit_identifier(value: &str) -> Result<()> {
    let mut bytes = value.bytes();
    if value.is_empty()
        || value.len() > 128
        || !bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        bail!("WIT identifiers must be simple bounded ASCII names")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{generate_record, write_new_pair};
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
        let wit = include_str!("../../../crates/homekhelper-wasm-sdk/wit/homekhelper-guest.wit");
        let (rust, schema) = generate_record(wit, "operation-input").unwrap();
        assert_eq!(
            rust,
            include_str!("../../../crates/homekhelper-wasm-sdk/src/generated_operation_input.rs")
        );
        assert_eq!(
            schema.as_slice(),
            &include_bytes!("../../../crates/homekhelper-wasm-sdk/src/operation-input.schema.json")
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
        let wit = include_str!("../../../crates/homekhelper-wasm-sdk/wit/homekhelper-guest.wit");
        let (rust, schema) = generate_record(wit, "operation-result").unwrap();
        assert_eq!(
            rust,
            include_str!("../../../crates/homekhelper-wasm-sdk/src/generated_operation_result.rs")
        );
        assert_eq!(
            schema.as_slice(),
            &include_bytes!(
                "../../../crates/homekhelper-wasm-sdk/src/operation-result.schema.json"
            )[..]
        );
    }

    #[test]
    fn rejects_nested_and_malformed_optional_wit_types() {
        for wit in [
            "package x:y; interface i { record input { data: option<option<string>>, } }",
            "package x:y; interface i { record input { data: list<list<string>>, } }",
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
            include_str!("../../../crates/homekhelper-wasm-sdk/src/generated_optional_input.rs")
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
        let wit = include_str!("../../../crates/homekhelper-wasm-sdk/wit/enum-guest.wit");
        let (rust, schema) = generate_record(wit, "access-request").unwrap();
        assert_eq!(
            rust,
            include_str!("../../../crates/homekhelper-wasm-sdk/src/generated_enum_input.rs")
        );
        assert_eq!(
            schema.as_slice(),
            &include_bytes!("../../../crates/homekhelper-wasm-sdk/src/enum-input.schema.json")[..]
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
        assert!(generate_record(
            "package x:y; interface i { enum mode { read, read, } record input { value: mode, } }",
            "input"
        )
        .is_err());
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
        assert!(rust.contains("pub struct Endpoint {"));
        assert!(rust.contains("pub struct BackupEndpoint {"));
        assert!(rust.contains("pub enum EndpointTransport {"));
        assert!(rust.contains("pub endpoint: Endpoint"));
        assert!(rust.contains("pub backup_endpoint: Option<BackupEndpoint>"));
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
        let recursive =
            "package x:y; interface i { record recursive { child: option<recursive>, } }";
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
}
