//! Fail-closed WIT record binding and operation-schema generator for the flat core-Wasm JSON ABI.
//!
//! This is deliberately a parser for a small source subset, not a WebAssembly component parser.
//! It extracts named WIT records composed of primitive fields (including Unicode scalar `char`),
//! aliases, optional fields, lists of
//! primitives, simple WIT enums or named records, bounded nested lists, and acyclic record references.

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
    let aliases = parse_type_aliases(&tokens)?;
    if record_names.iter().any(|name| enums.contains_key(name)) {
        bail!("WIT enum and record names must be unique")
    }
    if aliases
        .keys()
        .any(|name| enums.contains_key(name) || record_names.contains(name))
    {
        bail!("WIT type aliases, enums and records must have unique names")
    }
    let records = parse_records(&tokens, &enums, &record_names, &aliases)?;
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

/// Verify a generated JSON Schema can be rendered by the shell's declarative operation form.
/// Nested closed records are supported up to the shared plugin API object-depth limit.
pub fn validate_ui_input_schema(schema_bytes: &[u8]) -> Result<()> {
    let schema: Value = serde_json::from_slice(schema_bytes).context("parse WIT JSON Schema")?;
    homekhelper_plugin_api::validate_operation_input_schema(&schema)
        .context("validate WIT operation input schema")?;
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .context("WIT operation input schema has no properties")?;
    let mut total_fields = 0usize;
    validate_ui_object_properties(properties, 0, &mut total_fields)?;
    Ok(())
}

fn validate_ui_object_properties(
    properties: &Map<String, Value>,
    object_depth: usize,
    total_fields: &mut usize,
) -> Result<()> {
    if properties.len() > homekhelper_plugin_api::MAX_OPERATION_INPUT_OBJECT_PROPERTIES {
        bail!("WIT operation object exceeds the declarative UI field limit")
    }
    *total_fields += properties.len();
    if *total_fields > homekhelper_plugin_api::MAX_OPERATION_INPUT_SCHEMA_FIELDS {
        bail!("WIT operation input exceeds the declarative UI total-field limit")
    }
    for (name, property) in properties {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            bail!("WIT field {name:?} cannot be represented by the declarative UI")
        }
        let property = property
            .as_object()
            .context("WIT operation input property is not an object")?;
        match property.get("type").and_then(Value::as_str) {
            Some("object") => {
                if object_depth >= homekhelper_plugin_api::MAX_OPERATION_INPUT_OBJECT_DEPTH
                    || property
                        .get("additionalProperties")
                        .and_then(Value::as_bool)
                        != Some(false)
                {
                    bail!(
                        "WIT object field {name:?} exceeds the declarative UI's nesting limit or is open"
                    )
                }
                if property.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "type"
                            | "title"
                            | "description"
                            | "additionalProperties"
                            | "required"
                            | "properties"
                    )
                }) {
                    bail!("WIT object field {name:?} uses unsupported schema keywords")
                }
                let nested = property
                    .get("properties")
                    .and_then(Value::as_object)
                    .context("WIT object field has no properties")?;
                let required = match property.get("required") {
                    None => &[][..],
                    Some(Value::Array(required)) => required.as_slice(),
                    Some(_) => bail!("WIT object field {name:?} has an invalid required list"),
                };
                if required.iter().any(|field| {
                    field
                        .as_str()
                        .is_none_or(|field| !nested.contains_key(field))
                }) {
                    bail!("WIT object field {name:?} has an invalid required list")
                }
                validate_ui_object_properties(nested, object_depth + 1, total_fields)?;
            }
            Some("string" | "boolean" | "integer" | "number") => {
                if let Some(options) = property.get("enum") {
                    if property.get("type").and_then(Value::as_str) != Some("string") {
                        bail!("WIT field {name:?} has an enum incompatible with the declarative UI")
                    }
                    validate_ui_enum(name, options)?;
                }
            }
            Some("array") => {
                let item = property
                    .get("items")
                    .and_then(Value::as_object)
                    .context("WIT array item cannot be represented by the declarative UI")?;
                let item_type = item.get("type").and_then(Value::as_str);
                if property.contains_key("enum") {
                    bail!("WIT array field {name:?} cannot be represented by the declarative UI")
                }
                if item_type == Some("object") {
                    if object_depth >= homekhelper_plugin_api::MAX_OPERATION_INPUT_OBJECT_DEPTH
                        || item.get("additionalProperties").and_then(Value::as_bool) != Some(false)
                        || item.keys().any(|key| {
                            !matches!(
                                key.as_str(),
                                "type"
                                    | "title"
                                    | "description"
                                    | "additionalProperties"
                                    | "required"
                                    | "properties"
                            )
                        })
                    {
                        bail!("WIT array field {name:?} has an unsupported object item")
                    }
                    let nested = item
                        .get("properties")
                        .and_then(Value::as_object)
                        .context("WIT array object item has no properties")?;
                    let required = match item.get("required") {
                        None => &[][..],
                        Some(Value::Array(required)) => required.as_slice(),
                        Some(_) => bail!("WIT array object item has an invalid required list"),
                    };
                    if required.iter().any(|field| {
                        field
                            .as_str()
                            .is_none_or(|field| !nested.contains_key(field))
                    }) {
                        bail!("WIT array object item has an invalid required list")
                    }
                    validate_ui_object_properties(nested, object_depth + 1, total_fields)?;
                } else if !matches!(item_type, Some("string" | "boolean" | "integer" | "number")) {
                    bail!("WIT array field {name:?} cannot be represented by the declarative UI")
                }
                if let Some(options) = item.get("enum") {
                    if item_type != Some("string") {
                        bail!(
                            "WIT array field {name:?} has an enum incompatible with the declarative UI"
                        )
                    }
                    validate_ui_enum(name, options)?;
                }
            }
            _ => bail!("WIT field {name:?} cannot be represented by the declarative UI"),
        }
    }
    Ok(())
}

fn validate_ui_enum(field_name: &str, options: &Value) -> Result<()> {
    let options = options
        .as_array()
        .context("declarative UI enum options must be an array")?;
    if options.is_empty() || options.len() > 32 {
        bail!("WIT field {field_name:?} enum must contain 1 to 32 options")
    }
    let mut seen = BTreeSet::new();
    for option in options {
        let option = option
            .as_str()
            .context("declarative UI enum options must be strings")?;
        if option.is_empty() || option.len() > 128 || !seen.insert(option) {
            bail!("WIT field {field_name:?} has invalid or duplicate enum options")
        }
    }
    Ok(())
}

fn record_schema(
    name: &str,
    records: &BTreeMap<String, WitRecord>,
    visiting: &mut BTreeSet<String>,
    depth: usize,
) -> Result<Value> {
    if depth > homekhelper_plugin_api::MAX_OPERATION_INPUT_OBJECT_DEPTH {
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
    aliases: &BTreeMap<String, Vec<String>>,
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
            let (field_type, next) = parse_field_type(
                tokens,
                cursor + 2,
                enums,
                record_names,
                aliases,
                &mut BTreeSet::new(),
            )?;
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

fn parse_type_aliases(tokens: &[String]) -> Result<BTreeMap<String, Vec<String>>> {
    let mut aliases = BTreeMap::new();
    let mut cursor = 0;
    while cursor + 2 < tokens.len() {
        if tokens[cursor] != "type" || tokens.get(cursor + 2).map(String::as_str) != Some("=") {
            cursor += 1;
            continue;
        }
        let name = tokens[cursor + 1].clone();
        validate_wit_identifier(&name)?;
        let end = tokens[cursor + 3..]
            .iter()
            .position(|token| token == ";")
            .map(|offset| cursor + 3 + offset)
            .context("WIT type alias is missing its terminating semicolon")?;
        if end == cursor + 3 || end - (cursor + 3) > 32 {
            bail!("WIT type alias {name:?} has an empty or excessively complex type")
        }
        let target = tokens[cursor + 3..end].to_vec();
        if aliases.insert(name.clone(), target).is_some() {
            bail!("duplicate WIT type alias {name:?}")
        }
        if aliases.len() > 128 {
            bail!("WIT source declares too many type aliases")
        }
        cursor = end + 1;
    }
    Ok(aliases)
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
    Character,
    Boolean,
    Integer(IntegerWidth),
    Number,
    Float32,
    Enum(Vec<String>),
    Record(String),
    Array(Box<ValueType>),
    Optional(Box<ValueType>),
}

#[derive(Clone, Copy, Debug)]
enum IntegerWidth {
    Signed8,
    Signed16,
    Signed32,
    Signed64,
    Unsigned8,
    Unsigned16,
    Unsigned32,
    Unsigned64,
}

impl IntegerWidth {
    const fn schema_format(self) -> &'static str {
        match self {
            Self::Signed8 => "int8",
            Self::Signed16 => "int16",
            Self::Signed32 => "int32",
            Self::Signed64 => "int64",
            Self::Unsigned8 => "uint8",
            Self::Unsigned16 => "uint16",
            Self::Unsigned32 => "uint32",
            Self::Unsigned64 => "uint64",
        }
    }
}

impl ValueType {
    fn json_schema_name(&self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Character => "string",
            Self::Boolean => "boolean",
            Self::Integer(_) => "integer",
            Self::Number | Self::Float32 => "number",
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
        ValueType::Integer(width) => Ok(json!({
            "type": "integer",
            "format": width.schema_format(),
        })),
        ValueType::Float32 => Ok(json!({"type": "number", "format": "float32"})),
        ValueType::Record(name) => record_schema(name, records, visiting, depth + 1),
        ValueType::Character => Ok(json!({"type": "string", "format": "char"})),
        primitive => Ok(json!({"type": primitive.json_schema_name()})),
    }
}

fn parse_field_type(
    tokens: &[String],
    cursor: usize,
    enums: &BTreeMap<String, Vec<String>>,
    record_names: &BTreeSet<String>,
    aliases: &BTreeMap<String, Vec<String>>,
    resolving_aliases: &mut BTreeSet<String>,
) -> Result<(ValueType, usize)> {
    let token = tokens.get(cursor).context("WIT field type is missing")?;
    let primitive = match token.as_str() {
        "string" => Some(ValueType::String),
        "char" => Some(ValueType::Character),
        "bool" => Some(ValueType::Boolean),
        "s8" => Some(ValueType::Integer(IntegerWidth::Signed8)),
        "s16" => Some(ValueType::Integer(IntegerWidth::Signed16)),
        "s32" => Some(ValueType::Integer(IntegerWidth::Signed32)),
        "s64" => Some(ValueType::Integer(IntegerWidth::Signed64)),
        "u8" => Some(ValueType::Integer(IntegerWidth::Unsigned8)),
        "u16" => Some(ValueType::Integer(IntegerWidth::Unsigned16)),
        "u32" => Some(ValueType::Integer(IntegerWidth::Unsigned32)),
        "u64" => Some(ValueType::Integer(IntegerWidth::Unsigned64)),
        "f32" => Some(ValueType::Float32),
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
    if let Some(target) = aliases.get(token) {
        if !resolving_aliases.insert(token.clone()) {
            bail!("recursive WIT type alias {token:?} is not supported")
        }
        let result = parse_field_type(target, 0, enums, record_names, aliases, resolving_aliases);
        resolving_aliases.remove(token);
        let (resolved, next) = result?;
        if next != target.len() {
            bail!("WIT type alias {token:?} has trailing type tokens")
        }
        return Ok((resolved, cursor + 1));
    }
    if token == "list" {
        if tokens.get(cursor + 1).map(String::as_str) != Some("<") {
            bail!("WIT list field must use list<primitive-or-enum>")
        }
        let (item, next) = parse_field_type(
            tokens,
            cursor + 2,
            enums,
            record_names,
            aliases,
            resolving_aliases,
        )?;
        if matches!(&item, ValueType::Optional(_)) || contains_optional(&item) {
            bail!("WIT lists of optional values are not supported")
        }
        if array_depth(&item) + 1 > homekhelper_plugin_api::MAX_OPERATION_INPUT_ARRAY_DEPTH {
            bail!("nested WIT lists exceed the supported depth")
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
        let (inner, next) = parse_field_type(
            tokens,
            cursor + 2,
            enums,
            record_names,
            aliases,
            resolving_aliases,
        )?;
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

fn array_depth(value_type: &ValueType) -> usize {
    match value_type {
        ValueType::Array(item) => 1 + array_depth(item),
        _ => 0,
    }
}

fn contains_optional(value_type: &ValueType) -> bool {
    match value_type {
        ValueType::Optional(_) => true,
        ValueType::Array(item) => contains_optional(item),
        _ => false,
    }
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
        if matches!(
            bytes[index],
            b'{' | b'}' | b':' | b',' | b'<' | b'>' | b';' | b'='
        ) {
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
    fn resolves_named_type_aliases_to_ui_compatible_input_bindings() {
        let wit = include_str!("../../../crates/homekhelper-wasm-sdk/wit/alias-input.wit");
        let (rust, schema) = generate_record(wit, "operation-input").unwrap();
        assert_eq!(
            rust,
            include_str!("../../../crates/homekhelper-wasm-sdk/src/generated_alias_input.rs")
        );
        let generated_schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
        let expected_schema: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../crates/homekhelper-wasm-sdk/src/alias-input.schema.json"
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
        let wit = include_str!("../../../crates/homekhelper-wasm-sdk/wit/nested-input.wit");
        let (rust, schema) = generate_record(wit, "operation-input").unwrap();
        assert_eq!(
            rust,
            include_str!("../../../crates/homekhelper-wasm-sdk/src/generated_nested_input.rs")
        );
        assert!(rust.contains("pub struct OperationInputPrimaryTls"));
        assert!(rust.contains("pub struct OperationInputSecondaryTls"));
        assert!(!rust.contains("pub struct Tls {"));
        let generated_schema: serde_json::Value = serde_json::from_slice(&schema).unwrap();
        let expected_schema: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../crates/homekhelper-wasm-sdk/src/nested-input.schema.json"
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
    fn generated_nested_list_guest_binding_and_schema_match_fixtures() {
        let wit = include_str!("../../../crates/homekhelper-wasm-sdk/wit/nested-list-input.wit");
        let (rust, schema) = generate_record(wit, "nested-list-input").unwrap();
        assert_eq!(
            rust,
            include_str!("../../../crates/homekhelper-wasm-sdk/src/generated_nested_list_input.rs")
        );
        assert_eq!(
            schema.as_slice(),
            &include_bytes!(
                "../../../crates/homekhelper-wasm-sdk/src/nested-list-input.schema.json"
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
        let wit = include_str!("../../../crates/homekhelper-wasm-sdk/wit/integer-input.wit");
        let (rust, schema) = generate_record(wit, "integer-input").unwrap();
        assert_eq!(
            rust,
            include_str!("../../../crates/homekhelper-wasm-sdk/src/generated_integer_input.rs")
        );
        assert_eq!(
            schema.as_slice(),
            &include_bytes!("../../../crates/homekhelper-wasm-sdk/src/integer-input.schema.json")[..]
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
