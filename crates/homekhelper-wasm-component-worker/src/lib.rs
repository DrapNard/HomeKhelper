//! Process protocol and optional Wasmtime component executor.
//!
//! The executable is a separate, default-off process. A systemd-activated Unix socket starts one
//! shared worker on demand for component plugins; this crate's normal library build does not
//! compile or link Wasmtime.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const MAX_COMPONENT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_INVOCATION_BYTES: usize = 64 * 1024;
pub const MAX_UI_TREE_NODES: usize = 256;
pub const MAX_UI_TREE_DEPTH: usize = 10;
pub const MAX_FRAME_BYTES: usize = 6 * 1024 * 1024;
pub const MAX_ERROR_BYTES: usize = 4096;
pub const WORKER_IDLE_SHUTDOWN_SECS: u64 = 60;
pub const WORKER_REQUEST_READ_TIMEOUT_SECS: u64 = 10;
pub const MAX_PLUGIN_STATE_ENTRIES: usize = 64;
pub const MAX_PLUGIN_STATE_KEY_BYTES: usize = 128;
pub const MAX_PLUGIN_STATE_VALUE_BYTES: usize = 4096;
pub const MAX_PLUGIN_STATE_TOTAL_BYTES: usize = 32 * 1024;
pub const MAX_AUTHORIZATION_RESOURCE_BYTES: usize = 512;
pub const MAX_AUTHORIZATION_ACTION_BYTES: usize = 128;
pub const MAX_AUTHORIZATION_CALLS: usize = 64;
#[cfg(feature = "worker")]
const NOTIFICATIONS_CAPABILITY_CODE: i32 = 2;
const AUTHORIZATION_SOCKET_DIRECTORY: &str = "/run/homekhelper-wasm-auth";
/// Component-model adapters may require three core instances (guest and generated ABI adapters).
/// Keep the count exact and small; plugins cannot choose a larger resource budget.
pub const MAX_COMPONENT_INSTANCES: usize = 3;
/// wit-bindgen may emit one table for the guest plus one for the canonical-ABI adapter.
pub const MAX_COMPONENT_TABLES: usize = 2;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PluginStateSeed {
    pub read_allowed: bool,
    pub write_allowed: bool,
    pub delete_allowed: bool,
    pub entries: Vec<PluginStateEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PluginStateEntry {
    pub key: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PluginStateMutation {
    pub key: String,
    pub value: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub component_base64: String,
    /// Selects the WIT world. ABI 2 preserves the string-based `run`; ABI 3 returns a typed UI
    /// component through `run-ui`.
    pub invocation_abi_version: u32,
    pub input: serde_json::Value,
    pub fuel: u64,
    pub max_memory_bytes: usize,
    pub max_tables: usize,
    pub max_table_elements: usize,
    pub max_instances: usize,
    pub max_component_handles: usize,
    pub max_hostcall_fuel: usize,
    pub capabilities: Vec<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_state: Option<PluginStateSeed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_rpc: Option<AuthorizationRpc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationRpc {
    pub socket_path: String,
    pub token: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_state: Option<Vec<PluginStateMutation>>,
}

pub fn decode_request_component(request: &Request) -> Result<Vec<u8>> {
    decode_request_component_in(
        request,
        std::path::Path::new(AUTHORIZATION_SOCKET_DIRECTORY),
    )
}

fn decode_request_component_in(
    request: &Request,
    authorization_socket_directory: &std::path::Path,
) -> Result<Vec<u8>> {
    use base64::Engine as _;
    if request.fuel == 0
        || !matches!(request.invocation_abi_version, 2 | 3)
        || request.max_memory_bytes < 64 * 1024
        || request.max_memory_bytes > 256 * 1024 * 1024
        || request.max_tables > MAX_COMPONENT_TABLES
        || request.max_table_elements > 10_000
        || !(1..=MAX_COMPONENT_INSTANCES).contains(&request.max_instances)
        || request.max_component_handles > 1024
        || request.max_hostcall_fuel > MAX_INVOCATION_BYTES
        || request.capabilities.len() > 16
        || request
            .capabilities
            .iter()
            .any(|code| !matches!(code, 1..=3))
        || request
            .capabilities
            .iter()
            .enumerate()
            .any(|(index, code)| request.capabilities[..index].contains(code))
        || request
            .authorization_rpc
            .as_ref()
            .is_some_and(|rpc| !valid_authorization_rpc_in(rpc, authorization_socket_directory))
        || request.plugin_state.as_ref().is_some_and(|state| {
            !request.capabilities.contains(&1)
                || state.entries.len() > MAX_PLUGIN_STATE_ENTRIES
                || (!state.read_allowed && !state.entries.is_empty())
                || state.entries.iter().any(|entry| {
                    !valid_state_key(&entry.key) || entry.value.len() > MAX_PLUGIN_STATE_VALUE_BYTES
                })
                || state
                    .entries
                    .iter()
                    .map(|entry| entry.value.len())
                    .sum::<usize>()
                    > MAX_PLUGIN_STATE_TOTAL_BYTES
        })
    {
        bail!("component invocation limits are invalid")
    }
    if let Some(state) = &request.plugin_state {
        let mut keys = std::collections::BTreeSet::new();
        if state
            .entries
            .iter()
            .any(|entry| !keys.insert(entry.key.as_str()))
        {
            bail!("component plugin-state seed contains duplicate keys")
        }
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&request.component_base64)
        .context("decode component bytes")?;
    if bytes.is_empty() || bytes.len() > MAX_COMPONENT_BYTES {
        bail!("component exceeds its byte limit")
    }
    let input = serde_json::to_vec(&request.input)?;
    if input.len() > MAX_INVOCATION_BYTES {
        bail!("component input exceeds its byte limit")
    }
    Ok(bytes)
}

#[cfg(all(test, feature = "worker"))]
fn valid_authorization_rpc(rpc: &AuthorizationRpc) -> bool {
    valid_authorization_rpc_in(rpc, std::path::Path::new(AUTHORIZATION_SOCKET_DIRECTORY))
}

fn authorization_rpc_path_is_confined(
    rpc: &AuthorizationRpc,
    expected_parent: &std::path::Path,
) -> bool {
    let path = std::path::Path::new(&rpc.socket_path);
    let expected_name_prefix = "homekhelper-wasm-auth-";
    let path_name = path.file_name().and_then(|name| name.to_str());
    path.is_absolute()
        && path.parent() == Some(expected_parent)
        && rpc.socket_path.len() <= 100
        && path_name
            .is_some_and(|name| name.starts_with(expected_name_prefix) && name.ends_with(".sock"))
        && valid_uuid_token(&rpc.token)
}

fn valid_authorization_rpc_in(rpc: &AuthorizationRpc, expected_parent: &std::path::Path) -> bool {
    if !authorization_rpc_path_is_confined(rpc, expected_parent) {
        return false;
    }

    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let path = std::path::Path::new(&rpc.socket_path);
    let (Ok(directory), Ok(socket)) = (
        std::fs::symlink_metadata(expected_parent),
        std::fs::symlink_metadata(path),
    ) else {
        return false;
    };
    directory.file_type().is_dir()
        && directory.mode() & 0o7777 == 0o2750
        && socket.file_type().is_socket()
        && socket.mode() & 0o777 == 0o660
        && socket.uid() == directory.uid()
        && socket.gid() == directory.gid()
}

fn valid_uuid_token(token: &str) -> bool {
    token.len() == 36
        && token.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

#[cfg(feature = "worker")]
fn valid_authorization_query(resource: &str, action: &str) -> bool {
    !resource.is_empty()
        && resource.len() <= MAX_AUTHORIZATION_RESOURCE_BYTES
        && !resource.chars().any(char::is_control)
        && !action.is_empty()
        && action.len() <= MAX_AUTHORIZATION_ACTION_BYTES
        && action.is_ascii()
        && !action.bytes().any(|byte| byte.is_ascii_control())
}

#[cfg(feature = "worker")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthorizationCallError {
    Invalid,
    Unavailable,
    TooManyRequests,
}

#[cfg(feature = "worker")]
#[derive(Serialize)]
struct AuthorizationQuery<'a> {
    token: &'a str,
    resource: &'a str,
    action: &'a str,
}

#[cfg(feature = "worker")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizationReply {
    allowed: Option<bool>,
    error: Option<String>,
}

#[cfg(feature = "worker")]
#[cfg(feature = "worker")]
fn authorize_over_private_socket_in(
    rpc: &AuthorizationRpc,
    expected_parent: &std::path::Path,
    resource: &str,
    action: &str,
) -> std::result::Result<bool, AuthorizationCallError> {
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    if !valid_authorization_rpc_in(rpc, expected_parent)
        || !valid_authorization_query(resource, action)
    {
        return Err(AuthorizationCallError::Invalid);
    }
    let mut stream =
        UnixStream::connect(&rpc.socket_path).map_err(|_| AuthorizationCallError::Unavailable)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| AuthorizationCallError::Unavailable)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| AuthorizationCallError::Unavailable)?;
    let mut frame = serde_json::to_vec(&AuthorizationQuery {
        token: &rpc.token,
        resource,
        action,
    })
    .map_err(|_| AuthorizationCallError::Invalid)?;
    if frame.len() > 1024 {
        return Err(AuthorizationCallError::Invalid);
    }
    frame.push(b'\n');
    stream
        .write_all(&frame)
        .and_then(|()| stream.flush())
        .map_err(|_| AuthorizationCallError::Unavailable)?;
    let mut reader = std::io::BufReader::new(stream);
    let mut response = Vec::new();
    reader
        .by_ref()
        .take(257)
        .read_until(b'\n', &mut response)
        .map_err(|_| AuthorizationCallError::Unavailable)?;
    if response.len() > 256 || response.last() != Some(&b'\n') {
        return Err(AuthorizationCallError::Unavailable);
    }
    let response: AuthorizationReply = serde_json::from_slice(&response[..response.len() - 1])
        .map_err(|_| AuthorizationCallError::Unavailable)?;
    match (response.allowed, response.error.as_deref()) {
        (Some(allowed), None) => Ok(allowed),
        (None, Some("invalid")) => Err(AuthorizationCallError::Invalid),
        (None, Some("too-many-requests")) => Err(AuthorizationCallError::TooManyRequests),
        _ => Err(AuthorizationCallError::Unavailable),
    }
}

fn valid_state_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_PLUGIN_STATE_KEY_BYTES
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub fn parse_request_frame(line: &[u8]) -> Result<Request> {
    if line.len() > MAX_FRAME_BYTES || line.last() != Some(&b'\n') {
        bail!("component worker request exceeds its frame limit")
    }
    let request = serde_json::from_slice(&line[..line.len() - 1])
        .context("parse component worker request")?;
    Ok(request)
}

/// Reject malformed or over-budget declarative component trees before returning component output
/// to the API process. The browser repeats this validation before creating DOM nodes.
pub fn validate_component_tree_result(value: &serde_json::Value) -> Result<()> {
    let Some(tree) = value.get("component_tree") else {
        return Ok(());
    };
    let mut node_count = 0;
    validate_ui_node(tree, 0, &mut node_count)
}

fn validate_ui_node(value: &serde_json::Value, depth: usize, node_count: &mut usize) -> Result<()> {
    use serde_json::Value;

    *node_count += 1;
    if *node_count > MAX_UI_TREE_NODES || depth > MAX_UI_TREE_DEPTH {
        bail!("component tree exceeds its node or depth limit")
    }
    let object = value
        .as_object()
        .context("component tree node must be an object")?;
    let kind = object
        .get("type")
        .and_then(Value::as_str)
        .context("component tree node has no string type")?;
    let has_only = |allowed: &[&str]| object.keys().all(|key| allowed.contains(&key.as_str()));
    let text = |key: &str, maximum: usize, optional: bool| -> Result<()> {
        match object.get(key) {
            None if optional => Ok(()),
            Some(Value::String(value)) if value.len() <= maximum => Ok(()),
            _ => bail!("component tree `{kind}` has invalid `{key}` text"),
        }
    };
    let children = |key: &str| -> Result<&[Value]> {
        let Some(value) = object.get(key) else {
            return Ok(&[]);
        };
        // Match the browser sanitizer's `children || []` default for JSON falsy values.
        if matches!(value, Value::Null | Value::Bool(false))
            || matches!(value, Value::String(value) if value.is_empty())
            || value.as_f64() == Some(0.0)
        {
            return Ok(&[]);
        }
        let list = value
            .as_array()
            .with_context(|| format!("component tree `{kind}` has invalid `{key}`"))?;
        if list.len() > 64 {
            bail!("component tree `{kind}` has too many children")
        }
        Ok(list.as_slice())
    };
    let validate_children = |key: &str, node_count: &mut usize| -> Result<()> {
        for child in children(key)? {
            validate_ui_node(child, depth + 1, node_count)?;
        }
        Ok(())
    };

    match kind {
        "text" => {
            if !has_only(&["type", "text", "tone"]) {
                bail!("component tree text has unsupported fields")
            }
            text("text", 2048, false)?;
            if object
                .get("tone")
                .and_then(Value::as_str)
                .is_some_and(|tone| !matches!(tone, "body" | "muted" | "title"))
            {
                bail!("component tree text tone is invalid")
            }
        }
        "badge" => {
            if !has_only(&["type", "text", "tone"]) {
                bail!("component tree badge has unsupported fields")
            }
            text("text", 256, false)?;
            if object
                .get("tone")
                .and_then(Value::as_str)
                .is_some_and(|tone| !matches!(tone, "neutral" | "success" | "warning" | "danger"))
            {
                bail!("component tree badge tone is invalid")
            }
        }
        "card" | "stack" => {
            let allowed = if kind == "card" {
                &["type", "title", "children"][..]
            } else {
                &["type", "direction", "children"][..]
            };
            if !has_only(allowed) {
                bail!("component tree `{kind}` has unsupported fields")
            }
            if kind == "card" {
                text("title", 256, true)?;
            } else if object
                .get("direction")
                .and_then(Value::as_str)
                .is_some_and(|direction| !matches!(direction, "horizontal" | "vertical"))
            {
                bail!("component tree stack direction is invalid")
            }
            validate_children("children", node_count)?;
        }
        "progress" => {
            if !has_only(&["type", "label", "value", "max"]) {
                bail!("component tree progress has unsupported fields")
            }
            text("label", 256, true)?;
            let value = object.get("value").and_then(Value::as_f64);
            let maximum = match object.get("max") {
                None => 100.0,
                Some(Value::Number(number)) => number
                    .as_f64()
                    .context("component tree progress max is invalid")?,
                _ => bail!("component tree progress max is invalid"),
            };
            if !value.is_some_and(|value| value.is_finite() && value >= 0.0)
                || !maximum.is_finite()
                || maximum <= 0.0
            {
                bail!("component tree progress values are invalid")
            }
        }
        "table" => {
            if !has_only(&["type", "columns", "rows"]) {
                bail!("component tree table has unsupported fields")
            }
            let columns = object
                .get("columns")
                .and_then(Value::as_array)
                .context("component tree table columns are invalid")?;
            let rows = object
                .get("rows")
                .and_then(Value::as_array)
                .context("component tree table rows are invalid")?;
            if columns.is_empty() || columns.len() > 12 || rows.len() > 100 {
                bail!("component tree table dimensions exceed their limits")
            }
            for column in columns {
                if !column.as_str().is_some_and(|value| value.len() <= 128) {
                    bail!("component tree table heading is invalid")
                }
            }
            for row in rows {
                let cells = row
                    .as_array()
                    .context("component tree table row is invalid")?;
                if cells.len() != columns.len()
                    || cells
                        .iter()
                        .any(|cell| !cell.as_str().is_some_and(|value| value.len() <= 512))
                {
                    bail!("component tree table cell is invalid")
                }
            }
        }
        "button" => {
            if !has_only(&["type", "label", "operation", "input"]) {
                bail!("component tree button has unsupported fields")
            }
            text("label", 128, false)?;
            validate_operation_name(object.get("operation"))?;
            validate_bounded_input(object.get("input").filter(|value| !value.is_null()))?;
        }
        "form" => {
            if !has_only(&["type", "title", "submit_label", "operation", "fields"]) {
                bail!("component tree form has unsupported fields")
            }
            text("title", 256, true)?;
            text("submit_label", 64, true)?;
            validate_operation_name(object.get("operation"))?;
            validate_form_fields(object.get("fields"))?;
        }
        "tabs" => {
            if !has_only(&["type", "items"]) {
                bail!("component tree tabs have unsupported fields")
            }
            let items = object
                .get("items")
                .and_then(Value::as_array)
                .context("component tree tab items are invalid")?;
            if items.is_empty() || items.len() > 12 {
                bail!("component tree tab count exceeds its limit")
            }
            for item in items {
                let item = item
                    .as_object()
                    .context("component tree tab item is invalid")?;
                if item
                    .keys()
                    .any(|key| !["label", "children"].contains(&key.as_str()))
                    || !item
                        .get("label")
                        .and_then(Value::as_str)
                        .is_some_and(|label| label.len() <= 128)
                {
                    bail!("component tree tab item has invalid fields")
                }
                let children = match item.get("children") {
                    None | Some(Value::Null) | Some(Value::Bool(false)) => &[][..],
                    Some(Value::String(value)) if value.is_empty() => &[][..],
                    Some(value) if value.as_f64() == Some(0.0) => &[][..],
                    Some(value) => value
                        .as_array()
                        .context("component tree tab children are invalid")?
                        .as_slice(),
                };
                if children.len() > 64 {
                    bail!("component tree tab has too many children")
                }
                for child in children {
                    validate_ui_node(child, depth + 1, node_count)?;
                }
            }
        }
        _ => bail!("component tree type `{kind}` is unsupported"),
    }
    Ok(())
}

fn validate_operation_name(value: Option<&serde_json::Value>) -> Result<()> {
    let operation = value
        .and_then(serde_json::Value::as_str)
        .context("component tree operation is invalid")?;
    if operation.is_empty()
        || operation.len() > 128
        || !operation
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        bail!("component tree operation is invalid")
    }
    Ok(())
}

fn validate_bounded_input(value: Option<&serde_json::Value>) -> Result<()> {
    use serde_json::Value;

    if value.is_none() {
        return Ok(());
    }
    let object = value
        .and_then(Value::as_object)
        .context("component tree operation input must be an object")?;
    const MAX_OBJECT_DEPTH: usize = 4;
    const MAX_OBJECT_PROPERTIES: usize = 64;
    const MAX_TOTAL_FIELDS: usize = 256;
    const MAX_VALUES: usize = 4096;
    const MAX_STRING_BYTES: usize = 65_536;

    fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    }

    fn visit(
        value: &Value,
        object_depth: usize,
        total_fields: &mut usize,
        budget: &mut usize,
    ) -> Result<()> {
        if *budget == 0 {
            bail!("component tree operation input exceeds its value limit")
        }
        *budget -= 1;
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
            Value::String(value) if value.len() <= MAX_STRING_BYTES => Ok(()),
            Value::String(_) => bail!("component tree operation input string exceeds its limit"),
            Value::Array(values) => {
                if values.len() > MAX_VALUES || values.iter().any(Value::is_array) {
                    bail!("component tree operation input array is nested or exceeds its limit")
                }
                for value in values {
                    visit(value, object_depth, total_fields, budget)?;
                }
                Ok(())
            }
            Value::Object(values) => {
                if object_depth >= MAX_OBJECT_DEPTH
                    || values.len() > MAX_OBJECT_PROPERTIES
                    || values.keys().any(|name| !valid_name(name))
                {
                    bail!("component tree operation input object is invalid or too deeply nested")
                }
                *total_fields = (*total_fields).saturating_add(values.len());
                if *total_fields > MAX_TOTAL_FIELDS {
                    bail!("component tree operation input exceeds its field limit")
                }
                for value in values.values() {
                    visit(value, object_depth + 1, total_fields, budget)?;
                }
                Ok(())
            }
        }
    }

    if object.len() > MAX_OBJECT_PROPERTIES || object.keys().any(|name| !valid_name(name)) {
        bail!("component tree operation input root is invalid")
    }
    let mut total_fields = object.len();
    let mut budget = MAX_VALUES;
    for value in object.values() {
        visit(value, 0, &mut total_fields, &mut budget)?;
    }
    Ok(())
}

fn validate_form_fields(value: Option<&serde_json::Value>) -> Result<()> {
    use serde_json::Value;

    let fields = value
        .and_then(Value::as_array)
        .context("component tree form fields are invalid")?;
    if fields.len() > 24 {
        bail!("component tree form has too many fields")
    }
    let mut names = std::collections::BTreeSet::new();
    for field in fields {
        let field = field
            .as_object()
            .context("component tree form field is invalid")?;
        if field
            .keys()
            .any(|key| !["name", "label", "type", "value", "options"].contains(&key.as_str()))
        {
            bail!("component tree form field has unsupported fields")
        }
        let name = field
            .get("name")
            .and_then(Value::as_str)
            .context("component tree form field name is invalid")?;
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            || !names.insert(name)
        {
            bail!("component tree form field name is invalid or repeated")
        }
        if field
            .get("label")
            .is_some_and(|label| !label.is_null() && !label.is_string())
            || field
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|label| label.len() > 128)
        {
            bail!("component tree form field label is invalid")
        }
        let field_type = match field.get("type") {
            None | Some(Value::Null) | Some(Value::Bool(false)) => "text",
            Some(Value::String(value)) if value.is_empty() => "text",
            Some(value) if value.as_f64() == Some(0.0) => "text",
            Some(value) => value
                .as_str()
                .context("component tree form field type is invalid")?,
        };
        let default_value;
        let value = match field.get("value") {
            None | Some(Value::Null) => {
                default_value = if field_type == "checkbox" {
                    Value::Bool(false)
                } else {
                    Value::String(String::new())
                };
                &default_value
            }
            Some(value) => value,
        };
        match field_type {
            "text" | "password" => {
                if !value.as_str().is_some_and(|value| value.len() <= 2048) {
                    bail!("component tree form text default is invalid")
                }
            }
            "number" => {
                if !value.as_f64().is_some_and(f64::is_finite) {
                    bail!("component tree form number default is invalid")
                }
            }
            "checkbox" => {
                if !value.is_boolean() {
                    bail!("component tree form checkbox default is invalid")
                }
            }
            "select" => {
                let selected = value
                    .as_str()
                    .context("component tree select default is invalid")?;
                let options = field
                    .get("options")
                    .and_then(Value::as_array)
                    .context("component tree select options are invalid")?;
                if options.is_empty() || options.len() > 32 {
                    bail!("component tree select option count exceeds its limit")
                }
                let mut found_selected = false;
                for option in options {
                    let option = option
                        .as_object()
                        .context("component tree select option is invalid")?;
                    if option
                        .keys()
                        .any(|key| !["label", "value"].contains(&key.as_str()))
                        || !option
                            .get("label")
                            .and_then(Value::as_str)
                            .is_some_and(|label| label.len() <= 128)
                    {
                        bail!("component tree select option is invalid")
                    }
                    let option_value = option
                        .get("value")
                        .and_then(Value::as_str)
                        .filter(|value| value.len() <= 128)
                        .context("component tree select option value is invalid")?;
                    found_selected |= option_value == selected;
                }
                if !found_selected {
                    bail!("component tree select default is not an option")
                }
            }
            _ => bail!("component tree form field type is unsupported"),
        }
    }
    Ok(())
}

#[cfg(feature = "worker")]
mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "plugin",
    });
}

#[cfg(feature = "worker")]
mod ui_bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "plugin-ui",
    });
}

#[cfg(feature = "worker")]
struct HostState {
    limits: wasmtime::StoreLimits,
    capabilities: std::collections::BTreeSet<i32>,
    plugin_state: Option<PluginStateSession>,
    authorization_rpc: Option<AuthorizationRpc>,
    authorization_socket_directory: std::path::PathBuf,
}

#[cfg(feature = "worker")]
#[derive(Default)]
struct PluginStateSession {
    read_allowed: bool,
    write_allowed: bool,
    delete_allowed: bool,
    entries: std::collections::BTreeMap<String, String>,
    mutations: std::collections::BTreeMap<String, Option<String>>,
}

#[cfg(feature = "worker")]
impl PluginStateSession {
    fn new(seed: PluginStateSeed) -> Self {
        Self {
            read_allowed: seed.read_allowed,
            write_allowed: seed.write_allowed,
            delete_allowed: seed.delete_allowed,
            entries: seed
                .entries
                .into_iter()
                .map(|entry| (entry.key, entry.value))
                .collect(),
            mutations: std::collections::BTreeMap::new(),
        }
    }

    fn state_get(&self, key: &str) -> Result<Option<String>, StateCallError> {
        if !self.read_allowed {
            return Err(StateCallError::Denied);
        }
        if !valid_state_key(key) {
            return Err(StateCallError::Invalid);
        }
        Ok(self.entries.get(key).cloned())
    }

    fn state_set(&mut self, key: &str, value: &str) -> Result<(), StateCallError> {
        if !self.write_allowed {
            return Err(StateCallError::Denied);
        }
        if !valid_state_key(key) || value.len() > MAX_PLUGIN_STATE_VALUE_BYTES {
            return Err(StateCallError::Invalid);
        }
        let old = self.entries.get(key).map_or(0, String::len);
        let count = self.entries.len() + usize::from(!self.entries.contains_key(key));
        let bytes = self
            .entries
            .values()
            .map(String::len)
            .sum::<usize>()
            .saturating_sub(old)
            .saturating_add(value.len());
        if count > MAX_PLUGIN_STATE_ENTRIES || bytes > MAX_PLUGIN_STATE_TOTAL_BYTES {
            return Err(StateCallError::QuotaExceeded);
        }
        if !self.mutations.contains_key(key) && self.mutations.len() >= MAX_PLUGIN_STATE_ENTRIES {
            return Err(StateCallError::QuotaExceeded);
        }
        self.entries.insert(key.to_owned(), value.to_owned());
        self.mutations
            .insert(key.to_owned(), Some(value.to_owned()));
        Ok(())
    }

    fn state_delete(&mut self, key: &str) -> Result<(), StateCallError> {
        if !self.delete_allowed {
            return Err(StateCallError::Denied);
        }
        if !valid_state_key(key) {
            return Err(StateCallError::Invalid);
        }
        if !self.mutations.contains_key(key) && self.mutations.len() >= MAX_PLUGIN_STATE_ENTRIES {
            return Err(StateCallError::QuotaExceeded);
        }
        self.entries.remove(key);
        self.mutations.insert(key.to_owned(), None);
        Ok(())
    }

    fn take_mutations(&mut self) -> Vec<PluginStateMutation> {
        std::mem::take(&mut self.mutations)
            .into_iter()
            .map(|(key, value)| PluginStateMutation { key, value })
            .collect()
    }
}

#[cfg(feature = "worker")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StateCallError {
    Denied,
    Invalid,
    QuotaExceeded,
}

#[cfg(feature = "worker")]
impl bindings::homekhelper::guest::host::Host for HostState {
    fn host_api_version(&mut self) -> i32 {
        1
    }

    fn capability_granted(&mut self, capability: i32) -> i32 {
        i32::from(
            capability != NOTIFICATIONS_CAPABILITY_CODE && self.capabilities.contains(&capability),
        )
    }

    fn can(
        &mut self,
        resource: String,
        action: String,
    ) -> Result<bool, bindings::homekhelper::guest::host::AuthorizationError> {
        use bindings::homekhelper::guest::host::AuthorizationError as Error;
        if !valid_authorization_query(&resource, &action) {
            return Err(Error::Invalid);
        }
        let rpc = self.authorization_rpc.as_ref().ok_or(Error::Unavailable)?;
        authorize_over_private_socket_in(
            rpc,
            &self.authorization_socket_directory,
            &resource,
            &action,
        )
        .map_err(|error| match error {
            AuthorizationCallError::Invalid => Error::Invalid,
            AuthorizationCallError::Unavailable => Error::Unavailable,
            AuthorizationCallError::TooManyRequests => Error::TooManyRequests,
        })
    }

    fn log(&mut self, level: u32, message: String) -> i32 {
        if !self.capabilities.contains(&3)
            || !(1..=4).contains(&level)
            || message.is_empty()
            || message.len() > 4096
            || message.chars().any(char::is_control)
        {
            return -1;
        }
        match level {
            1 => tracing::error!(target: "homekhelper_wasm_component", "{message}"),
            2 => tracing::warn!(target: "homekhelper_wasm_component", "{message}"),
            3 => tracing::info!(target: "homekhelper_wasm_component", "{message}"),
            4 => tracing::debug!(target: "homekhelper_wasm_component", "{message}"),
            _ => unreachable!(),
        }
        0
    }

    fn state_get(
        &mut self,
        key: String,
    ) -> Result<Option<String>, bindings::homekhelper::guest::host::PluginStateError> {
        use bindings::homekhelper::guest::host::PluginStateError as Error;
        if !self.capabilities.contains(&1) {
            return Err(Error::Denied);
        }
        self.plugin_state
            .as_ref()
            .ok_or(Error::Unavailable)?
            .state_get(&key)
            .map_err(|error| match error {
                StateCallError::Denied => Error::Denied,
                StateCallError::Invalid => Error::Invalid,
                StateCallError::QuotaExceeded => Error::QuotaExceeded,
            })
    }

    fn state_set(
        &mut self,
        key: String,
        value: String,
    ) -> Result<(), bindings::homekhelper::guest::host::PluginStateError> {
        use bindings::homekhelper::guest::host::PluginStateError as Error;
        if !self.capabilities.contains(&1) {
            return Err(Error::Denied);
        }
        self.plugin_state
            .as_mut()
            .ok_or(Error::Unavailable)?
            .state_set(&key, &value)
            .map_err(|error| match error {
                StateCallError::Denied => Error::Denied,
                StateCallError::Invalid => Error::Invalid,
                StateCallError::QuotaExceeded => Error::QuotaExceeded,
            })
    }

    fn state_delete(
        &mut self,
        key: String,
    ) -> Result<(), bindings::homekhelper::guest::host::PluginStateError> {
        use bindings::homekhelper::guest::host::PluginStateError as Error;
        if !self.capabilities.contains(&1) {
            return Err(Error::Denied);
        }
        self.plugin_state
            .as_mut()
            .ok_or(Error::Unavailable)?
            .state_delete(&key)
            .map_err(|error| match error {
                StateCallError::Denied => Error::Denied,
                StateCallError::Invalid => Error::Invalid,
                StateCallError::QuotaExceeded => Error::QuotaExceeded,
            })
    }
}

#[cfg(feature = "worker")]
impl ui_bindings::homekhelper::guest::host::Host for HostState {
    fn host_api_version(&mut self) -> i32 {
        1
    }

    fn capability_granted(&mut self, capability: i32) -> i32 {
        i32::from(
            capability != NOTIFICATIONS_CAPABILITY_CODE && self.capabilities.contains(&capability),
        )
    }

    fn can(
        &mut self,
        resource: String,
        action: String,
    ) -> Result<bool, ui_bindings::homekhelper::guest::host::AuthorizationError> {
        use ui_bindings::homekhelper::guest::host::AuthorizationError as Error;
        if !valid_authorization_query(&resource, &action) {
            return Err(Error::Invalid);
        }
        let rpc = self.authorization_rpc.as_ref().ok_or(Error::Unavailable)?;
        authorize_over_private_socket_in(
            rpc,
            &self.authorization_socket_directory,
            &resource,
            &action,
        )
        .map_err(|error| match error {
            AuthorizationCallError::Invalid => Error::Invalid,
            AuthorizationCallError::Unavailable => Error::Unavailable,
            AuthorizationCallError::TooManyRequests => Error::TooManyRequests,
        })
    }

    fn log(&mut self, level: u32, message: String) -> i32 {
        if !self.capabilities.contains(&3)
            || !(1..=4).contains(&level)
            || message.is_empty()
            || message.len() > 4096
            || message.chars().any(char::is_control)
        {
            return -1;
        }
        match level {
            1 => tracing::error!(target: "homekhelper_wasm_component", "{message}"),
            2 => tracing::warn!(target: "homekhelper_wasm_component", "{message}"),
            3 => tracing::info!(target: "homekhelper_wasm_component", "{message}"),
            4 => tracing::debug!(target: "homekhelper_wasm_component", "{message}"),
            _ => unreachable!(),
        }
        0
    }

    fn state_get(
        &mut self,
        key: String,
    ) -> Result<Option<String>, ui_bindings::homekhelper::guest::host::PluginStateError> {
        use ui_bindings::homekhelper::guest::host::PluginStateError as Error;
        if !self.capabilities.contains(&1) {
            return Err(Error::Denied);
        }
        self.plugin_state
            .as_ref()
            .ok_or(Error::Unavailable)?
            .state_get(&key)
            .map_err(|error| match error {
                StateCallError::Denied => Error::Denied,
                StateCallError::Invalid => Error::Invalid,
                StateCallError::QuotaExceeded => Error::QuotaExceeded,
            })
    }

    fn state_set(
        &mut self,
        key: String,
        value: String,
    ) -> Result<(), ui_bindings::homekhelper::guest::host::PluginStateError> {
        use ui_bindings::homekhelper::guest::host::PluginStateError as Error;
        if !self.capabilities.contains(&1) {
            return Err(Error::Denied);
        }
        self.plugin_state
            .as_mut()
            .ok_or(Error::Unavailable)?
            .state_set(&key, &value)
            .map_err(|error| match error {
                StateCallError::Denied => Error::Denied,
                StateCallError::Invalid => Error::Invalid,
                StateCallError::QuotaExceeded => Error::QuotaExceeded,
            })
    }

    fn state_delete(
        &mut self,
        key: String,
    ) -> Result<(), ui_bindings::homekhelper::guest::host::PluginStateError> {
        use ui_bindings::homekhelper::guest::host::PluginStateError as Error;
        if !self.capabilities.contains(&1) {
            return Err(Error::Denied);
        }
        self.plugin_state
            .as_mut()
            .ok_or(Error::Unavailable)?
            .state_delete(&key)
            .map_err(|error| match error {
                StateCallError::Denied => Error::Denied,
                StateCallError::Invalid => Error::Invalid,
                StateCallError::QuotaExceeded => Error::QuotaExceeded,
            })
    }
}

// The WIT world re-exports the typed UI interface as an imported type namespace. It has no host
// functions, but Wasmtime still requires its empty Host implementation to link the world.
#[cfg(feature = "worker")]
impl ui_bindings::homekhelper::guest::ui::Host for HostState {}

#[cfg(feature = "worker")]
fn typed_ui_component_to_json(
    tree: ui_bindings::homekhelper::guest::ui::ComponentTree,
) -> Result<serde_json::Value> {
    use serde_json::{Map, Number, Value, json};
    use ui_bindings::homekhelper::guest::ui;

    fn add_text_budget(value: &str, maximum: usize, budget: &mut usize) -> Result<()> {
        if value.len() > maximum {
            bail!("typed component tree text exceeds its field limit")
        }
        // JSON escaping can expand a control character to six bytes. Include fixed structural
        // overhead as well so very large typed lists are refused before host-side JSON allocation.
        *budget = budget
            .saturating_add(value.len().saturating_mul(6))
            .saturating_add(16);
        if *budget > MAX_INVOCATION_BYTES {
            bail!("typed component tree exceeds its byte limit")
        }
        Ok(())
    }

    fn valid_operation(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    }

    fn valid_name(value: &str, maximum: usize) -> bool {
        !value.is_empty()
            && value.len() <= maximum
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    }

    fn child_refs(node: &ui::ComponentNode) -> Result<Vec<u32>> {
        let mut children = Vec::new();
        match node {
            ui::ComponentNode::Card(value) => {
                if value.children.len() > 64 {
                    bail!("typed card has too many children")
                }
                children.extend_from_slice(&value.children);
            }
            ui::ComponentNode::Stack(value) => {
                if value.children.len() > 64 {
                    bail!("typed stack has too many children")
                }
                children.extend_from_slice(&value.children);
            }
            ui::ComponentNode::Tabs(value) => {
                if value.items.is_empty() || value.items.len() > 12 {
                    bail!("typed tab count exceeds its limit")
                }
                for item in &value.items {
                    if item.children.len() > 64 {
                        bail!("typed tab has too many children")
                    }
                    children.extend_from_slice(&item.children);
                }
            }
            _ => {}
        }
        Ok(children)
    }

    fn preflight_node(node: &ui::ComponentNode, budget: &mut usize) -> Result<()> {
        *budget = budget.saturating_add(64);
        if *budget > MAX_INVOCATION_BYTES {
            bail!("typed component tree exceeds its byte limit")
        }
        match node {
            ui::ComponentNode::Text(value) => add_text_budget(&value.text, 2048, budget)?,
            ui::ComponentNode::Badge(value) => add_text_budget(&value.text, 256, budget)?,
            ui::ComponentNode::Card(value) => add_text_budget(&value.title, 256, budget)?,
            ui::ComponentNode::Stack(_) => {}
            ui::ComponentNode::Progress(value) => {
                add_text_budget(&value.label, 256, budget)?;
                if !value.value.is_finite()
                    || value.value < 0.0
                    || !value.max.is_finite()
                    || value.max <= 0.0
                {
                    bail!("typed progress values are invalid")
                }
            }
            ui::ComponentNode::Table(value) => {
                if value.columns.is_empty() || value.columns.len() > 12 || value.rows.len() > 100 {
                    bail!("typed table dimensions exceed their limits")
                }
                for column in &value.columns {
                    add_text_budget(column, 128, budget)?;
                }
                for row in &value.rows {
                    if row.len() != value.columns.len() {
                        bail!("typed table row does not match its columns")
                    }
                    for cell in row {
                        add_text_budget(cell, 512, budget)?;
                    }
                }
            }
            ui::ComponentNode::Button(value) => {
                add_text_budget(&value.label, 128, budget)?;
                if !valid_operation(&value.operation) || value.input.len() > 64 {
                    bail!("typed button operation input is invalid")
                }
                let mut names = std::collections::BTreeSet::new();
                for entry in &value.input {
                    if !valid_name(&entry.name, 128) || !names.insert(entry.name.as_str()) {
                        bail!("typed button operation input has invalid or repeated fields")
                    }
                    add_text_budget(&entry.name, 128, budget)?;
                    match &entry.value {
                        ui::InputValue::Scalar(ui::InputScalar::Text(text)) => {
                            add_text_budget(text, 2048, budget)?
                        }
                        ui::InputValue::Scalar(ui::InputScalar::Number(value))
                            if !value.is_finite() =>
                        {
                            bail!("typed button number must be finite")
                        }
                        ui::InputValue::Values(values) => {
                            if values.len() > 32 {
                                bail!("typed button input list exceeds its limit")
                            }
                            for value in values {
                                match value {
                                    ui::InputScalar::Text(text) => {
                                        add_text_budget(text, 2048, budget)?
                                    }
                                    ui::InputScalar::Number(value) if !value.is_finite() => {
                                        bail!("typed button number must be finite")
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            ui::ComponentNode::Form(value) => {
                add_text_budget(&value.title, 256, budget)?;
                add_text_budget(&value.submit_label, 64, budget)?;
                if !valid_operation(&value.operation) || value.fields.len() > 24 {
                    bail!("typed form declaration is invalid")
                }
                let mut names = std::collections::BTreeSet::new();
                for field in &value.fields {
                    if !valid_name(&field.name, 64) || !names.insert(field.name.as_str()) {
                        bail!("typed form has invalid or repeated field names")
                    }
                    add_text_budget(&field.name, 64, budget)?;
                    add_text_budget(&field.label, 128, budget)?;
                    match (&field.field_type, &field.value) {
                        (
                            ui::FormFieldType::Text
                            | ui::FormFieldType::Password
                            | ui::FormFieldType::Select,
                            ui::FieldValue::Text(text),
                        ) => add_text_budget(text, 2048, budget)?,
                        (ui::FormFieldType::Number, ui::FieldValue::Number(value))
                            if value.is_finite() => {}
                        (ui::FormFieldType::Checkbox, ui::FieldValue::Checkbox(_)) => {}
                        _ => bail!("typed form value does not match its field type"),
                    }
                    if field.field_type == ui::FormFieldType::Select {
                        if field.options.is_empty() || field.options.len() > 32 {
                            bail!("typed form select options are invalid")
                        }
                        let ui::FieldValue::Text(selected) = &field.value else {
                            bail!("typed form select value must be text")
                        };
                        let mut option_values = std::collections::BTreeSet::new();
                        for option in &field.options {
                            add_text_budget(&option.label, 128, budget)?;
                            add_text_budget(&option.value, 128, budget)?;
                            if !option_values.insert(option.value.as_str()) {
                                bail!("typed form select option values are duplicated")
                            }
                        }
                        if !option_values.contains(selected.as_str()) {
                            bail!("typed form select value is not one of its options")
                        }
                    } else if !field.options.is_empty() {
                        bail!("typed non-select form field cannot have options")
                    }
                }
            }
            ui::ComponentNode::Tabs(value) => {
                if value.items.is_empty() || value.items.len() > 12 {
                    bail!("typed tab count exceeds its limit")
                }
                for item in &value.items {
                    add_text_budget(&item.label, 128, budget)?;
                }
            }
        }
        Ok(())
    }

    fn validate_graph(tree: &ui::ComponentTree) -> Result<Vec<Vec<usize>>> {
        let node_count = tree.nodes.len();
        if node_count == 0 || node_count > MAX_UI_TREE_NODES || tree.root as usize >= node_count {
            bail!("typed component tree root or node count is invalid")
        }
        let mut edges = vec![Vec::new(); node_count];
        let mut parents = vec![0usize; node_count];
        for (parent, node) in tree.nodes.iter().enumerate() {
            for child in child_refs(node)? {
                let child = child as usize;
                if child >= node_count {
                    bail!("typed component child index is out of range")
                }
                parents[child] += 1;
                if parents[child] > 1 {
                    bail!("typed component node has duplicate parents")
                }
                edges[parent].push(child);
            }
        }
        let root = tree.root as usize;
        for (index, parent_count) in parents.iter().enumerate() {
            if (index == root && *parent_count != 0) || (index != root && *parent_count != 1) {
                bail!("typed component tree has an invalid parent relationship")
            }
        }
        fn walk(index: usize, depth: usize, edges: &[Vec<usize>], marks: &mut [u8]) -> Result<()> {
            if depth > MAX_UI_TREE_DEPTH {
                bail!("typed component tree exceeds its depth limit")
            }
            if marks[index] == 1 {
                bail!("typed component tree contains a cycle")
            }
            if marks[index] == 2 {
                bail!("typed component node is referenced more than once")
            }
            marks[index] = 1;
            for child in &edges[index] {
                walk(*child, depth + 1, edges, marks)?;
            }
            marks[index] = 2;
            Ok(())
        }
        let mut marks = vec![0u8; node_count];
        walk(root, 0, &edges, &mut marks)?;
        if marks.iter().any(|mark| *mark != 2) {
            bail!("typed component tree contains unreachable nodes")
        }
        Ok(edges)
    }

    let _edges = validate_graph(&tree)?;
    let mut byte_budget = 0;
    for node in &tree.nodes {
        preflight_node(node, &mut byte_budget)?;
    }

    fn scalar(value: &ui::InputScalar) -> Result<Value> {
        Ok(match value {
            ui::InputScalar::Text(value) => Value::String(value.clone()),
            ui::InputScalar::Number(value) => {
                Value::Number(Number::from_f64(*value).context("typed UI number must be finite")?)
            }
            ui::InputScalar::Checkbox(value) => Value::Bool(*value),
            ui::InputScalar::NullValue => Value::Null,
        })
    }

    fn field_value(field_type: &ui::FormFieldType, value: &ui::FieldValue) -> Result<Value> {
        match (field_type, value) {
            (
                ui::FormFieldType::Text | ui::FormFieldType::Password | ui::FormFieldType::Select,
                ui::FieldValue::Text(value),
            ) => Ok(Value::String(value.clone())),
            (ui::FormFieldType::Number, ui::FieldValue::Number(value)) => Ok(Value::Number(
                Number::from_f64(*value).context("typed UI field number must be finite")?,
            )),
            (ui::FormFieldType::Checkbox, ui::FieldValue::Checkbox(value)) => {
                Ok(Value::Bool(*value))
            }
            _ => bail!("typed UI form value does not match its field type"),
        }
    }

    fn convert(tree: &ui::ComponentTree, index: usize) -> Result<Value> {
        Ok(match &tree.nodes[index] {
            ui::ComponentNode::Text(value) => json!({
                "type": "text",
                "text": &value.text,
                "tone": match value.tone {
                    ui::TextTone::Body => "body",
                    ui::TextTone::Muted => "muted",
                    ui::TextTone::Title => "title",
                },
            }),
            ui::ComponentNode::Badge(value) => json!({
                "type": "badge",
                "text": &value.text,
                "tone": match value.tone {
                    ui::BadgeTone::Neutral => "neutral",
                    ui::BadgeTone::Success => "success",
                    ui::BadgeTone::Warning => "warning",
                    ui::BadgeTone::Danger => "danger",
                },
            }),
            ui::ComponentNode::Card(value) => json!({
                "type": "card",
                "title": &value.title,
                "children": value.children.iter().map(|child| convert(tree, *child as usize)).collect::<Result<Vec<_>>>()?,
            }),
            ui::ComponentNode::Stack(value) => json!({
                "type": "stack",
                "direction": match value.direction {
                    ui::StackDirection::Vertical => "vertical",
                    ui::StackDirection::Horizontal => "horizontal",
                },
                "children": value.children.iter().map(|child| convert(tree, *child as usize)).collect::<Result<Vec<_>>>()?,
            }),
            ui::ComponentNode::Progress(value) => json!({
                "type": "progress",
                "label": &value.label,
                "value": value.value,
                "max": value.max,
            }),
            ui::ComponentNode::Table(value) => json!({
                "type": "table",
                "columns": &value.columns,
                "rows": &value.rows,
            }),
            ui::ComponentNode::Button(value) => {
                let mut input = Map::new();
                for entry in &value.input {
                    let item = match &entry.value {
                        ui::InputValue::Scalar(value) => scalar(value)?,
                        ui::InputValue::Values(values) => {
                            Value::Array(values.iter().map(scalar).collect::<Result<Vec<_>>>()?)
                        }
                    };
                    if input.insert(entry.name.clone(), item).is_some() {
                        bail!("typed UI operation input has duplicate field names")
                    }
                }
                json!({
                    "type": "button",
                    "label": &value.label,
                    "operation": &value.operation,
                    "input": Value::Object(input),
                })
            }
            ui::ComponentNode::Form(value) => {
                let mut fields = Vec::with_capacity(value.fields.len());
                for field in &value.fields {
                    let kind = match &field.field_type {
                        ui::FormFieldType::Text => "text",
                        ui::FormFieldType::Number => "number",
                        ui::FormFieldType::Password => "password",
                        ui::FormFieldType::Checkbox => "checkbox",
                        ui::FormFieldType::Select => "select",
                    };
                    let default = field_value(&field.field_type, &field.value)?;
                    fields.push(json!({
                        "name": &field.name,
                        "label": &field.label,
                        "type": kind,
                        "value": default,
                        "options": field.options
                            .iter()
                            .map(|option| json!({"label": &option.label, "value": &option.value}))
                            .collect::<Vec<_>>(),
                    }));
                }
                json!({
                    "type": "form",
                    "title": &value.title,
                    "submit_label": &value.submit_label,
                    "operation": &value.operation,
                    "fields": fields,
                })
            }
            ui::ComponentNode::Tabs(value) => json!({
                "type": "tabs",
                "items": value.items.iter().map(|item| {
                    Ok(json!({
                        "label": &item.label,
                        "children": item.children.iter().map(|child| convert(tree, *child as usize)).collect::<Result<Vec<_>>>()?,
                    }))
                }).collect::<Result<Vec<_>>>()?,
            }),
        })
    }

    let result = json!({"component_tree": convert(&tree, tree.root as usize)?});
    validate_component_tree_result(&result)?;
    if serde_json::to_vec(&result)?.len() > MAX_INVOCATION_BYTES {
        bail!("typed component tree exceeds its byte limit")
    }
    Ok(result)
}

#[cfg(feature = "worker")]
pub fn execute_component(request: &Request) -> Result<serde_json::Value> {
    execute_component_with_state(request).map(|(value, _)| value)
}

#[cfg(feature = "worker")]
pub fn execute_component_with_state(
    request: &Request,
) -> Result<(serde_json::Value, Option<Vec<PluginStateMutation>>)> {
    execute_component_with_state_in(
        request,
        std::path::Path::new(AUTHORIZATION_SOCKET_DIRECTORY),
    )
}

#[cfg(feature = "worker")]
fn execute_component_with_state_in(
    request: &Request,
    authorization_socket_directory: &std::path::Path,
) -> Result<(serde_json::Value, Option<Vec<PluginStateMutation>>)> {
    if request.invocation_abi_version == 3 {
        return execute_typed_ui_component(request, authorization_socket_directory);
    }

    use wasmtime::component::{Component, HasSelf, Linker};
    use wasmtime::error::Context as WasmtimeContext;
    use wasmtime::{Config, Engine, Store, StoreLimitsBuilder};

    let bytes = decode_request_component_in(request, authorization_socket_directory)?;
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.consume_fuel(true);
    let engine = WasmtimeContext::context(Engine::new(&config), "create bounded component engine")?;
    let component = WasmtimeContext::context(Component::new(&engine, &bytes), "compile component")?;
    let limits = StoreLimitsBuilder::new()
        .memory_size(request.max_memory_bytes)
        .memories(1)
        .tables(request.max_tables)
        .table_elements(request.max_table_elements)
        .instances(request.max_instances)
        .build();
    let mut store = Store::new(
        &engine,
        HostState {
            limits,
            capabilities: request.capabilities.iter().copied().collect(),
            plugin_state: request.plugin_state.clone().map(PluginStateSession::new),
            authorization_rpc: request.authorization_rpc.clone(),
            authorization_socket_directory: authorization_socket_directory.to_path_buf(),
        },
    );
    store.limiter(|state| &mut state.limits);
    WasmtimeContext::context(store.set_fuel(request.fuel), "set component fuel")?;
    store.set_hostcall_fuel(request.max_hostcall_fuel);
    store.set_max_component_handles(request.max_component_handles);

    // Only the WIT-generated version/capability probes are linked. WASI and any extra plugin
    // interface have no linker entry and therefore fail instantiation.
    let mut linker = Linker::new(&engine);
    WasmtimeContext::context(
        bindings::Plugin::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state),
        "link fixed component host interface",
    )?;
    let instance = WasmtimeContext::context(
        bindings::Plugin::instantiate(&mut store, &component, &linker),
        "instantiate component; unsupported imports are denied",
    )?;
    let payload = serde_json::to_string(&request.input)?;
    let output = WasmtimeContext::context(
        instance.call_run(&mut store, &payload),
        "call component run export",
    )?;
    if output.len() > MAX_INVOCATION_BYTES {
        bail!("component output exceeds its byte limit")
    }
    let value: serde_json::Value = anyhow::Context::context(
        serde_json::from_str(&output),
        "component output is not valid JSON",
    )?;
    validate_component_tree_result(&value)?;
    let plugin_state = store
        .data_mut()
        .plugin_state
        .as_mut()
        .map(PluginStateSession::take_mutations);
    Ok((value, plugin_state))
}

#[cfg(feature = "worker")]
fn execute_typed_ui_component(
    request: &Request,
    authorization_socket_directory: &std::path::Path,
) -> Result<(serde_json::Value, Option<Vec<PluginStateMutation>>)> {
    use wasmtime::component::{Component, HasSelf, Linker};
    use wasmtime::error::Context as WasmtimeContext;
    use wasmtime::{Config, Engine, Store, StoreLimitsBuilder};

    if request.invocation_abi_version != 3 {
        bail!("typed UI component executor requires invocation ABI v3")
    }
    let bytes = decode_request_component_in(request, authorization_socket_directory)?;
    let mut config = Config::new();
    config.wasm_component_model(true);
    config.consume_fuel(true);
    let engine = WasmtimeContext::context(Engine::new(&config), "create bounded component engine")?;
    let component = WasmtimeContext::context(Component::new(&engine, &bytes), "compile component")?;
    let limits = StoreLimitsBuilder::new()
        .memory_size(request.max_memory_bytes)
        .memories(1)
        .tables(request.max_tables)
        .table_elements(request.max_table_elements)
        .instances(request.max_instances)
        .build();
    let mut store = Store::new(
        &engine,
        HostState {
            limits,
            capabilities: request.capabilities.iter().copied().collect(),
            plugin_state: request.plugin_state.clone().map(PluginStateSession::new),
            authorization_rpc: request.authorization_rpc.clone(),
            authorization_socket_directory: authorization_socket_directory.to_path_buf(),
        },
    );
    store.limiter(|state| &mut state.limits);
    WasmtimeContext::context(store.set_fuel(request.fuel), "set component fuel")?;
    store.set_hostcall_fuel(request.max_hostcall_fuel);
    store.set_max_component_handles(request.max_component_handles);

    let mut linker = Linker::new(&engine);
    WasmtimeContext::context(
        ui_bindings::PluginUi::add_to_linker::<_, HasSelf<_>>(&mut linker, |state| state),
        "link fixed typed UI component host interface",
    )?;
    let instance = WasmtimeContext::context(
        ui_bindings::PluginUi::instantiate(&mut store, &component, &linker),
        "instantiate typed UI component; unsupported imports are denied",
    )?;
    let payload = serde_json::to_string(&request.input)?;
    let output = WasmtimeContext::context(
        instance.call_run_ui(&mut store, &payload),
        "call typed component run-ui export",
    )?;
    let value = typed_ui_component_to_json(output)?;
    let plugin_state = store
        .data_mut()
        .plugin_state
        .as_mut()
        .map(PluginStateSession::take_mutations);
    Ok((value, plugin_state))
}

pub fn validate_socket_activation(
    listen_pid: &str,
    listen_fds: &str,
    current_pid: u32,
) -> Result<()> {
    if listen_pid.parse::<u32>().ok() != Some(current_pid)
        || listen_fds.parse::<u32>().ok() != Some(1)
    {
        bail!("component worker requires exactly one systemd-activated socket")
    }
    Ok(())
}

pub fn validate_worker_args(args: &[String]) -> Result<()> {
    if args.len() != 1 || args[0] != "--socket-worker" {
        bail!("worker accepts only the systemd socket activation mode")
    }
    Ok(())
}

#[cfg(all(feature = "worker", target_os = "linux"))]
pub async fn run_socket_worker() -> Result<()> {
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixListener as StdUnixListener;
    use tokio::net::UnixListener;

    validate_socket_activation(
        &std::env::var("LISTEN_PID").context("missing systemd LISTEN_PID")?,
        &std::env::var("LISTEN_FDS").context("missing systemd LISTEN_FDS")?,
        std::process::id(),
    )?;
    // SAFETY: systemd passes exactly one listening AF_UNIX descriptor as fd 3 after the
    // activation variables above have been validated. Ownership transfers to `StdUnixListener`.
    let listener = unsafe { StdUnixListener::from_raw_fd(3) };
    listener
        .set_nonblocking(true)
        .context("set activated worker socket nonblocking")?;
    let listener = UnixListener::from_std(listener).context("adopt activated worker socket")?;
    loop {
        let Some(stream) = accept_with_idle(
            &listener,
            std::time::Duration::from_secs(WORKER_IDLE_SHUTDOWN_SECS),
        )
        .await?
        else {
            return Ok(());
        };
        handle_connection(stream).await?;
    }
}

#[cfg(all(feature = "worker", not(target_os = "linux")))]
pub async fn run_socket_worker() -> Result<()> {
    bail!("systemd socket-activated component worker is supported only on Linux")
}

#[cfg(feature = "worker")]
async fn handle_connection<S>(stream: S) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncWriteExt, BufReader};

    let (read, mut write) = tokio::io::split(stream);
    let mut read = BufReader::new(read);
    let frame = read_bounded_line_with_timeout(
        &mut read,
        MAX_FRAME_BYTES,
        std::time::Duration::from_secs(WORKER_REQUEST_READ_TIMEOUT_SECS),
    )
    .await;
    let response = match frame {
        Ok(Some(frame)) => {
            match parse_request_frame(&frame)
                .and_then(|request| execute_component_with_state(&request))
            {
                Ok((result, plugin_state)) => Response {
                    result: Some(result),
                    error: None,
                    plugin_state,
                },
                Err(error) => Response {
                    result: None,
                    error: Some(error.to_string().chars().take(MAX_ERROR_BYTES).collect()),
                    plugin_state: None,
                },
            }
        }
        Ok(None) => return Ok(()),
        Err(error) => Response {
            result: None,
            error: Some(error.to_string().chars().take(MAX_ERROR_BYTES).collect()),
            plugin_state: None,
        },
    };
    let mut frame = serde_json::to_vec(&response)?;
    if frame.len() + 1 > 256 * 1024 {
        bail!("component worker response exceeds its frame limit")
    }
    frame.push(b'\n');
    write.write_all(&frame).await?;
    write.flush().await?;
    Ok(())
}

#[cfg(all(feature = "worker", target_os = "linux"))]
async fn accept_with_idle(
    listener: &tokio::net::UnixListener,
    idle: std::time::Duration,
) -> Result<Option<tokio::net::UnixStream>> {
    match tokio::time::timeout(idle, listener.accept()).await {
        Err(_) => Ok(None),
        Ok(Err(error)) => Err(error).context("accept component worker request"),
        Ok(Ok((stream, _))) => Ok(Some(stream)),
    }
}

#[cfg(feature = "worker")]
async fn read_bounded_line(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    maximum: usize,
) -> Result<Option<Vec<u8>>> {
    use tokio::io::AsyncBufReadExt;
    let mut output = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if output.is_empty() {
                Ok(None)
            } else {
                bail!("component worker request ended before its newline")
            };
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let count = newline.map_or(available.len(), |index| index + 1);
        if output.len().saturating_add(count) > maximum {
            bail!("component worker request exceeds its frame limit")
        }
        output.extend_from_slice(&available[..count]);
        reader.consume(count);
        if newline.is_some() {
            return Ok(Some(output));
        }
    }
}

#[cfg(feature = "worker")]
async fn read_bounded_line_with_timeout(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    maximum: usize,
    timeout: std::time::Duration,
) -> Result<Option<Vec<u8>>> {
    tokio::time::timeout(timeout, read_bounded_line(reader, maximum))
        .await
        .map_err(|_| anyhow::anyhow!("component worker request timed out"))?
}

#[cfg(all(test, feature = "worker"))]
mod tests {
    use super::*;
    use crate::bindings::homekhelper::guest::host::Host as _;
    use base64::Engine as _;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    const QUERY_RESULT: &str = r#"{"component_tree":{"type":"card","title":"query-result"}}"#;

    fn fixture_component_text(pages: u32, body: &str, import_name: &str) -> String {
        fixture_component_text_with_result(pages, body, import_name, QUERY_RESULT)
    }

    fn fixture_component_text_with_result(
        pages: u32,
        body: &str,
        import_name: &str,
        result: &str,
    ) -> String {
        let escaped = result.replace('"', "\\\"");
        let source = format!(
            r#"(component
              (type $host (instance
                (export "host-api-version" (func (result s32)))
                (export "capability-granted" (func (param "capability" s32) (result s32)))))
              (import "{import_name}" (instance $host (type $host)))
              (core module $m
                (memory (export "memory") {pages})
                (data (i32.const 16) "{escaped}")
                (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                  i32.const 4096)
                (func (export "run") (param i32 i32) (result i32)
                  {body}
                  i32.const 0
                  i32.const 16
                  i32.store
                  i32.const 4
                  i32.const {output_len}
                  i32.store
                  i32.const 0))
              (core instance $i (instantiate $m))
              (type $run-type (func (param "input" string) (result string)))
              (func $run (type $run-type)
                (canon lift (core func $i "run")
                  (memory (core memory $i "memory"))
                  (realloc (core func $i "realloc"))
                  string-encoding=utf8))
              (export "run" (func $run)))"#,
            output_len = result.len(),
        );
        source
    }

    fn fixture_component(pages: u32, body: &str, import_name: &str) -> Vec<u8> {
        wat::parse_str(fixture_component_text(pages, body, import_name))
            .expect("component fixture WAT must parse")
    }

    fn fixture_component_with_result(result: &str) -> Vec<u8> {
        wat::parse_str(fixture_component_text_with_result(
            1,
            "",
            "homekhelper:guest/host@1.0.0",
            result,
        ))
        .expect("component fixture WAT must parse")
    }

    fn request(component: &[u8], fuel: u64, memory: usize) -> Request {
        Request {
            component_base64: base64::engine::general_purpose::STANDARD.encode(component),
            invocation_abi_version: 2,
            input: serde_json::json!({"query":"select 1"}),
            fuel,
            max_memory_bytes: memory,
            max_tables: 1,
            max_table_elements: 10_000,
            max_instances: 1,
            max_component_handles: 1024,
            max_hostcall_fuel: MAX_INVOCATION_BYTES,
            capabilities: vec![1],
            plugin_state: None,
            authorization_rpc: None,
        }
    }

    #[test]
    fn worker_requires_socket_mode_and_exact_systemd_activation() {
        assert!(validate_worker_args(&["--socket-worker".into()]).is_ok());
        assert!(validate_worker_args(&[]).is_err());
        assert!(validate_worker_args(&["--stdio-worker".into()]).is_err());
        assert!(validate_worker_args(&["--socket-worker".into(), "extra".into()]).is_err());
        assert!(validate_socket_activation("42", "1", 42).is_ok());
        assert!(validate_socket_activation("41", "1", 42).is_err());
        assert!(validate_socket_activation("42", "2", 42).is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn socket_activation_worker_exits_after_idle_timeout() {
        use std::{
            os::unix::net::UnixListener,
            sync::atomic::{AtomicU64, Ordering},
        };
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "homekhelper-worker-idle-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(listener).unwrap();
        assert!(
            accept_with_idle(&listener, std::time::Duration::from_millis(5))
                .await
                .unwrap()
                .is_none()
        );
        drop(listener);
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn malformed_socket_request_gets_bounded_error_response() {
        let (mut client, worker_stream) = tokio::io::duplex(4096);
        let worker = tokio::spawn(handle_connection(worker_stream));
        client.write_all(b"{}\n").await.unwrap();
        let mut client = tokio::io::BufReader::new(client);
        let mut response = Vec::new();
        client.read_until(b'\n', &mut response).await.unwrap();
        worker.await.unwrap().unwrap();
        let response: Response = serde_json::from_slice(&response[..response.len() - 1]).unwrap();
        assert!(response.result.is_none());
        assert!(response.error.is_some());
    }

    #[tokio::test]
    async fn socket_protocol_executes_component_and_returns_json_result() {
        let component = fixture_component(1, "", "homekhelper:guest/host@1.0.0");
        let request = request(&component, 100_000, 64 * 1024);
        let mut frame = serde_json::to_vec(&request).unwrap();
        frame.push(b'\n');

        let (mut client, worker_stream) = tokio::io::duplex(MAX_FRAME_BYTES + 1);
        let worker = tokio::spawn(handle_connection(worker_stream));
        client.write_all(&frame).await.unwrap();

        let mut client = tokio::io::BufReader::new(client);
        let mut response_frame = Vec::new();
        client.read_until(b'\n', &mut response_frame).await.unwrap();
        worker.await.unwrap().unwrap();

        let response: Response =
            serde_json::from_slice(&response_frame[..response_frame.len() - 1]).unwrap();
        assert!(response.error.is_none());
        assert_eq!(
            response.result,
            Some(serde_json::from_str(QUERY_RESULT).unwrap())
        );
    }

    #[tokio::test]
    async fn incomplete_connection_is_bounded_by_read_timeout() {
        let (client, worker_stream) = tokio::io::duplex(64);
        let (read, _write) = tokio::io::split(worker_stream);
        let mut read = tokio::io::BufReader::new(read);
        let result = read_bounded_line_with_timeout(
            &mut read,
            MAX_FRAME_BYTES,
            std::time::Duration::from_millis(5),
        )
        .await;
        assert!(result.is_err());
        drop(client);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unix_socket_client_connects_and_receives_worker_response() {
        use std::{
            os::unix::net::UnixListener as StdUnixListener,
            sync::atomic::{AtomicU64, Ordering},
        };
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "homekhelper-worker-connection-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let std_listener = StdUnixListener::bind(&path).unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(std_listener).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream).await.unwrap();
        });

        let client = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (read, mut write) = tokio::io::split(client);
        write.write_all(b"{}\n").await.unwrap();
        let mut client = tokio::io::BufReader::new(read);
        let mut response = Vec::new();
        client.read_until(b'\n', &mut response).await.unwrap();
        server.await.unwrap();
        let response: Response = serde_json::from_slice(&response[..response.len() - 1]).unwrap();
        assert!(response.result.is_none());
        assert!(response.error.is_some());
        drop(client);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn valid_wit_component_executes_query_and_returns_component_tree_json() {
        let fixture = fixture_component(1, "", "homekhelper:guest/host@1.0.0");
        let result = execute_component(&request(&fixture, 100_000, 64 * 1024)).unwrap();
        assert_eq!(
            result,
            serde_json::from_str::<serde_json::Value>(QUERY_RESULT).unwrap()
        );
    }

    #[test]
    #[ignore = "build the SDK WIT guest first with tools/wasm_component_sdk_ui_test.sh"]
    fn sdk_wit_guest_executes_typed_ui_and_capability_scoped_state() {
        use std::io::{BufRead as _, Write as _};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let guest_path = std::env::var_os("HOMEKHELPER_TYPED_UI_GUEST_WASM")
            .expect("test script sets HOMEKHELPER_TYPED_UI_GUEST_WASM");
        let guest_module = std::fs::read(guest_path).expect("read compiled SDK guest module");
        let mut encoder = wit_component::ComponentEncoder::default()
            .module(&guest_module)
            .expect("SDK guest module contains component type metadata")
            .validate(true);
        let component = encoder
            .encode()
            .expect("componentize the SDK guest against its embedded WIT world");
        assert!(
            component.len() <= super::MAX_COMPONENT_BYTES,
            "optimized SDK component fixture must remain within the production byte limit"
        );

        // The optimized wit-bindgen guest has an 18-page minimum memory. Keep its fixture cap
        // small and explicit rather than weakening the worker's production memory policy.
        let mut request = request(&component, 1_000_000, 2 * 1024 * 1024);
        request.invocation_abi_version = 3;
        request.max_instances = MAX_COMPONENT_INSTANCES;
        request.max_tables = MAX_COMPONENT_TABLES;
        request.input = serde_json::json!("fixture invocation");
        request.capabilities = vec![1, 3];
        request.plugin_state = Some(PluginStateSeed {
            read_allowed: true,
            write_allowed: true,
            delete_allowed: true,
            entries: vec![
                PluginStateEntry {
                    key: "example.status".into(),
                    value: r#"{"status":"seeded"}"#.into(),
                },
                PluginStateEntry {
                    key: "example.transient".into(),
                    value: "temporary".into(),
                },
            ],
        });
        let authorization_directory =
            std::env::temp_dir().join(format!("hkwa-{}", std::process::id()));
        std::fs::create_dir(&authorization_directory).unwrap();
        std::fs::set_permissions(
            &authorization_directory,
            std::fs::Permissions::from_mode(0o2750),
        )
        .unwrap();
        let token = "12345678-1234-4234-8234-123456789abc";
        let authorization_socket =
            authorization_directory.join(format!("homekhelper-wasm-auth-{token}.sock"));
        let listener = UnixListener::bind(&authorization_socket).unwrap();
        std::fs::set_permissions(
            &authorization_socket,
            std::fs::Permissions::from_mode(0o660),
        )
        .unwrap();
        request.authorization_rpc = Some(AuthorizationRpc {
            socket_path: authorization_socket.to_string_lossy().into_owned(),
            token: token.into(),
        });
        assert!(valid_authorization_rpc_in(
            request.authorization_rpc.as_ref().unwrap(),
            &authorization_directory
        ));
        let authorization_server = std::thread::spawn(move || {
            for (resource, allowed) in [("share:photos", true), ("share:private", false)] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut frame = Vec::new();
                std::io::BufReader::new(stream.try_clone().unwrap())
                    .read_until(b'\n', &mut frame)
                    .unwrap();
                let query: serde_json::Value =
                    serde_json::from_slice(&frame[..frame.len() - 1]).unwrap();
                assert_eq!(query["token"], token);
                assert_eq!(query["resource"], resource);
                assert_eq!(query["action"], "share.connect");
                assert!(query.get("subject").is_none());
                let mut response =
                    serde_json::to_vec(&serde_json::json!({"allowed":allowed,"error":null}))
                        .unwrap();
                response.push(b'\n');
                stream.write_all(&response).unwrap();
                stream.flush().unwrap();
            }
        });
        let (result, mutations) =
            execute_component_with_state_in(&request, &authorization_directory)
                .expect("execute typed run-ui export");
        authorization_server.join().unwrap();

        assert_eq!(
            result["component_tree"]["type"],
            serde_json::Value::String("card".into())
        );
        assert_eq!(
            result["component_tree"]["title"],
            serde_json::Value::String("HomeKhelper component plugin".into())
        );
        assert_eq!(
            result["component_tree"]["children"][0]["text"],
            serde_json::Value::String("Ready".into())
        );
        assert_eq!(
            result["component_tree"]["children"][1]["children"][0]["text"],
            serde_json::Value::String("Typed WIT state read: seeded".into())
        );
        assert_eq!(
            result["component_tree"]["children"][1]["children"][1]["text"],
            serde_json::Value::String("Typed WIT log call: accepted".into())
        );
        assert_eq!(
            result["component_tree"]["children"][1]["children"][2]["text"],
            serde_json::Value::String("Typed WIT state delete: deleted".into())
        );
        assert_eq!(
            result["component_tree"]["children"][1]["children"][3]["text"],
            serde_json::Value::String("Central ACL share:photos: allowed".into())
        );
        assert_eq!(
            result["component_tree"]["children"][1]["children"][4]["text"],
            serde_json::Value::String("Central ACL share:private: denied".into())
        );
        assert_eq!(
            result["component_tree"]["children"][2],
            serde_json::json!({
                "type": "button",
                "label": "Refresh",
                "operation": "status.refresh",
                "input": {"scope": "all", "include_apps": true}
            })
        );
        assert_eq!(
            result["component_tree"]["children"][3],
            serde_json::json!({
                "type": "form",
                "title": "Display settings",
                "submit_label": "Save settings",
                "operation": "settings.update",
                "fields": [
                    {
                        "name": "density",
                        "label": "Density",
                        "type": "select",
                        "value": "comfortable",
                        "options": [
                            {"label": "Comfortable", "value": "comfortable"},
                            {"label": "Compact", "value": "compact"}
                        ]
                    },
                    {
                        "name": "show_details",
                        "label": "Show details",
                        "type": "checkbox",
                        "value": true,
                        "options": []
                    }
                ]
            })
        );
        assert_eq!(
            mutations,
            Some(vec![
                PluginStateMutation {
                    key: "example.status".into(),
                    value: Some(r#"{"status":"updated"}"#.into()),
                },
                PluginStateMutation {
                    key: "example.transient".into(),
                    value: None,
                },
            ])
        );
        std::fs::remove_file(authorization_socket).unwrap();
        std::fs::remove_dir(authorization_directory).unwrap();
    }

    #[test]
    fn component_execution_rejects_invalid_component_tree_before_returning_it() {
        let fixture = fixture_component_with_result(
            r#"{"component_tree":{"type":"html","content":"<script>bad()</script>"}}"#,
        );
        let error = execute_component(&request(&fixture, 100_000, 64 * 1024)).unwrap_err();
        assert!(format!("{error:#}").contains("unsupported"));
    }

    #[test]
    fn component_tree_host_validator_accepts_supported_data_and_ignores_plain_results() {
        let result = serde_json::json!({
            "component_tree": {
                "type": "card",
                "title": "Storage",
                "children": [
                    {"type":"badge", "text":"Healthy", "tone":"success"},
                    {"type":"progress", "label":"Usage", "value":40, "max":100},
                    {"type":"table", "columns":["Name"], "rows":[["data"]]},
                    {"type":"button", "label":"Refresh", "operation":"refresh_status", "input":{}},
                    {"type":"form", "title":"Policy", "submit_label":"Save", "operation":"set_policy", "fields":[
                        {"name":"mode", "label":"Mode", "type":"select", "value":"balanced", "options":[{"label":"Balanced", "value":"balanced"}]},
                        {"name":"priority", "label":"Priority", "type":"number", "value":2},
                        {"name":"enabled", "label":"Enabled", "type":"checkbox", "value":true}
                    ]},
                    {"type":"tabs", "items":[{"label":"Overview", "children":[{"type":"text", "text":"Ready", "tone":"muted"}]}]}
                ]
            }
        });
        assert!(validate_component_tree_result(&result).is_ok());
        assert!(validate_component_tree_result(&serde_json::json!({"status":"ok"})).is_ok());
    }

    #[test]
    fn component_tree_host_validator_matches_browser_defaults_for_optional_fields() {
        let result = serde_json::json!({
            "component_tree": {
                "type": "card",
                "children": [
                    {"type":"button", "label":"Refresh", "operation":"refresh_status"},
                    {"type":"form", "operation":"set_policy", "fields":[{"name":"enabled"}]},
                    {"type":"tabs", "items":[{"label":"Overview"}]}
                ]
            }
        });
        assert!(validate_component_tree_result(&result).is_ok());
    }

    #[test]
    fn component_tree_host_validator_accepts_bounded_nested_action_inputs() {
        let result = serde_json::json!({
            "component_tree": {
                "type":"button",
                "label":"Mount",
                "operation":"storage.mount",
                "input":{
                    "options":{"recursive":true,"compression":"zstd"},
                    "targets":[{"path":"data","read_only":false}]
                }
            }
        });
        assert!(validate_component_tree_result(&result).is_ok());
    }

    #[test]
    fn component_tree_host_validator_rejects_untrusted_shapes_and_excesses() {
        let too_deep_input = (0..=4).fold(
            serde_json::json!(true),
            |child, _| serde_json::json!({"nested":child}),
        );
        for result in [
            serde_json::json!({"component_tree":{"type":"raw_html", "html":"<b>bad</b>"}}),
            serde_json::json!({"component_tree":{"type":"text", "text":"hello", "html":"<img>"}}),
            serde_json::json!({"component_tree":{"type":"button", "label":"Run", "operation":"run", "input":{"nested":too_deep_input}}}),
            serde_json::json!({"component_tree":{"type":"button", "label":"Run", "operation":"run", "input":{"nested key":true}}}),
            serde_json::json!({"component_tree":{"type":"button", "label":"Run", "operation":"run", "input":{"values":[[[1]]]}}}),
            serde_json::json!({"component_tree":{"type":"tabs", "items":[]}}),
        ] {
            assert!(
                validate_component_tree_result(&result).is_err(),
                "accepted {result}"
            );
        }

        let too_deep = (0..=MAX_UI_TREE_DEPTH).fold(
            serde_json::json!({"type":"text", "text":"leaf"}),
            |child, _| serde_json::json!({"type":"card", "children":[child]}),
        );
        assert!(
            validate_component_tree_result(&serde_json::json!({"component_tree":too_deep}))
                .is_err()
        );

        let too_many_nodes = serde_json::json!({
            "component_tree": {
                "type":"stack",
                "children": (0..64).map(|_| serde_json::json!({
                    "type":"stack",
                    "children": (0..4).map(|_| serde_json::json!({"type":"text", "text":"x"})).collect::<Vec<_>>()
                })).collect::<Vec<_>>()
            }
        });
        assert!(validate_component_tree_result(&too_many_nodes).is_err());
    }

    #[test]
    fn typed_wit_tree_rebuilds_indexed_nodes_and_rejects_invalid_graphs() {
        use ui_bindings::homekhelper::guest::ui;

        let tree = ui::ComponentTree {
            root: 0,
            nodes: vec![
                ui::ComponentNode::Card(ui::CardComponent {
                    title: "Storage".into(),
                    children: vec![1],
                }),
                ui::ComponentNode::Text(ui::TextComponent {
                    text: "Healthy".into(),
                    tone: ui::TextTone::Body,
                }),
            ],
        };
        let result = typed_ui_component_to_json(tree).expect("valid indexed tree is converted");
        assert_eq!(result["component_tree"]["type"], "card");
        assert_eq!(result["component_tree"]["children"][0]["text"], "Healthy");

        let cycle = ui::ComponentTree {
            root: 0,
            nodes: vec![ui::ComponentNode::Stack(ui::StackComponent {
                direction: ui::StackDirection::Vertical,
                children: vec![0],
            })],
        };
        assert!(typed_ui_component_to_json(cycle).is_err());

        let unreachable = ui::ComponentTree {
            root: 0,
            nodes: vec![
                ui::ComponentNode::Text(ui::TextComponent {
                    text: "Visible".into(),
                    tone: ui::TextTone::Body,
                }),
                ui::ComponentNode::Text(ui::TextComponent {
                    text: "Unreachable".into(),
                    tone: ui::TextTone::Body,
                }),
            ],
        };
        assert!(typed_ui_component_to_json(unreachable).is_err());
    }

    #[test]
    fn wit_capability_probe_observes_only_the_invocation_grant() {
        let fixture = wat::parse_str(include_str!(
            "../tests/fixtures/capability-probe.component.wat"
        ))
        .expect("capability probe component fixture must parse");

        let granted = execute_component(&request(&fixture, 100_000, 64 * 1024)).unwrap();
        assert_eq!(granted, serde_json::json!({"granted": true}));

        let mut denied_request = request(&fixture, 100_000, 64 * 1024);
        denied_request.capabilities.clear();
        let denied = execute_component(&denied_request).unwrap();
        assert_eq!(denied, serde_json::json!({"granted": false}));
    }

    #[test]
    fn reserved_notification_grant_is_accepted_but_not_advertised_to_legacy_components() {
        let source = include_str!("../tests/fixtures/capability-probe.component.wat")
            .replace("i32.const 1\n      call 0", "i32.const 2\n      call 0");
        let fixture = wat::parse_str(source).expect("notification probe component fixture parses");
        let mut legacy_request = request(&fixture, 100_000, 64 * 1024);
        legacy_request.capabilities = vec![NOTIFICATIONS_CAPABILITY_CODE];

        let result = execute_component(&legacy_request).unwrap();
        assert_eq!(result, serde_json::json!({"granted": false}));
    }

    #[test]
    fn component_with_unrecognized_import_is_denied() {
        let fixture = fixture_component(1, "", "evil:network/socket@1.0.0");
        let error = execute_component(&request(&fixture, 100_000, 64 * 1024)).unwrap_err();
        assert!(format!("{error:#}").contains("unsupported imports"));
    }

    #[test]
    fn component_initial_memory_and_fuel_are_bounded() {
        let oversized_memory = fixture_component(2, "", "homekhelper:guest/host@1.0.0");
        assert!(execute_component(&request(&oversized_memory, 100_000, 64 * 1024)).is_err());

        let infinite = fixture_component(
            1,
            "(loop $forever br $forever)",
            "homekhelper:guest/host@1.0.0",
        );
        let error = execute_component(&request(&infinite, 100, 64 * 1024)).unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("fuel") || error.contains("Fuel"), "{error}");
    }

    #[test]
    fn invalid_wit_export_shape_is_rejected() {
        let mut source = fixture_component_text(1, "", "homekhelper:guest/host@1.0.0");
        source = source.replace("(result string)", "(result s32)");
        let request = request(source.as_bytes(), 100_000, 64 * 1024);
        assert!(execute_component(&request).is_err());
    }

    #[test]
    fn malformed_oversized_and_bad_component_frames_are_rejected() {
        assert!(parse_request_frame(b"not-json\n").is_err());
        assert!(parse_request_frame(&vec![b'x'; MAX_FRAME_BYTES + 1]).is_err());
        assert!(parse_request_frame(b"{}\n").is_err());

        let large_input = serde_json::Value::String("x".repeat(MAX_INVOCATION_BYTES + 1));
        let request = Request {
            component_base64: base64::engine::general_purpose::STANDARD.encode(b"component"),
            invocation_abi_version: 2,
            input: large_input,
            fuel: 10,
            max_memory_bytes: 64 * 1024,
            max_tables: 1,
            max_table_elements: 10_000,
            max_instances: 1,
            max_component_handles: 1024,
            max_hostcall_fuel: MAX_INVOCATION_BYTES,
            capabilities: vec![],
            plugin_state: None,
            authorization_rpc: None,
        };
        assert!(decode_request_component(&request).is_err());
        assert!(
            decode_request_component(&Request {
                component_base64: "%%%".into(),
                invocation_abi_version: 2,
                input: serde_json::Value::Null,
                fuel: 10,
                max_memory_bytes: 64 * 1024,
                max_tables: 1,
                max_table_elements: 10_000,
                max_instances: 1,
                max_component_handles: 1024,
                max_hostcall_fuel: MAX_INVOCATION_BYTES,
                capabilities: vec![],
                plugin_state: None,
                authorization_rpc: None,
            })
            .is_err()
        );
    }

    #[test]
    fn component_request_rejects_unknown_capabilities_and_unsafe_limits() {
        let component = fixture_component(1, "", "homekhelper:guest/host@1.0.0");

        let mut invalid = request(&component, 100_000, 64 * 1024);
        invalid.capabilities = vec![4];
        assert!(decode_request_component(&invalid).is_err());

        let mut logging = request(&component, 100_000, 64 * 1024);
        logging.capabilities = vec![3];
        assert!(decode_request_component(&logging).is_ok());

        let mut duplicate_grant = request(&component, 100_000, 64 * 1024);
        duplicate_grant.capabilities = vec![3, 3];
        assert!(decode_request_component(&duplicate_grant).is_err());

        let mut missing_grant = request(&component, 100_000, 64 * 1024);
        missing_grant.capabilities.clear();
        missing_grant.plugin_state = Some(PluginStateSeed::default());
        assert!(decode_request_component(&missing_grant).is_err());

        let mut duplicate_state = request(&component, 100_000, 64 * 1024);
        duplicate_state.plugin_state = Some(PluginStateSeed {
            read_allowed: true,
            write_allowed: false,
            delete_allowed: false,
            entries: vec![
                PluginStateEntry {
                    key: "same".into(),
                    value: "one".into(),
                },
                PluginStateEntry {
                    key: "same".into(),
                    value: "two".into(),
                },
            ],
        });
        assert!(decode_request_component(&duplicate_state).is_err());

        let mut invalid = request(&component, 100_000, 64 * 1024);
        invalid.max_memory_bytes = 32 * 1024;
        assert!(decode_request_component(&invalid).is_err());

        let mut invalid = request(&component, 100_000, 64 * 1024);
        invalid.max_memory_bytes = 256 * 1024 * 1024 + 1;
        assert!(decode_request_component(&invalid).is_err());

        let mut invalid = request(&component, 100_000, 64 * 1024);
        invalid.max_instances = MAX_COMPONENT_INSTANCES + 1;
        assert!(decode_request_component(&invalid).is_err());

        let mut invalid = request(&component, 100_000, 64 * 1024);
        invalid.max_hostcall_fuel = MAX_INVOCATION_BYTES + 1;
        assert!(decode_request_component(&invalid).is_err());
    }

    #[test]
    fn component_log_host_call_requires_explicit_grant_and_validates_message() {
        let mut state = HostState {
            limits: wasmtime::StoreLimitsBuilder::new().build(),
            capabilities: std::collections::BTreeSet::new(),
            plugin_state: None,
            authorization_rpc: None,
            authorization_socket_directory: std::path::PathBuf::from(
                AUTHORIZATION_SOCKET_DIRECTORY,
            ),
        };
        assert_ne!(state.log(3, "backup finished".into()), 0);
        state.capabilities.insert(3);
        assert_eq!(state.log(3, "backup finished".into()), 0);
        assert_ne!(state.log(5, "bad level".into()), 0);
        assert_ne!(state.log(3, "\nforged record".into()), 0);
        assert_ne!(state.log(3, "x".repeat(4097)), 0);
    }

    #[test]
    fn component_authorizer_is_unavailable_without_daemon_context() {
        use crate::bindings::homekhelper::guest::host::AuthorizationError;

        let mut state = HostState {
            limits: wasmtime::StoreLimitsBuilder::new().build(),
            capabilities: std::collections::BTreeSet::new(),
            plugin_state: None,
            authorization_rpc: None,
            authorization_socket_directory: std::path::PathBuf::from(
                AUTHORIZATION_SOCKET_DIRECTORY,
            ),
        };
        assert_eq!(
            state.can("file:/private".into(), "file.read".into()),
            Err(AuthorizationError::Unavailable)
        );
        assert_eq!(
            state.can("".into(), "file.read".into()),
            Err(AuthorizationError::Invalid)
        );
    }

    #[cfg(unix)]
    #[test]
    fn component_authorizer_rpc_returns_central_allow_deny_and_errors() {
        use std::io::{BufRead as _, Write as _};
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let directory = std::env::temp_dir().join(format!("hkwa-{}", std::process::id()));
        let worker_private_tmp = std::env::temp_dir().join(format!("hkwt-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        std::fs::create_dir(&worker_private_tmp).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o2750)).unwrap();
        let path = directory.join(format!(
            "homekhelper-wasm-auth-test-{}.sock",
            std::process::id()
        ));
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        let token = "12345678-1234-1234-1234-123456789012".to_owned();
        let server_token = token.clone();
        let server = std::thread::spawn(move || {
            for expected in [Some(true), Some(false), None] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                std::io::BufReader::new(stream.try_clone().unwrap())
                    .read_until(b'\n', &mut request)
                    .unwrap();
                let request: serde_json::Value =
                    serde_json::from_slice(&request[..request.len() - 1]).unwrap();
                assert_eq!(request["token"], server_token);
                assert_eq!(request["resource"], "file:/private");
                assert_eq!(request["action"], "file.read");
                assert!(request.get("subject").is_none());
                let response = match expected {
                    Some(allowed) => serde_json::json!({"allowed":allowed,"error":null}),
                    None => serde_json::json!({"allowed":null,"error":"unavailable"}),
                };
                let mut response = serde_json::to_vec(&response).unwrap();
                response.push(b'\n');
                stream.write_all(&response).unwrap();
                stream.flush().unwrap();
            }
        });
        let rpc = AuthorizationRpc {
            socket_path: path.to_string_lossy().into_owned(),
            token,
        };
        assert!(valid_authorization_rpc_in(&rpc, &directory));
        assert_ne!(
            std::path::Path::new(&rpc.socket_path).parent(),
            Some(worker_private_tmp.as_path())
        );
        assert_eq!(
            authorize_over_private_socket_in(&rpc, &directory, "file:/private", "file.read",),
            Ok(true)
        );
        assert_eq!(
            authorize_over_private_socket_in(&rpc, &directory, "file:/private", "file.read",),
            Ok(false)
        );
        assert_eq!(
            authorize_over_private_socket_in(&rpc, &directory, "file:/private", "file.read",),
            Err(AuthorizationCallError::Unavailable)
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!valid_authorization_rpc_in(&rpc, &directory));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        let symlink_rpc = AuthorizationRpc {
            socket_path: directory
                .join(format!(
                    "homekhelper-wasm-auth-link-{}.sock",
                    std::process::id()
                ))
                .to_string_lossy()
                .into_owned(),
            ..rpc.clone()
        };
        std::os::unix::fs::symlink(&path, &symlink_rpc.socket_path).unwrap();
        assert!(!valid_authorization_rpc_in(&symlink_rpc, &directory));
        std::fs::remove_file(&symlink_rpc.socket_path).unwrap();
        server.join().unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
        std::fs::remove_dir(worker_private_tmp).unwrap();
    }

    #[test]
    fn authorization_rpc_is_confined_to_the_shared_runtime_directory() {
        let token = "12345678-1234-1234-1234-123456789012";
        let rpc = AuthorizationRpc {
            socket_path: format!(
                "{AUTHORIZATION_SOCKET_DIRECTORY}/homekhelper-wasm-auth-{token}.sock"
            ),
            token: token.to_owned(),
        };
        assert!(!valid_authorization_rpc(&rpc));
        assert!(authorization_rpc_path_is_confined(
            &rpc,
            std::path::Path::new(AUTHORIZATION_SOCKET_DIRECTORY)
        ));

        let private_tmp_rpc = AuthorizationRpc {
            socket_path: format!("/tmp/homekhelper-wasm-auth-{token}.sock"),
            token: token.to_owned(),
        };
        assert!(!authorization_rpc_path_is_confined(
            &private_tmp_rpc,
            std::path::Path::new(AUTHORIZATION_SOCKET_DIRECTORY)
        ));

        let malformed_token = AuthorizationRpc {
            token: "a-----------------------------------".to_owned(),
            ..rpc
        };
        assert!(!valid_authorization_rpc(&malformed_token));
    }

    #[test]
    fn plugin_state_session_is_scoped_bounded_and_denies_ungranted_actions() {
        let mut session = PluginStateSession::new(PluginStateSeed {
            read_allowed: true,
            write_allowed: true,
            delete_allowed: true,
            entries: vec![PluginStateEntry {
                key: "cached".into(),
                value: "initial".into(),
            }],
        });
        assert_eq!(session.state_get("cached"), Ok(Some("initial".into())));
        session.state_set("cached", "updated").unwrap();
        session.state_set("new", "value").unwrap();
        session.state_delete("cached").unwrap();
        assert_eq!(session.state_get("cached"), Ok(None));
        assert_eq!(
            session.take_mutations(),
            vec![
                PluginStateMutation {
                    key: "cached".into(),
                    value: None,
                },
                PluginStateMutation {
                    key: "new".into(),
                    value: Some("value".into()),
                },
            ]
        );
        assert_eq!(
            session.state_set("../escape", "x"),
            Err(StateCallError::Invalid)
        );

        let read_denied = PluginStateSession::new(PluginStateSeed {
            read_allowed: false,
            write_allowed: true,
            delete_allowed: false,
            entries: vec![],
        });
        assert_eq!(read_denied.state_get("cached"), Err(StateCallError::Denied));
        let mut write_denied = PluginStateSession::new(PluginStateSeed {
            read_allowed: true,
            write_allowed: false,
            delete_allowed: false,
            entries: vec![],
        });
        assert_eq!(
            write_denied.state_set("key", "value"),
            Err(StateCallError::Denied)
        );
        assert_eq!(
            write_denied.state_delete("key"),
            Err(StateCallError::Denied)
        );

        let mut full = PluginStateSession::new(PluginStateSeed {
            read_allowed: false,
            write_allowed: true,
            delete_allowed: false,
            entries: (0..MAX_PLUGIN_STATE_ENTRIES)
                .map(|index| PluginStateEntry {
                    key: format!("k{index}"),
                    value: String::from("v"),
                })
                .collect(),
        });
        assert_eq!(
            full.state_set("overflow", "v"),
            Err(StateCallError::QuotaExceeded)
        );
        assert_eq!(
            full.state_set("k0", &"x".repeat(MAX_PLUGIN_STATE_VALUE_BYTES + 1)),
            Err(StateCallError::Invalid)
        );
    }

    #[test]
    fn example_wasm_component_v3_executes_run_ui_and_state() {
        let example_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/wasm-component-v3");
        let manifest: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(example_dir.join("plugin.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest["id"], "example.wasm-component-v3-ui");
        assert_eq!(manifest["export"], "run-ui");
        assert_eq!(manifest["invocation_abi_version"], 3);

        let guest_path = std::env::var_os("HOMEKHELPER_EXAMPLE_WASM_V3_PATH")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| example_dir.join("dist/homekhelper_wasm_component_v3_example.wasm"));
        if !guest_path.exists() {
            return;
        }

        let guest_module = std::fs::read(&guest_path).unwrap();
        let component = wit_component::ComponentEncoder::default()
            .module(&guest_module)
            .expect("example v3 guest module contains component metadata")
            .validate(true)
            .encode()
            .expect("componentize example v3 guest");
        assert!(component.starts_with(b"\0asm\x0d\0\x01\0"));
        assert!(component.len() <= super::MAX_COMPONENT_BYTES);

        let mut req = request(&component, 1_000_000, 2 * 1024 * 1024);
        req.invocation_abi_version = 3;
        req.max_instances = MAX_COMPONENT_INSTANCES;
        req.max_tables = MAX_COMPONENT_TABLES;
        req.input = serde_json::json!({"scope": "summary"});
        req.capabilities = vec![1, 3];
        req.plugin_state = Some(PluginStateSeed {
            read_allowed: true,
            write_allowed: true,
            delete_allowed: false,
            entries: vec![],
        });

        let (result, mutations) = execute_component_with_state_in(&req, &std::env::temp_dir())
            .expect("execute example v3 run-ui export");
        assert_eq!(result["component_tree"]["title"], "WASM V3 Component UI");
        assert_eq!(result["component_tree"]["children"][0]["text"], "WIT v3");
        assert_eq!(
            result["component_tree"]["children"][1]["children"][0]["text"],
            "Render count: 1"
        );
        let mutations = mutations.expect("plugin state mutations");
        assert_eq!(mutations.len(), 1);
        assert_eq!(mutations[0].key, "ui.renders");
        assert_eq!(mutations[0].value.as_deref(), Some(r#"{"renders":1}"#));
    }
}
