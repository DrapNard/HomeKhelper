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

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub component_base64: String,
    pub input: serde_json::Value,
    pub fuel: u64,
    pub max_memory_bytes: usize,
    pub max_tables: usize,
    pub max_table_elements: usize,
    pub max_instances: usize,
    pub max_component_handles: usize,
    pub max_hostcall_fuel: usize,
    pub capabilities: Vec<i32>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
}

pub fn decode_request_component(request: &Request) -> Result<Vec<u8>> {
    use base64::Engine as _;
    if request.fuel == 0
        || request.max_memory_bytes < 64 * 1024
        || request.max_memory_bytes > 256 * 1024 * 1024
        || request.max_tables > 1
        || request.max_table_elements > 10_000
        || request.max_instances != 1
        || request.max_component_handles > 1024
        || request.max_hostcall_fuel > MAX_INVOCATION_BYTES
        || request.capabilities.len() > 16
        || request
            .capabilities
            .iter()
            .any(|code| !matches!(code, 1..=3))
    {
        bail!("component invocation limits are invalid")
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
            validate_flat_input(object.get("input").filter(|value| !value.is_null()))?;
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

fn validate_flat_input(value: Option<&serde_json::Value>) -> Result<()> {
    use serde_json::Value;

    if value.is_none() {
        return Ok(());
    }
    let object = value
        .and_then(Value::as_object)
        .context("component tree operation input must be an object")?;
    for value in object.values() {
        let valid = match value {
            Value::Null | Value::String(_) | Value::Number(_) | Value::Bool(_) => true,
            Value::Array(items) => {
                items.len() <= 32
                    && items.iter().all(|item| {
                        matches!(
                            item,
                            Value::Null | Value::String(_) | Value::Number(_) | Value::Bool(_)
                        )
                    })
            }
            Value::Object(_) => false,
        };
        if !valid {
            bail!("component tree operation input must be flat primitive data")
        }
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
            "number" if !value.as_f64().is_some_and(f64::is_finite) => {
                bail!("component tree form number default is invalid")
            }
            "checkbox" if !value.is_boolean() => {
                bail!("component tree form checkbox default is invalid")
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
struct HostState {
    limits: wasmtime::StoreLimits,
    capabilities: std::collections::BTreeSet<i32>,
}

#[cfg(feature = "worker")]
impl bindings::homekhelper::guest::host::Host for HostState {
    fn host_api_version(&mut self) -> i32 {
        1
    }

    fn capability_granted(&mut self, capability: i32) -> i32 {
        i32::from(self.capabilities.contains(&capability))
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
}

#[cfg(feature = "worker")]
pub fn execute_component(request: &Request) -> Result<serde_json::Value> {
    use wasmtime::component::{Component, HasSelf, Linker};
    use wasmtime::error::Context as WasmtimeContext;
    use wasmtime::{Config, Engine, Store, StoreLimitsBuilder};

    let bytes = decode_request_component(request)?;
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
    Ok(value)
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
            match parse_request_frame(&frame).and_then(|request| execute_component(&request)) {
                Ok(result) => Response {
                    result: Some(result),
                    error: None,
                },
                Err(error) => Response {
                    result: None,
                    error: Some(error.to_string().chars().take(MAX_ERROR_BYTES).collect()),
                },
            }
        }
        Ok(None) => return Ok(()),
        Err(error) => Response {
            result: None,
            error: Some(error.to_string().chars().take(MAX_ERROR_BYTES).collect()),
        },
    };
    let mut frame = serde_json::to_vec(&response)?;
    if frame.len() + 1 > MAX_ERROR_BYTES + 64 * 1024 {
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
            input: serde_json::json!({"query":"select 1"}),
            fuel,
            max_memory_bytes: memory,
            max_tables: 1,
            max_table_elements: 10_000,
            max_instances: 1,
            max_component_handles: 1024,
            max_hostcall_fuel: MAX_INVOCATION_BYTES,
            capabilities: vec![1],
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
                        {"name":"mode", "label":"Mode", "type":"select", "value":"balanced", "options":[{"label":"Balanced", "value":"balanced"}]}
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
    fn component_tree_host_validator_rejects_untrusted_shapes_and_excesses() {
        for result in [
            serde_json::json!({"component_tree":{"type":"raw_html", "html":"<b>bad</b>"}}),
            serde_json::json!({"component_tree":{"type":"text", "text":"hello", "html":"<img>"}}),
            serde_json::json!({"component_tree":{"type":"button", "label":"Run", "operation":"run", "input":{"nested":{"x":1}}}}),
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
            input: large_input,
            fuel: 10,
            max_memory_bytes: 64 * 1024,
            max_tables: 1,
            max_table_elements: 10_000,
            max_instances: 1,
            max_component_handles: 1024,
            max_hostcall_fuel: MAX_INVOCATION_BYTES,
            capabilities: vec![],
        };
        assert!(decode_request_component(&request).is_err());
        assert!(
            decode_request_component(&Request {
                component_base64: "%%%".into(),
                input: serde_json::Value::Null,
                fuel: 10,
                max_memory_bytes: 64 * 1024,
                max_tables: 1,
                max_table_elements: 10_000,
                max_instances: 1,
                max_component_handles: 1024,
                max_hostcall_fuel: MAX_INVOCATION_BYTES,
                capabilities: vec![],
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

        let mut invalid = request(&component, 100_000, 64 * 1024);
        invalid.max_memory_bytes = 32 * 1024;
        assert!(decode_request_component(&invalid).is_err());

        let mut invalid = request(&component, 100_000, 64 * 1024);
        invalid.max_memory_bytes = 256 * 1024 * 1024 + 1;
        assert!(decode_request_component(&invalid).is_err());

        let mut invalid = request(&component, 100_000, 64 * 1024);
        invalid.max_instances = 2;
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
        };
        assert_ne!(state.log(3, "backup finished".into()), 0);
        state.capabilities.insert(3);
        assert_eq!(state.log(3, "backup finished".into()), 0);
        assert_ne!(state.log(5, "bad level".into()), 0);
        assert_ne!(state.log(3, "\nforged record".into()), 0);
        assert_ne!(state.log(3, "x".repeat(4097)), 0);
    }
}
