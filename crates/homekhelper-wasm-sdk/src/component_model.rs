//! Optional WIT component-model bindings and a bounded tree builder.
//!
//! Enable the `component-model` feature when compiling a component guest. The generated exports
//! implement the `plugin-ui` WIT world, whose `run-ui` result is a flat node table rather than
//! recursive host data.

wit_bindgen::generate!({
    path: "../homekhelper-wasm-component-worker/wit",
    world: "plugin-ui",
    pub_export_macro: true,
});

use crate::ui::{
    BadgeTone, Component, ComponentTreeError, FormFieldType, StackDirection, TextTone,
};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use homekhelper::guest::host as wit_host;
use homekhelper::guest::ui as wit;

/// Errors returned when the host has no invocation authorizer or rejects a malformed query.
pub use homekhelper::guest::host::AuthorizationError as HostAuthorizationError;
/// Result errors returned by the callback-scoped component plugin-state interface.
pub use homekhelper::guest::host::PluginStateError as HostStateError;

/// A JSON-compatible scalar supported by the stable WIT v3 operation input contract.
#[derive(Clone, Debug, PartialEq)]
pub enum OperationInputScalar {
    Null,
    Boolean(bool),
    Number(f64),
    Text(String),
}

/// A button/form operation value representable by WIT v3: one scalar or a flat scalar list.
#[derive(Clone, Debug, PartialEq)]
pub enum OperationInputValue {
    Scalar(OperationInputScalar),
    Values(Vec<OperationInputScalar>),
}

/// One named field in a WIT v3 operation input object.
#[derive(Clone, Debug, PartialEq)]
pub struct OperationInputField {
    pub name: String,
    pub value: OperationInputValue,
}

/// Build a bounded JSON object that is guaranteed to fit the WIT v3 button input shape.
///
/// This prevents accidental nested objects/arrays and values the WIT mapping cannot represent.
/// Runtime operation schemas and authorization remain authoritative after the host call.
pub fn operation_input(
    fields: impl IntoIterator<Item = OperationInputField>,
) -> Result<serde_json::Value, ComponentTreeError> {
    let mut object = serde_json::Map::new();
    let mut names = BTreeSet::new();
    for field in fields {
        if !valid_name(&field.name, 128) || !names.insert(field.name.clone()) || object.len() >= 64
        {
            return Err(ComponentTreeError::InvalidTree);
        }
        let value = match field.value {
            OperationInputValue::Scalar(scalar) => operation_input_scalar(scalar)?,
            OperationInputValue::Values(values) if values.len() <= 32 => serde_json::Value::Array(
                values
                    .into_iter()
                    .map(operation_input_scalar)
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            OperationInputValue::Values(_) => return Err(ComponentTreeError::InvalidTree),
        };
        object.insert(field.name, value);
    }
    Ok(serde_json::Value::Object(object))
}

fn operation_input_scalar(
    value: OperationInputScalar,
) -> Result<serde_json::Value, ComponentTreeError> {
    use serde_json::Value;
    Ok(match value {
        OperationInputScalar::Null => Value::Null,
        OperationInputScalar::Boolean(value) => Value::Bool(value),
        OperationInputScalar::Number(value)
            if value.is_finite()
                && (value.fract() != 0.0 || value.abs() <= 9_007_199_254_740_991.0) =>
        {
            Value::Number(
                serde_json::Number::from_f64(value).ok_or(ComponentTreeError::InvalidTree)?,
            )
        }
        OperationInputScalar::Number(_) => return Err(ComponentTreeError::InvalidTree),
        OperationInputScalar::Text(value) if value.len() <= 2048 => Value::String(value),
        OperationInputScalar::Text(_) => return Err(ComponentTreeError::InvalidTree),
    })
}

fn valid_name(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

/// Errors returned by the component guest's bounded diagnostic host call.
pub type HostLogError = crate::HostLogError;

/// Ask the central authorizer about the authenticated subject already bound to this invocation.
/// The component guest cannot provide a subject identifier. The host fails closed when no
/// invocation authority is available.
pub fn can(resource: &str, action: &str) -> Result<bool, HostAuthorizationError> {
    crate::validate_authorization_query(resource, action)
        .map_err(|_| HostAuthorizationError::Invalid)?;
    if wit_host::host_api_version() != crate::GUEST_API_VERSION {
        return Err(HostAuthorizationError::Unavailable);
    }
    wit_host::can(resource, action)
}

/// Log one bounded diagnostic message through the generated WIT host binding.
///
/// This call is available only with the signed `logging` grant. The host checks the grant and
/// message bounds again when it receives the call.
pub fn log(level: crate::LogLevel, message: &str) -> Result<(), HostLogError> {
    if wit_host::host_api_version() != crate::GUEST_API_VERSION {
        return Err(HostLogError::IncompatibleHost);
    }
    if !has_capability(crate::Capability::Logging) {
        return Err(HostLogError::CapabilityDenied);
    }
    validate_log_message(message)?;
    if wit_host::log(level as u32, message) == 0 {
        Ok(())
    } else {
        Err(HostLogError::CapabilityDenied)
    }
}

fn validate_log_message(message: &str) -> Result<(), HostLogError> {
    if message.is_empty() || message.chars().any(char::is_control) {
        return Err(HostLogError::InvalidMessage);
    }
    if message.len() > crate::MAX_HOST_LOG_BYTES {
        return Err(HostLogError::MessageTooLong);
    }
    Ok(())
}

/// Errors while reading or writing JSON through the component plugin-state host service.
#[derive(Debug, PartialEq, Eq)]
pub enum JsonStateError {
    Host(HostStateError),
    InvalidJson,
    SerializationFailed,
    ValueTooLong,
}

/// Read one JSON value from component state and decode it into a typed guest record.
pub fn state_get_json<T: crate::serde::de::DeserializeOwned>(
    key: &str,
) -> Result<Option<T>, JsonStateError> {
    let Some(value) = state_get(key).map_err(JsonStateError::Host)? else {
        return Ok(None);
    };
    decode_json_state(&value).map(Some)
}

/// Serialize a typed guest record and store it as bounded component state.
pub fn state_set_json<T: crate::serde::Serialize>(
    key: &str,
    value: &T,
) -> Result<(), JsonStateError> {
    let value = encode_json_state(value)?;
    state_set(key, &value).map_err(JsonStateError::Host)
}

fn encode_json_state<T: crate::serde::Serialize>(value: &T) -> Result<String, JsonStateError> {
    let encoded = serde_json::to_string(value).map_err(|_| JsonStateError::SerializationFailed)?;
    if encoded.len() > crate::MAX_PLUGIN_STATE_VALUE_BYTES {
        return Err(JsonStateError::ValueTooLong);
    }
    Ok(encoded)
}

fn decode_json_state<T: crate::serde::de::DeserializeOwned>(
    value: &str,
) -> Result<T, JsonStateError> {
    if value.len() > crate::MAX_PLUGIN_STATE_VALUE_BYTES {
        return Err(JsonStateError::ValueTooLong);
    }
    serde_json::from_str(value).map_err(|_| JsonStateError::InvalidJson)
}

/// Query whether a known capability is active for this invocation.
///
/// A missing/incompatible host and malformed host response both fail closed. This is only a
/// discovery hint for optional behavior; every host service independently checks its grant.
pub fn has_capability(capability: crate::Capability) -> bool {
    capability_grant_is_active(
        wit_host::host_api_version(),
        crate::GUEST_API_VERSION,
        wit_host::capability_granted(capability as i32),
    )
}

fn capability_grant_is_active(host_version: i32, required_version: i32, response: i32) -> bool {
    host_version == required_version && response == 1
}

#[cfg(test)]
mod capability_tests {
    use super::{capability_grant_is_active, validate_log_message};
    use crate::HostLogError;

    #[test]
    fn component_capability_discovery_fails_closed() {
        assert!(capability_grant_is_active(1, 1, 1));
        assert!(!capability_grant_is_active(0, 1, 1));
        assert!(!capability_grant_is_active(2, 1, 1));
        assert!(!capability_grant_is_active(1, 1, 0));
        assert!(!capability_grant_is_active(1, 1, -1));
        assert!(!capability_grant_is_active(1, 1, 2));
    }

    #[test]
    fn component_log_message_validation_is_bounded_and_rejects_controls() {
        assert_eq!(validate_log_message("ready"), Ok(()));
        assert_eq!(validate_log_message(""), Err(HostLogError::InvalidMessage));
        assert_eq!(
            validate_log_message("line\nbreak"),
            Err(HostLogError::InvalidMessage)
        );
        assert_eq!(
            validate_log_message(&"x".repeat(crate::MAX_HOST_LOG_BYTES + 1)),
            Err(HostLogError::MessageTooLong)
        );
    }
}

#[cfg(test)]
mod authorization_tests {
    use crate::HostAuthorizationError;

    #[test]
    fn component_authorization_query_validation_is_bounded_and_subjectless() {
        assert_eq!(
            crate::validate_authorization_query("share:photos", "share.connect"),
            Ok(())
        );
        assert_eq!(
            crate::validate_authorization_query(&"r".repeat(513), "file.read"),
            Err(HostAuthorizationError::InvalidRequest)
        );
        assert_eq!(
            crate::validate_authorization_query("file:/private", "file.read\n"),
            Err(HostAuthorizationError::InvalidRequest)
        );
        let wit = include_str!("../wit/homekhelper-guest.wit");
        assert!(wit.contains("can: func(target-resource: string, action: string)"));
        assert!(!wit.contains("can: func(subject:"));
    }
}

#[cfg(test)]
mod json_state_tests {
    use super::{JsonStateError, decode_json_state, encode_json_state};
    use crate::serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct StateRecord {
        ready: bool,
    }

    #[test]
    fn typed_component_state_json_is_bounded_and_round_trips() {
        let expected = StateRecord { ready: true };
        let encoded = encode_json_state(&expected).unwrap();
        assert_eq!(decode_json_state::<StateRecord>(&encoded), Ok(expected));
        assert_eq!(
            decode_json_state::<StateRecord>("not-json"),
            Err(JsonStateError::InvalidJson)
        );
        assert_eq!(
            encode_json_state(&"x".repeat(crate::MAX_PLUGIN_STATE_VALUE_BYTES)),
            Err(JsonStateError::ValueTooLong)
        );
    }
}

/// Read one value from state scoped to this plugin, operation, and authenticated user.
/// The host independently checks the signed capability and `plugin.state.read` ACL.
pub fn state_get(key: &str) -> Result<Option<String>, HostStateError> {
    if !valid_state_key(key) {
        return Err(HostStateError::Invalid);
    }
    ensure_plugin_state_grant()?;
    wit_host::state_get(key)
}

/// Write one bounded UTF-8 value. The daemon validates the `plugin.state.write` ACL and quotas.
pub fn state_set(key: &str, value: &str) -> Result<(), HostStateError> {
    if !valid_state_key(key) || value.len() > crate::MAX_PLUGIN_STATE_VALUE_BYTES {
        return Err(HostStateError::Invalid);
    }
    ensure_plugin_state_grant()?;
    wit_host::state_set(key, value)
}

/// Delete one key. The daemon validates the `plugin.state.delete` ACL.
pub fn state_delete(key: &str) -> Result<(), HostStateError> {
    if !valid_state_key(key) {
        return Err(HostStateError::Invalid);
    }
    ensure_plugin_state_grant()?;
    wit_host::state_delete(key)
}

fn ensure_plugin_state_grant() -> Result<(), HostStateError> {
    match plugin_state_grant_error(
        wit_host::host_api_version(),
        wit_host::capability_granted(crate::Capability::PluginState as i32),
        crate::GUEST_API_VERSION,
    ) {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn plugin_state_grant_error(
    host_version: i32,
    grant_response: i32,
    required_version: i32,
) -> Option<HostStateError> {
    if host_version != required_version {
        Some(HostStateError::Unavailable)
    } else if grant_response != 1 {
        Some(HostStateError::Denied)
    } else {
        None
    }
}

fn valid_state_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= crate::MAX_PLUGIN_STATE_KEY_BYTES
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

#[cfg(test)]
mod plugin_state_tests {
    use super::{HostStateError, plugin_state_grant_error, state_delete, state_get, state_set};

    #[test]
    fn component_state_sdk_rejects_invalid_and_overlong_values_before_host_calls() {
        assert!(matches!(
            state_get("../secret"),
            Err(HostStateError::Invalid)
        ));
        assert!(matches!(state_delete(""), Err(HostStateError::Invalid)));
        assert!(matches!(
            state_set(
                "valid",
                &"x".repeat(crate::MAX_PLUGIN_STATE_VALUE_BYTES + 1)
            ),
            Err(HostStateError::Invalid)
        ));
    }

    #[test]
    fn component_state_grant_precheck_fails_closed() {
        assert!(
            plugin_state_grant_error(crate::GUEST_API_VERSION, 1, crate::GUEST_API_VERSION)
                .is_none()
        );
        assert!(matches!(
            plugin_state_grant_error(crate::GUEST_API_VERSION, 0, crate::GUEST_API_VERSION),
            Some(HostStateError::Denied)
        ));
        assert!(matches!(
            plugin_state_grant_error(crate::GUEST_API_VERSION + 1, 1, crate::GUEST_API_VERSION),
            Some(HostStateError::Unavailable)
        ));
        assert!(matches!(
            plugin_state_grant_error(crate::GUEST_API_VERSION, -1, crate::GUEST_API_VERSION),
            Some(HostStateError::Denied)
        ));
    }
}

/// Convert the SDK's ergonomic recursive UI description to the flat ABI v3 WIT result.
///
/// The input is validated against the same node, depth, field, and byte limits enforced by the
/// worker. Children are emitted before their parent, and every reference is created internally,
/// so callers cannot produce a cycle or dangling index through this API.
pub fn build_component_tree(component: &Component) -> Result<ComponentTree, ComponentTreeError> {
    crate::ui::encode_component_tree_result(component)?;
    let mut nodes = Vec::new();
    let root = append_node(component, &mut nodes)?;
    Ok(ComponentTree { root, nodes })
}

fn append_node(
    component: &Component,
    nodes: &mut Vec<wit::ComponentNode>,
) -> Result<u32, ComponentTreeError> {
    let node = match component {
        Component::Text { text, tone } => wit::ComponentNode::Text(wit::TextComponent {
            text: text.clone(),
            tone: match tone {
                TextTone::Body => wit::TextTone::Body,
                TextTone::Muted => wit::TextTone::Muted,
                TextTone::Title => wit::TextTone::Title,
            },
        }),
        Component::Badge { text, tone } => wit::ComponentNode::Badge(wit::BadgeComponent {
            text: text.clone(),
            tone: match tone {
                BadgeTone::Neutral => wit::BadgeTone::Neutral,
                BadgeTone::Success => wit::BadgeTone::Success,
                BadgeTone::Warning => wit::BadgeTone::Warning,
                BadgeTone::Danger => wit::BadgeTone::Danger,
            },
        }),
        Component::Card { title, children } => {
            let children = children
                .iter()
                .map(|child| append_node(child, nodes))
                .collect::<Result<Vec<_>, _>>()?;
            wit::ComponentNode::Card(wit::CardComponent {
                title: title.clone(),
                children,
            })
        }
        Component::Stack {
            direction,
            children,
        } => {
            let children = children
                .iter()
                .map(|child| append_node(child, nodes))
                .collect::<Result<Vec<_>, _>>()?;
            wit::ComponentNode::Stack(wit::StackComponent {
                direction: match direction {
                    StackDirection::Vertical => wit::StackDirection::Vertical,
                    StackDirection::Horizontal => wit::StackDirection::Horizontal,
                },
                children,
            })
        }
        Component::Progress { label, value, max } => {
            wit::ComponentNode::Progress(wit::ProgressComponent {
                label: label.clone(),
                value: *value,
                max: *max,
            })
        }
        Component::Table { columns, rows } => wit::ComponentNode::Table(wit::TableComponent {
            columns: columns.clone(),
            rows: rows.clone(),
        }),
        Component::Button {
            label,
            operation,
            input,
        } => {
            let object = input.as_object().ok_or(ComponentTreeError::InvalidTree)?;
            if object.len() > 64 {
                return Err(ComponentTreeError::InvalidTree);
            }
            let input = object
                .iter()
                .map(|(name, value)| {
                    if !valid_name(name, 128) {
                        return Err(ComponentTreeError::InvalidTree);
                    }
                    Ok(wit::OperationInputField {
                        name: name.clone(),
                        value: input_value(value)?,
                    })
                })
                .collect::<Result<Vec<_>, ComponentTreeError>>()?;
            wit::ComponentNode::Button(wit::ButtonComponent {
                label: label.clone(),
                operation: operation.clone(),
                input,
            })
        }
        Component::Form {
            title,
            submit_label,
            operation,
            fields,
        } => {
            let fields = fields
                .iter()
                .map(|field| {
                    let value = match (&field.field_type, &field.value) {
                        (
                            FormFieldType::Text | FormFieldType::Password | FormFieldType::Select,
                            value,
                        ) => wit::FieldValue::Text(
                            value
                                .as_str()
                                .ok_or(ComponentTreeError::InvalidTree)?
                                .into(),
                        ),
                        (FormFieldType::Number, value) => wit::FieldValue::Number(
                            value.as_f64().ok_or(ComponentTreeError::InvalidTree)?,
                        ),
                        (FormFieldType::Checkbox, value) => wit::FieldValue::Checkbox(
                            value.as_bool().ok_or(ComponentTreeError::InvalidTree)?,
                        ),
                    };
                    Ok(wit::FormField {
                        name: field.name.clone(),
                        label: field.label.clone(),
                        field_type: match field.field_type {
                            FormFieldType::Text => wit::FormFieldType::Text,
                            FormFieldType::Number => wit::FormFieldType::Number,
                            FormFieldType::Password => wit::FormFieldType::Password,
                            FormFieldType::Checkbox => wit::FormFieldType::Checkbox,
                            FormFieldType::Select => wit::FormFieldType::Select,
                        },
                        value,
                        options: field
                            .options
                            .iter()
                            .map(|option| wit::SelectOption {
                                label: option.label.clone(),
                                value: option.value.clone(),
                            })
                            .collect(),
                    })
                })
                .collect::<Result<Vec<_>, ComponentTreeError>>()?;
            wit::ComponentNode::Form(wit::FormComponent {
                title: title.clone(),
                submit_label: submit_label.clone(),
                operation: operation.clone(),
                fields,
            })
        }
        Component::Tabs { items } => {
            let items = items
                .iter()
                .map(|item| {
                    let children = item
                        .children
                        .iter()
                        .map(|child| append_node(child, nodes))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(wit::TabItem {
                        label: item.label.clone(),
                        children,
                    })
                })
                .collect::<Result<Vec<_>, ComponentTreeError>>()?;
            wit::ComponentNode::Tabs(wit::TabsComponent { items })
        }
    };

    let index = u32::try_from(nodes.len()).map_err(|_| ComponentTreeError::InvalidTree)?;
    nodes.push(node);
    Ok(index)
}

fn input_value(value: &serde_json::Value) -> Result<wit::InputValue, ComponentTreeError> {
    let scalar = match value {
        serde_json::Value::Null => wit::InputScalar::NullValue,
        serde_json::Value::Bool(value) => wit::InputScalar::Checkbox(*value),
        serde_json::Value::Number(value) => wit::InputScalar::Number(input_number(value)?),
        serde_json::Value::String(value) if value.len() <= 2048 => {
            wit::InputScalar::Text(value.clone())
        }
        serde_json::Value::String(_) => return Err(ComponentTreeError::InvalidTree),
        serde_json::Value::Array(values) => {
            if values.len() > 32 {
                return Err(ComponentTreeError::InvalidTree);
            }
            let values = values
                .iter()
                .map(input_scalar)
                .collect::<Result<Vec<_>, _>>()?;
            return Ok(wit::InputValue::Values(values));
        }
        serde_json::Value::Object(_) => return Err(ComponentTreeError::InvalidTree),
    };
    Ok(wit::InputValue::Scalar(scalar))
}

fn input_scalar(value: &serde_json::Value) -> Result<wit::InputScalar, ComponentTreeError> {
    match value {
        serde_json::Value::Null => Ok(wit::InputScalar::NullValue),
        serde_json::Value::Bool(value) => Ok(wit::InputScalar::Checkbox(*value)),
        serde_json::Value::String(value) if value.len() <= 2048 => {
            Ok(wit::InputScalar::Text(value.clone()))
        }
        serde_json::Value::Number(value) => Ok(wit::InputScalar::Number(input_number(value)?)),
        _ => Err(ComponentTreeError::InvalidTree),
    }
}

fn input_number(value: &serde_json::Number) -> Result<f64, ComponentTreeError> {
    const MAX_EXACT_INTEGER: u64 = 9_007_199_254_740_991;
    if value
        .as_i64()
        .is_some_and(|integer| integer.unsigned_abs() > MAX_EXACT_INTEGER)
        || value
            .as_u64()
            .is_some_and(|integer| integer > MAX_EXACT_INTEGER)
    {
        return Err(ComponentTreeError::InvalidTree);
    }
    let number = value.as_f64().ok_or(ComponentTreeError::InvalidTree)?;
    if !number.is_finite() {
        return Err(ComponentTreeError::InvalidTree);
    }
    Ok(number)
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use crate::ui::{
        BadgeTone, Component, ComponentTreeError, FormField, FormFieldType, SelectOption,
        StackDirection, TextTone,
    };

    use super::{
        OperationInputField, OperationInputScalar, OperationInputValue, build_component_tree,
        input_number, operation_input, wit,
    };

    #[test]
    fn typed_operation_input_covers_the_wit_v3_scalar_and_flat_list_contract() {
        let input = operation_input([
            OperationInputField {
                name: String::from("enabled"),
                value: OperationInputValue::Scalar(OperationInputScalar::Boolean(true)),
            },
            OperationInputField {
                name: String::from("empty"),
                value: OperationInputValue::Scalar(OperationInputScalar::Null),
            },
            OperationInputField {
                name: String::from("name"),
                value: OperationInputValue::Scalar(OperationInputScalar::Text(String::from(
                    "photos",
                ))),
            },
            OperationInputField {
                name: String::from("ratio"),
                value: OperationInputValue::Scalar(OperationInputScalar::Number(1.25)),
            },
            OperationInputField {
                name: String::from("values"),
                value: OperationInputValue::Values(vec![
                    OperationInputScalar::Text(String::from("one")),
                    OperationInputScalar::Number(2.0),
                    OperationInputScalar::Boolean(false),
                    OperationInputScalar::Null,
                ]),
            },
        ])
        .expect("all v3 WIT input variants are representable");
        assert_eq!(
            input,
            serde_json::json!({
                "enabled": true,
                "empty": null,
                "name": "photos",
                "ratio": 1.25,
                "values": ["one", 2.0, false, null],
            })
        );

        let button = Component::Button {
            label: String::from("Open"),
            operation: String::from("files.open"),
            input,
        };
        let tree = build_component_tree(&button).expect("typed input converts to WIT nodes");
        let wit::ComponentNode::Button(button) = &tree.nodes[tree.root as usize] else {
            panic!("expected a WIT button node")
        };
        assert_eq!(button.input.len(), 5);
        let value_for = |name| {
            &button
                .input
                .iter()
                .find(|field| field.name == name)
                .expect("WIT input contains the named field")
                .value
        };
        assert!(matches!(
            value_for("enabled"),
            wit::InputValue::Scalar(wit::InputScalar::Checkbox(true))
        ));
        assert!(matches!(
            value_for("empty"),
            wit::InputValue::Scalar(wit::InputScalar::NullValue)
        ));
        assert!(matches!(
            value_for("values"),
            wit::InputValue::Values(values) if values.len() == 4
        ));
    }

    #[test]
    fn typed_operation_input_rejects_shapes_and_values_outside_the_wit_v3_contract() {
        let duplicate = [
            OperationInputField {
                name: String::from("same"),
                value: OperationInputValue::Scalar(OperationInputScalar::Null),
            },
            OperationInputField {
                name: String::from("same"),
                value: OperationInputValue::Scalar(OperationInputScalar::Null),
            },
        ];
        assert!(matches!(
            operation_input(duplicate),
            Err(ComponentTreeError::InvalidTree)
        ));
        assert!(matches!(
            operation_input([OperationInputField {
                name: String::from("too_many"),
                value: OperationInputValue::Values(
                    (0..=32)
                        .map(|index| OperationInputScalar::Boolean(index % 2 == 0))
                        .collect()
                ),
            }]),
            Err(ComponentTreeError::InvalidTree)
        ));
        assert!(matches!(
            operation_input([OperationInputField {
                name: String::from("unsafe_integer"),
                value: OperationInputValue::Scalar(OperationInputScalar::Number(
                    9_007_199_254_740_992.0,
                )),
            }]),
            Err(ComponentTreeError::InvalidTree)
        ));
    }

    #[test]
    fn builder_flattens_children_and_assigns_only_valid_indices() {
        let component = Component::Card {
            title: String::from("Overview"),
            children: vec![
                Component::Text {
                    text: String::from("Status"),
                    tone: TextTone::Title,
                },
                Component::Stack {
                    direction: StackDirection::Horizontal,
                    children: vec![Component::Badge {
                        text: String::from("Ready"),
                        tone: BadgeTone::Success,
                    }],
                },
            ],
        };

        let tree = build_component_tree(&component).expect("bounded component tree");
        assert_eq!(tree.root, 3);
        assert_eq!(tree.nodes.len(), 4);
        assert!(matches!(&tree.nodes[0], wit::ComponentNode::Text(_)));
        assert!(matches!(&tree.nodes[1], wit::ComponentNode::Badge(_)));
        match &tree.nodes[2] {
            wit::ComponentNode::Stack(stack) => assert_eq!(stack.children, vec![1]),
            _ => panic!("expected stack node"),
        }
        match &tree.nodes[3] {
            wit::ComponentNode::Card(card) => assert_eq!(card.children, vec![0, 2]),
            _ => panic!("expected root card"),
        }
    }

    #[test]
    fn builder_preserves_string_operation_inputs_as_typed_values() {
        let component = Component::Button {
            label: String::from("Open"),
            operation: String::from("files.open"),
            input: serde_json::json!({"path": "docs/readme.txt"}),
        };

        let tree = build_component_tree(&component).expect("string input is supported");
        match &tree.nodes[tree.root as usize] {
            wit::ComponentNode::Button(button) => {
                assert_eq!(button.input.len(), 1);
                assert_eq!(button.input[0].name, "path");
                assert!(matches!(
                    &button.input[0].value,
                    wit::InputValue::Scalar(wit::InputScalar::Text(path))
                        if path == "docs/readme.txt"
                ));
            }
            _ => panic!("expected button node"),
        }
    }

    #[test]
    fn builder_preserves_declared_button_and_form_operation_data() {
        let component = Component::Card {
            title: String::from("Controls"),
            children: vec![
                Component::Button {
                    label: String::from("Refresh"),
                    operation: String::from("status.refresh"),
                    input: serde_json::json!({"scope": "all", "include_apps": true}),
                },
                Component::Form {
                    title: String::from("Display settings"),
                    submit_label: String::from("Save settings"),
                    operation: String::from("settings.update"),
                    fields: vec![FormField {
                        name: String::from("density"),
                        label: String::from("Density"),
                        field_type: FormFieldType::Select,
                        value: serde_json::json!("comfortable"),
                        options: vec![
                            SelectOption {
                                label: String::from("Comfortable"),
                                value: String::from("comfortable"),
                            },
                            SelectOption {
                                label: String::from("Compact"),
                                value: String::from("compact"),
                            },
                        ],
                    }],
                },
            ],
        };

        let tree = build_component_tree(&component).expect("bounded operation controls");
        assert_eq!(tree.root, 2);
        match &tree.nodes[0] {
            wit::ComponentNode::Button(button) => {
                assert_eq!(button.operation, "status.refresh");
                assert_eq!(button.input.len(), 2);
                assert_eq!(button.input[0].name, "include_apps");
                assert_eq!(button.input[1].name, "scope");
            }
            _ => panic!("expected a typed operation button"),
        }
        match &tree.nodes[1] {
            wit::ComponentNode::Form(form) => {
                assert_eq!(form.operation, "settings.update");
                assert_eq!(form.fields.len(), 1);
                assert_eq!(form.fields[0].name, "density");
                assert_eq!(form.fields[0].options.len(), 2);
            }
            _ => panic!("expected a typed operation form"),
        }
    }

    #[test]
    fn component_operation_numbers_preserve_javascript_safe_integer_boundaries() {
        const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

        for value in [MAX_SAFE_INTEGER, -MAX_SAFE_INTEGER] {
            let json_number = serde_json::Number::from(value);
            assert_eq!(input_number(&json_number), Ok(value as f64));
        }

        for value in [MAX_SAFE_INTEGER + 1, -MAX_SAFE_INTEGER - 1] {
            let json_number = serde_json::Number::from(value);
            assert_eq!(
                input_number(&json_number),
                Err(ComponentTreeError::InvalidTree)
            );
        }

        let fractional = serde_json::Number::from_f64(1.25).expect("finite JSON number");
        assert_eq!(input_number(&fractional), Ok(1.25));
    }

    #[test]
    fn component_operation_array_numbers_use_the_same_precision_guard() {
        let component = Component::Button {
            label: String::from("Run"),
            operation: String::from("demo.run"),
            input: serde_json::json!({"values": [1, 9_007_199_254_740_992u64]}),
        };

        assert!(matches!(
            build_component_tree(&component),
            Err(ComponentTreeError::InvalidTree)
        ));
    }

    #[test]
    fn builder_rejects_invalid_trees_before_returning_wit_values() {
        let component = Component::Button {
            label: String::from("Open"),
            operation: String::from("files.open"),
            input: serde_json::json!({"path": "x".repeat(2049)}),
        };
        assert!(matches!(
            build_component_tree(&component),
            Err(ComponentTreeError::InvalidTree)
        ));
    }
}
