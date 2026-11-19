//! Bounded, declarative UI values for WASM plugin operation results.
//!
//! This is data only. The web host validates the tree again and renders it from a fixed
//! allowlist; plugin code cannot provide markup, stylesheets, URLs, or browser script.

use alloc::{string::String, vec::Vec};
use serde::Serialize;

use crate::JsonPayloadError;

/// A component understood by HomeKhelper's safe plugin result renderer.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Component {
    /// Plain text, always rendered as text content.
    Text { text: String, tone: TextTone },
    /// A small status label.
    Badge { text: String, tone: BadgeTone },
    /// A titled group of components.
    Card {
        title: String,
        children: Vec<Component>,
    },
    /// A vertical or horizontal component group.
    Stack {
        direction: StackDirection,
        children: Vec<Component>,
    },
    /// A bounded progress indicator.
    Progress { label: String, value: f64, max: f64 },
    /// A text-only table.
    Table {
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    /// A button that invokes another declared plugin operation.
    Button {
        label: String,
        operation: String,
        input: serde_json::Value,
    },
    /// A form that invokes a declared operation with user-provided fields.
    Form {
        title: String,
        submit_label: String,
        operation: String,
        fields: Vec<FormField>,
    },
    /// A set of labeled panels.
    Tabs { items: Vec<TabItem> },
}

/// Tone for plain text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TextTone {
    /// Standard body text.
    #[default]
    Body,
    /// Muted supporting text.
    Muted,
    /// A section title.
    Title,
}

/// Tone for a status badge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BadgeTone {
    /// Neutral information.
    #[default]
    Neutral,
    /// Successful state.
    Success,
    /// Caution state.
    Warning,
    /// Failed or dangerous state.
    Danger,
}

/// Direction for a stack component.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StackDirection {
    /// Vertical flow.
    #[default]
    Vertical,
    /// Horizontal flow.
    Horizontal,
}

/// A form field. For `select`, provide at least one option and a matching string value.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FormField {
    /// Stable operation input key.
    pub name: String,
    /// User-facing label.
    pub label: String,
    /// A field type supported by the shell's declarative renderer.
    #[serde(rename = "type")]
    pub field_type: FormFieldType,
    /// Default value, whose type must match `field_type`.
    pub value: serde_json::Value,
    /// Options used only for select fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<SelectOption>,
}

/// Input types supported by plugin forms. Keeping this as an enum prevents guests from emitting
/// renderer-incompatible values such as arbitrary HTML input types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FormFieldType {
    /// Single-line text.
    Text,
    /// Finite numeric value.
    Number,
    /// Password input whose value is never persisted by the shell.
    Password,
    /// Boolean choice.
    Checkbox,
    /// One choice from a bounded list.
    Select,
}

/// A safe label/value choice for a select field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SelectOption {
    /// User-facing option label.
    pub label: String,
    /// Value passed to the declared plugin operation.
    pub value: String,
}

/// One labeled panel in a tabs component.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TabItem {
    /// User-facing tab label.
    pub label: String,
    /// Components rendered in the panel.
    pub children: Vec<Component>,
}

/// Error returned while encoding a declarative component tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentTreeError {
    /// The encoded result exceeded the guest ABI limit.
    TooLarge,
    /// The tree could not be serialized as JSON.
    SerializationFailed,
    /// The tree did not satisfy the bounded HomeKhelper component contract.
    InvalidTree,
}

/// Encodes an operation result containing a component tree for the HomeKhelper renderer.
///
/// Runtime-side validation remains authoritative. This helper bounds the serialized result to
/// the same 64 KiB operation limit as all other guest outputs.
pub fn encode_component_tree_result(component: &Component) -> Result<Vec<u8>, ComponentTreeError> {
    validate_component(component)?;

    #[derive(Serialize)]
    struct Result<'a> {
        component_tree: &'a Component,
    }

    crate::encode_json(&Result {
        component_tree: component,
    })
    .map_err(|error| match error {
        JsonPayloadError::TooLarge => ComponentTreeError::TooLarge,
        JsonPayloadError::InvalidJson | JsonPayloadError::SerializationFailed => {
            ComponentTreeError::SerializationFailed
        }
    })
}

const MAX_COMPONENTS: usize = 256;
const MAX_COMPONENT_DEPTH: usize = 10;

fn validate_component(component: &Component) -> Result<(), ComponentTreeError> {
    fn text(value: &str, maximum: usize) -> bool {
        value.len() <= maximum
    }

    fn operation(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    }

    fn input_is_bounded(value: &serde_json::Value) -> bool {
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
            value: &serde_json::Value,
            object_depth: usize,
            total_fields: &mut usize,
            budget: &mut usize,
        ) -> bool {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            match value {
                serde_json::Value::Null
                | serde_json::Value::Bool(_)
                | serde_json::Value::Number(_) => true,
                serde_json::Value::String(value) => value.len() <= MAX_STRING_BYTES,
                serde_json::Value::Array(values) => {
                    values.len() <= MAX_VALUES
                        && values.iter().all(|value| {
                            !value.is_array() && visit(value, object_depth, total_fields, budget)
                        })
                }
                serde_json::Value::Object(object) => {
                    if object_depth >= MAX_OBJECT_DEPTH
                        || object.len() > MAX_OBJECT_PROPERTIES
                        || object.keys().any(|name| !valid_name(name))
                    {
                        return false;
                    }
                    *total_fields = (*total_fields).saturating_add(object.len());
                    *total_fields <= MAX_TOTAL_FIELDS
                        && object
                            .values()
                            .all(|value| visit(value, object_depth + 1, total_fields, budget))
                }
            }
        }

        let Some(object) = value.as_object() else {
            return false;
        };
        if object.len() > MAX_OBJECT_PROPERTIES || object.keys().any(|name| !valid_name(name)) {
            return false;
        }
        let mut total_fields = object.len();
        let mut budget = MAX_VALUES;
        object
            .values()
            .all(|value| visit(value, 0, &mut total_fields, &mut budget))
    }

    fn visit(
        component: &Component,
        depth: usize,
        count: &mut usize,
    ) -> Result<(), ComponentTreeError> {
        *count += 1;
        if *count > MAX_COMPONENTS || depth > MAX_COMPONENT_DEPTH {
            return Err(ComponentTreeError::InvalidTree);
        }

        let valid = match component {
            Component::Text { text: value, .. } => text(value, 2048),
            Component::Badge { text: value, .. } => text(value, 256),
            Component::Card { title, children } => {
                text(title, 256)
                    && children.len() <= 64
                    && children
                        .iter()
                        .try_for_each(|child| visit(child, depth + 1, count))
                        .is_ok()
            }
            Component::Stack { children, .. } => {
                children.len() <= 64
                    && children
                        .iter()
                        .try_for_each(|child| visit(child, depth + 1, count))
                        .is_ok()
            }
            Component::Progress { label, value, max } => {
                text(label, 256)
                    && value.is_finite()
                    && *value >= 0.0
                    && max.is_finite()
                    && *max > 0.0
            }
            Component::Table { columns, rows } => {
                !columns.is_empty()
                    && columns.len() <= 12
                    && rows.len() <= 100
                    && columns.iter().all(|column| text(column, 128))
                    && rows.iter().all(|row| {
                        row.len() == columns.len() && row.iter().all(|cell| text(cell, 512))
                    })
            }
            Component::Button {
                label,
                operation: target,
                input,
            } => text(label, 128) && operation(target) && input_is_bounded(input),
            Component::Form {
                title,
                submit_label,
                operation: target,
                fields,
            } => {
                if !text(title, 256)
                    || !text(submit_label, 64)
                    || !operation(target)
                    || fields.len() > 24
                {
                    return Err(ComponentTreeError::InvalidTree);
                }
                let mut names = alloc::collections::BTreeSet::new();
                fields.iter().all(|field| {
                    if !text(&field.name, 64)
                        || field.name.is_empty()
                        || !field
                            .name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                        || !names.insert(field.name.as_str())
                        || !text(&field.label, 128)
                    {
                        return false;
                    }
                    match field.field_type {
                        FormFieldType::Text | FormFieldType::Password => {
                            field.value.as_str().is_some_and(|value| text(value, 2048))
                        }
                        FormFieldType::Number => field.value.as_f64().is_some_and(f64::is_finite),
                        FormFieldType::Checkbox => field.value.is_boolean(),
                        FormFieldType::Select => {
                            let Some(value) = field.value.as_str() else {
                                return false;
                            };
                            !field.options.is_empty()
                                && field.options.len() <= 32
                                && text(value, 2048)
                                && field.options.iter().any(|option| option.value == value)
                                && field.options.iter().all(|option| {
                                    text(&option.label, 128) && text(&option.value, 128)
                                })
                        }
                    }
                })
            }
            Component::Tabs { items } => {
                !items.is_empty()
                    && items.len() <= 12
                    && items.iter().all(|item| {
                        text(&item.label, 128)
                            && item.children.len() <= 64
                            && item
                                .children
                                .iter()
                                .try_for_each(|child| visit(child, depth + 1, count))
                                .is_ok()
                    })
            }
        };

        if valid {
            Ok(())
        } else {
            Err(ComponentTreeError::InvalidTree)
        }
    }

    let mut count = 0;
    visit(component, 0, &mut count)
}

#[cfg(test)]
mod tests {
    use super::{Component, ComponentTreeError, encode_component_tree_result};
    use alloc::{string::String, vec};

    #[test]
    fn component_tree_encodes_only_data_in_expected_result_envelope() {
        let tree = Component::Card {
            title: String::from("Storage"),
            children: vec![Component::Text {
                text: String::from("Available"),
                tone: super::TextTone::Body,
            }],
        };

        let encoded = encode_component_tree_result(&tree).expect("tree fits guest limit");
        let value: serde_json::Value =
            serde_json::from_slice(&encoded).expect("result is JSON data");
        assert_eq!(value["component_tree"]["type"], "card");
        assert_eq!(value["component_tree"]["title"], "Storage");
        assert_eq!(value["component_tree"]["children"][0]["text"], "Available");
        assert!(value.get("html").is_none());
    }

    #[test]
    fn component_tree_obeys_guest_result_size_limit() {
        let tree = Component::Table {
            columns: vec![String::from("column"); 12],
            rows: vec![vec![String::from("x").repeat(512); 12]; 100],
        };
        assert_eq!(
            encode_component_tree_result(&tree),
            Err(ComponentTreeError::TooLarge)
        );
    }

    #[test]
    fn component_tree_sdk_accepts_bounded_nested_operation_input() {
        let nested_input = Component::Button {
            label: String::from("Run"),
            operation: String::from("refresh"),
            input: serde_json::json!({
                "options": {"recursive": true, "compression": "zstd"},
                "targets": [{"path": "data", "read_only": false}],
            }),
        };
        let encoded = encode_component_tree_result(&nested_input).unwrap();
        let result: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            result["component_tree"]["input"]["options"]["compression"],
            "zstd"
        );
        assert_eq!(
            result["component_tree"]["input"]["targets"][0]["path"],
            "data"
        );
    }

    #[test]
    fn component_tree_sdk_rejects_unbounded_or_non_declarative_values() {
        let mut nested = Component::Text {
            text: String::from("leaf"),
            tone: super::TextTone::Body,
        };
        for _ in 0..=super::MAX_COMPONENT_DEPTH {
            nested = Component::Stack {
                direction: super::StackDirection::Vertical,
                children: vec![nested],
            };
        }
        assert_eq!(
            encode_component_tree_result(&nested),
            Err(ComponentTreeError::InvalidTree)
        );

        let nested_input = Component::Button {
            label: String::from("Run"),
            operation: String::from("refresh"),
            input: (0..=5).fold(
                serde_json::json!(true),
                |child, _| serde_json::json!({"nested":child}),
            ),
        };
        assert_eq!(
            encode_component_tree_result(&nested_input),
            Err(ComponentTreeError::InvalidTree)
        );
    }

    #[test]
    fn component_tree_sdk_encodes_typed_select_fields() {
        let tree = Component::Form {
            title: String::from("Storage policy"),
            submit_label: String::from("Apply"),
            operation: String::from("set_policy"),
            fields: vec![super::FormField {
                name: String::from("compression"),
                label: String::from("Compression"),
                field_type: super::FormFieldType::Select,
                value: serde_json::json!("zstd"),
                options: vec![super::SelectOption {
                    label: String::from("Zstandard"),
                    value: String::from("zstd"),
                }],
            }],
        };

        let encoded = encode_component_tree_result(&tree).expect("typed form is valid");
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(value["component_tree"]["fields"][0]["type"], "select");
    }
}
