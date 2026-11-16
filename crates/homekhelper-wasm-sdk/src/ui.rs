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
    /// One of text, number, password, checkbox, or select.
    #[serde(rename = "type")]
    pub field_type: String,
    /// Default value, whose type must match `field_type`.
    pub value: serde_json::Value,
    /// Options used only for select fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<SelectOption>,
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
}

/// Encodes an operation result containing a component tree for the HomeKhelper renderer.
///
/// Runtime-side validation remains authoritative. This helper bounds the serialized result to
/// the same 64 KiB operation limit as all other guest outputs.
pub fn encode_component_tree_result(component: &Component) -> Result<Vec<u8>, ComponentTreeError> {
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
        let tree = Component::Text {
            text: String::from("x").repeat(crate::MAX_INVOCATION_BYTES),
            tone: super::TextTone::Body,
        };
        assert_eq!(
            encode_component_tree_result(&tree),
            Err(ComponentTreeError::TooLarge)
        );
    }
}
