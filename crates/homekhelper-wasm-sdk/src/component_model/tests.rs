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
            value: OperationInputValue::Scalar(OperationInputScalar::Text(String::from("photos"))),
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
