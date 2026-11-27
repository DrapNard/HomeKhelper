#![no_std]

extern crate alloc;

use alloc::{
    alloc::{GlobalAlloc, Layout},
    format,
    string::String,
    vec,
};
use core::{
    panic::PanicInfo,
    ptr::{self, addr_of_mut},
    sync::atomic::{AtomicUsize, Ordering},
};
use homekhelper_wasm_sdk::{
    BadgeTone, Component, FormField, FormFieldType, LogLevel, SelectOption, StackDirection,
    TextTone,
    component_model::{self, ComponentTree, Guest},
    serde::{Deserialize, Serialize},
};

const HEAP_BYTES: usize = 64 * 1024;
#[repr(align(16))]
struct AlignedHeap([u8; HEAP_BYTES]);

static mut HEAP: AlignedHeap = AlignedHeap([0; HEAP_BYTES]);
static HEAP_CURSOR: AtomicUsize = AtomicUsize::new(0);

struct FixedAllocator;

// SAFETY: component guests are single-threaded. Allocations use a monotonic, bounded heap and
// remain unique until the invocation ends; deallocation is intentionally a no-op.
unsafe impl GlobalAlloc for FixedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let cursor = HEAP_CURSOR.load(Ordering::Relaxed);
        // SAFETY: obtaining the raw address of the static backing store does not create a Rust
        // reference; accesses remain bounded by the allocator cursor below.
        let base = unsafe { addr_of_mut!(HEAP.0).cast::<u8>() };
        let base_address = base as usize;
        let Some(current_address) = base_address.checked_add(cursor) else {
            return ptr::null_mut();
        };
        let Some(rounded_address) = current_address.checked_add(layout.align().saturating_sub(1))
        else {
            return ptr::null_mut();
        };
        let aligned_address = rounded_address & !layout.align().saturating_sub(1);
        let Some(aligned) = aligned_address.checked_sub(base_address) else {
            return ptr::null_mut();
        };
        let Some(end) = aligned.checked_add(layout.size()) else {
            return ptr::null_mut();
        };
        if end > HEAP_BYTES {
            return ptr::null_mut();
        }
        HEAP_CURSOR.store(end, Ordering::Relaxed);
        // SAFETY: `end` is bounded by `HEAP_BYTES` and no Rust reference to the mutable static
        // heap is created. The component worker serializes each invocation.
        unsafe { base.add(aligned) }
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[global_allocator]
static ALLOCATOR: FixedAllocator = FixedAllocator;

#[derive(Deserialize, Serialize)]
struct ExampleStatus {
    status: String,
}

struct Plugin;

impl Guest for Plugin {
    fn run_ui(_input: String) -> ComponentTree {
        // Exercise the callback-scoped, capability-checked WIT state interface. A failed read is
        // rendered as unavailable; it never prevents a plugin from returning its normal UI.
        let saved_state = component_model::state_get_json::<ExampleStatus>("example.status")
            .ok()
            .flatten()
            .map(|state| state.status)
            .unwrap_or_else(|| String::from("unavailable"));
        let _ = component_model::state_set_json(
            "example.status",
            &ExampleStatus {
                status: String::from("updated"),
            },
        );
        let log_status =
            if component_model::has_capability(homekhelper_wasm_sdk::Capability::Logging) {
                match component_model::log(LogLevel::Info, "rendered the typed plugin UI") {
                    Ok(()) => "accepted",
                    Err(_) => "denied",
                }
            } else {
                "not granted"
            };
        let delete_status = match component_model::state_delete("example.transient") {
            Ok(()) => "deleted",
            Err(_) => "denied",
        };
        let photo_access = match component_model::can("share:photos", "share.connect") {
            Ok(true) => "allowed",
            Ok(false) => "denied",
            Err(_) => "unavailable",
        };
        let private_access = match component_model::can("share:private", "share.connect") {
            Ok(true) => "allowed",
            Ok(false) => "denied",
            Err(_) => "unavailable",
        };

        let tree = Component::Card {
            title: String::from("HomeKhelper component plugin"),
            children: vec![
                Component::Badge {
                    text: String::from("Ready"),
                    tone: BadgeTone::Success,
                },
                Component::Stack {
                    direction: StackDirection::Vertical,
                    children: vec![
                        Component::Text {
                            text: format!("Typed WIT state read: {saved_state}"),
                            tone: TextTone::Body,
                        },
                        Component::Text {
                            text: format!("Typed WIT log call: {log_status}"),
                            tone: TextTone::Body,
                        },
                        Component::Text {
                            text: format!("Typed WIT state delete: {delete_status}"),
                            tone: TextTone::Body,
                        },
                        Component::Text {
                            text: format!("Central ACL share:photos: {photo_access}"),
                            tone: TextTone::Body,
                        },
                        Component::Text {
                            text: format!("Central ACL share:private: {private_access}"),
                            tone: TextTone::Body,
                        },
                    ],
                },
                Component::Button {
                    label: String::from("Refresh"),
                    operation: String::from("status.refresh"),
                    input: serde_json::json!({"scope": "all", "include_apps": true}),
                },
                Component::Form {
                    title: String::from("Display settings"),
                    submit_label: String::from("Save settings"),
                    operation: String::from("settings.update"),
                    fields: vec![
                        FormField {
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
                        },
                        FormField {
                            name: String::from("show_details"),
                            label: String::from("Show details"),
                            field_type: FormFieldType::Checkbox,
                            value: serde_json::json!(true),
                            options: vec![],
                        },
                    ],
                },
            ],
        };

        match component_model::build_component_tree(&tree) {
            Ok(result) => result,
            // The fixed sample tree is valid by construction. A failure indicates a guest-side
            // programming error; trap rather than emitting a malformed WIT result.
            Err(_) => loop {
                core::hint::spin_loop();
            },
        }
    }
}

component_model::export!(Plugin with_types_in component_model);

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
