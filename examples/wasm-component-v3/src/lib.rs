//! Minimal capability-limited WASM WIT v3 (`run-ui`) example plugin.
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
    BadgeTone, Capability, Component, FormField, FormFieldType, LogLevel, SelectOption,
    StackDirection, TextTone,
    component_model::{self, ComponentTree, Guest},
    serde::{Deserialize, Serialize},
};

const HEAP_BYTES: usize = 64 * 1024;
#[repr(align(16))]
struct AlignedHeap([u8; HEAP_BYTES]);

static mut HEAP: AlignedHeap = AlignedHeap([0; HEAP_BYTES]);
static HEAP_CURSOR: AtomicUsize = AtomicUsize::new(0);

struct FixedAllocator;

// SAFETY: component guests are single-threaded; allocations use a monotonic, bounded heap.
unsafe impl GlobalAlloc for FixedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let cursor = HEAP_CURSOR.load(Ordering::Relaxed);
        // SAFETY: bounded by `HEAP_BYTES` and never creates a mutable Rust reference.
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
        // SAFETY: `end` is bounded by `HEAP_BYTES`.
        unsafe { base.add(aligned) }
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[global_allocator]
static ALLOCATOR: FixedAllocator = FixedAllocator;

#[derive(Deserialize, Serialize)]
#[serde(crate = "homekhelper_wasm_sdk::serde")]
struct ViewCounter {
    renders: u32,
}

struct ExampleUiPlugin;

impl Guest for ExampleUiPlugin {
    fn run_ui(_input: String) -> ComponentTree {
        let count = component_model::state_get_json::<ViewCounter>("ui.renders")
            .ok()
            .flatten()
            .map(|c| c.renders)
            .unwrap_or(0)
            .saturating_add(1);
        let _ = component_model::state_set_json("ui.renders", &ViewCounter { renders: count });

        if component_model::has_capability(Capability::Logging) {
            let _ = component_model::log(LogLevel::Info, "wasm-component-v3-ui rendered");
        }

        let tree = Component::Card {
            title: String::from("WASM V3 Component UI"),
            children: vec![
                Component::Badge {
                    text: String::from("WIT v3"),
                    tone: BadgeTone::Success,
                },
                Component::Stack {
                    direction: StackDirection::Vertical,
                    children: vec![Component::Text {
                        text: format!("Render count: {count}"),
                        tone: TextTone::Body,
                    }],
                },
                Component::Form {
                    title: String::from("Preferences"),
                    submit_label: String::from("Apply"),
                    operation: String::from("run-ui"),
                    fields: vec![FormField {
                        name: String::from("mode"),
                        label: String::from("Mode"),
                        field_type: FormFieldType::Select,
                        value: String::from("compact").into(),
                        options: vec![
                            SelectOption {
                                label: String::from("Compact"),
                                value: String::from("compact"),
                            },
                            SelectOption {
                                label: String::from("Detailed"),
                                value: String::from("detailed"),
                            },
                        ],
                    }],
                },
            ],
        };

        match component_model::build_component_tree(&tree) {
            Ok(result) => result,
            Err(_) => loop {
                core::hint::spin_loop();
            },
        }
    }
}

component_model::export!(ExampleUiPlugin with_types_in component_model);

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
