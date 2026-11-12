#![cfg_attr(target_arch = "wasm32", no_std)]

#[cfg(target_arch = "wasm32")]
use core::panic::PanicInfo;
use homekhelper_wasm_sdk::{Capability, has_capability, is_host_compatible};

/// Entry point selected by a HomeKhelper WASM plugin manifest.
#[unsafe(no_mangle)]
pub extern "C" fn run() {
    if !is_host_compatible() {
        // Deliberately consume fuel until the runtime terminates this incompatible guest. This
        // keeps the sample dependency-free and avoids requiring a panic/unwind implementation.
        loop {
            core::hint::spin_loop();
        }
    }

    // Capability discovery is informational; it grants no access by itself. The current host
    // contract intentionally offers no state or notification operations yet.
    let _can_use_plugin_state = has_capability(Capability::PluginState);
}

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
