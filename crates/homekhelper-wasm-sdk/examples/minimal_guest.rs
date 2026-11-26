#![cfg_attr(target_arch = "wasm32", no_std)]

#[cfg(target_arch = "wasm32")]
use core::panic::PanicInfo;
#[cfg(target_arch = "wasm32")]
use core::{
    alloc::{GlobalAlloc, Layout},
    ptr,
    ptr::addr_of_mut,
};
use homekhelper_wasm_sdk::{
    Capability, GUEST_API_VERSION, HostStateError, INVOCATION_ABI_VERSION, LogLevel,
    MAX_INVOCATION_BYTES, has_capability, host_api_version, invocation_abi_version, log,
    pack_result, state_set,
};

// Fixed input storage matches the host's bounded JSON operation ABI without allocating requests.
// The small allocator below only satisfies the linked SDK/serde alloc surface; this example does
// not allocate while processing an invocation.
static mut INPUT: [u8; MAX_INVOCATION_BYTES] = [0; MAX_INVOCATION_BYTES];
static RESULT_OK_STATE_SAVED: &[u8] = b"{\"ok\":true,\"plugin_state\":\"saved\"}";
static RESULT_OK_STATE_NOT_GRANTED: &[u8] = b"{\"ok\":true,\"plugin_state\":\"not_granted\"}";
static RESULT_STATE_DENIED: &[u8] = b"{\"error\":\"plugin_state_denied\"}";
static RESULT_STATE_UNAVAILABLE: &[u8] = b"{\"error\":\"plugin_state_unavailable\"}";
static RESULT_INCOMPATIBLE: &[u8] = b"{\"error\":\"incompatible_host\"}";
static RESULT_INVALID_INPUT: &[u8] = b"{\"error\":\"invalid_input\"}";

#[cfg(target_arch = "wasm32")]
const GUEST_HEAP_BYTES: usize = 16 * 1024;
#[cfg(target_arch = "wasm32")]
static mut GUEST_HEAP: [u8; GUEST_HEAP_BYTES] = [0; GUEST_HEAP_BYTES];
#[cfg(target_arch = "wasm32")]
static mut GUEST_HEAP_CURSOR: usize = 0;

#[cfg(target_arch = "wasm32")]
struct FixedGuestAllocator;

// SAFETY: core-WASM plugins run a single synchronous invocation with no threads. The returned
// allocations remain unique until the guest is torn down; deallocating is intentionally a no-op.
#[cfg(target_arch = "wasm32")]
unsafe impl GlobalAlloc for FixedGuestAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let cursor = unsafe { addr_of_mut!(GUEST_HEAP_CURSOR).read() };
        let Some(aligned) = cursor.checked_add(layout.align().saturating_sub(1)) else {
            return ptr::null_mut();
        };
        let aligned = aligned & !layout.align().saturating_sub(1);
        let Some(end) = aligned.checked_add(layout.size()) else {
            return ptr::null_mut();
        };
        if end > GUEST_HEAP_BYTES {
            return ptr::null_mut();
        }
        unsafe { addr_of_mut!(GUEST_HEAP_CURSOR).write(end) };
        // SAFETY: `end` was checked against the fixed backing array length above.
        unsafe { addr_of_mut!(GUEST_HEAP).cast::<u8>().add(aligned) }
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[cfg(target_arch = "wasm32")]
#[global_allocator]
static ALLOCATOR: FixedGuestAllocator = FixedGuestAllocator;

/// Host ABI allocator for the bounded input buffer. The returned pointer stays valid until the
/// next invocation; this example supports a single synchronous operation at a time.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(size: i32) -> i32 {
    if size < 0 || size as usize > MAX_INVOCATION_BYTES {
        return -1;
    }
    // SAFETY: a raw pointer to the static array is returned; no Rust reference is created. The
    // host writes at most `size` bytes and the module has only one invocation at a time.
    core::ptr::addr_of_mut!(INPUT).cast::<u8>() as usize as i32
}

/// Versioned JSON operation entry point required by `invocation_abi_version = 2` manifests.
#[unsafe(no_mangle)]
pub extern "C" fn run(input_pointer: i32, input_length: i32) -> i64 {
    if input_pointer < 0 || input_length < 0 || input_length as usize > MAX_INVOCATION_BYTES {
        return pack_result(
            RESULT_INVALID_INPUT.as_ptr() as usize as u32,
            RESULT_INVALID_INPUT.len() as u32,
        );
    }
    // SAFETY: the runtime allocates input through `alloc` and writes no more than the validated
    // host limit before calling this synchronous export. Do not create a Rust slice here because
    // the sample intentionally demonstrates only the ABI shape, not payload parsing.
    let input_start = core::ptr::addr_of!(INPUT).cast::<u8>() as usize;
    if input_pointer as usize != input_start {
        return pack_result(
            RESULT_INVALID_INPUT.as_ptr() as usize as u32,
            RESULT_INVALID_INPUT.len() as u32,
        );
    }

    let compatible = host_api_version() == GUEST_API_VERSION
        && invocation_abi_version() == INVOCATION_ABI_VERSION;
    let result = if compatible {
        // Capability discovery is only a hint. `state_set` still goes through the host's signed
        // capability and ACL checks; the example reports denial without pretending the write
        // succeeded. The key is namespaced by the active plugin and authenticated user.
        let state_result = if has_capability(Capability::PluginState) {
            match state_set("example.status", "ready") {
                Ok(()) => RESULT_OK_STATE_SAVED,
                Err(HostStateError::CapabilityDenied) => RESULT_STATE_DENIED,
                Err(_) => RESULT_STATE_UNAVAILABLE,
            }
        } else {
            RESULT_OK_STATE_NOT_GRANTED
        };

        // Logging is optional and independently capability checked by the host. A logging
        // failure must not turn a successful state operation into a failed plugin operation.
        let _ = log(LogLevel::Info, "minimal WASM plugin invoked");
        state_result
    } else {
        RESULT_INCOMPATIBLE
    };
    pack_result(result.as_ptr() as usize as u32, result.len() as u32)
}

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}
