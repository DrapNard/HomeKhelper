//! Minimal capability-limited WASM ABI v2 example plugin using `homekhelper-wasm-sdk`.

use homekhelper_wasm_sdk::{
    Capability, LogLevel, decode_json, encode_json, has_capability, log, pack_result,
    state_get_string, state_set,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct NoteInput {
    key: String,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Serialize)]
struct NoteOutput {
    key: String,
    note: Option<String>,
    previous: Option<String>,
    state_enabled: bool,
}

#[unsafe(no_mangle)]
pub extern "C" fn alloc(size: i32) -> i32 {
    if size <= 0 {
        return 0;
    }
    let mut buffer = Vec::<u8>::with_capacity(size as usize);
    let ptr = buffer.as_mut_ptr();
    std::mem::forget(buffer);
    ptr as usize as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn run(input_ptr: i32, input_len: i32) -> i64 {
    // SAFETY: The host allocates `input_len` bytes via `alloc` and writes the bounded JSON payload.
    let input_bytes = if input_ptr == 0 || input_len <= 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(input_ptr as usize as *const u8, input_len as usize) }
    };

    let Ok(input) = decode_json::<NoteInput>(input_bytes) else {
        return emit_json(&serde_error("invalid note input JSON"));
    };

    let state_enabled = has_capability(Capability::PluginState);
    let previous = if state_enabled {
        state_get_string(&input.key).ok().flatten()
    } else {
        None
    };

    if state_enabled && let Some(note) = input.note.as_deref() {
        let _ = state_set(&input.key, note);
    }

    if has_capability(Capability::Logging) {
        let _ = log(LogLevel::Info, "wasm-rust-v2-notes executed");
    }

    emit_json(&NoteOutput {
        key: input.key,
        note: input.note,
        previous,
        state_enabled,
    })
}

fn emit_json<T: Serialize>(value: &T) -> i64 {
    let Ok(mut bytes) = encode_json(value) else {
        return 0;
    };
    let len = bytes.len() as i32;
    let ptr = bytes.as_mut_ptr() as usize as i32;
    std::mem::forget(bytes);
    pack_result(ptr as u32, len as u32)
}

#[derive(Serialize)]
struct ErrorPayload {
    error: &'static str,
}

fn serde_error(message: &'static str) -> ErrorPayload {
    ErrorPayload { error: message }
}
