// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The console's Lens worker: `grdr-ui-model`'s Lens and filter operations behind a word-sized
//! C ABI, so the browser needs no generated bindings and this crate needs no pointer handling.
//! The host pushes the request (the operation name, a newline, then the JSON body) four bytes
//! at a time, calls `grdr_run`, then reads the JSON reply back the same way.

use std::sync::Mutex;

use grdr_ui_model::handle_lens_request;

const ABI_VERSION: u32 = 1;
const WORD_BYTES: usize = 4;
const MAX_REQUEST_BYTES: usize = 65_536;
const OP_SEPARATOR: char = '\n';

const RUN_OK: i32 = 0;
const ERR_LOCKED: i32 = -1;
const ERR_WORD_SIZE: i32 = -2;
const ERR_NOT_TEXT: i32 = -3;
const ERR_NO_OPERATION: i32 = -4;
const ERR_TOO_LARGE: i32 = -5;

struct Buffers {
    input: Vec<u8>,
    output: Vec<u8>,
}

static BUFFERS: Mutex<Buffers> = Mutex::new(Buffers {
    input: Vec::new(),
    output: Vec::new(),
});

#[allow(
    unsafe_code,
    reason = "The exported symbol name is the ABI the web host calls."
)]
#[unsafe(no_mangle)]
pub extern "C" fn grdr_abi_version() -> u32 {
    ABI_VERSION
}

/// Clears the request and the last reply.
#[allow(
    unsafe_code,
    reason = "The exported symbol name is the ABI the web host calls."
)]
#[unsafe(no_mangle)]
pub extern "C" fn grdr_input_reset() -> i32 {
    let Ok(mut buffers) = BUFFERS.lock() else {
        return ERR_LOCKED;
    };
    buffers.input.clear();
    buffers.output.clear();
    RUN_OK
}

/// Appends the low `byte_count` (1 to 4) bytes of `word`, least significant first.
#[allow(
    unsafe_code,
    reason = "The exported symbol name is the ABI the web host calls."
)]
#[unsafe(no_mangle)]
pub extern "C" fn grdr_input_push_word(word: u32, byte_count: u32) -> i32 {
    let count = usize::try_from(byte_count).unwrap_or(0);
    if count == 0 || count > WORD_BYTES {
        return ERR_WORD_SIZE;
    }
    let Ok(mut buffers) = BUFFERS.lock() else {
        return ERR_LOCKED;
    };
    if buffers.input.len().saturating_add(count) > MAX_REQUEST_BYTES {
        buffers.input.clear();
        return ERR_TOO_LARGE;
    }
    let bytes = word.to_le_bytes();
    buffers.input.extend(bytes.iter().take(count).copied());
    RUN_OK
}

/// Runs the pushed request and leaves the JSON reply in the output buffer.
#[allow(
    unsafe_code,
    reason = "The exported symbol name is the ABI the web host calls."
)]
#[unsafe(no_mangle)]
pub extern "C" fn grdr_run() -> i32 {
    let Ok(mut buffers) = BUFFERS.lock() else {
        return ERR_LOCKED;
    };
    let Ok(text) = std::str::from_utf8(&buffers.input) else {
        return ERR_NOT_TEXT;
    };
    let Some((op, body)) = text.split_once(OP_SEPARATOR) else {
        return ERR_NO_OPERATION;
    };
    let reply = handle_lens_request(op, body);
    buffers.output = reply.into_bytes();
    RUN_OK
}

#[allow(
    unsafe_code,
    reason = "The exported symbol name is the ABI the web host calls."
)]
#[unsafe(no_mangle)]
pub extern "C" fn grdr_output_len() -> u32 {
    BUFFERS
        .lock()
        .map_or(0, |b| u32::try_from(b.output.len()).unwrap_or(0))
}

/// The `index`th four bytes of the reply, least significant first; the last may be short.
#[allow(
    unsafe_code,
    reason = "The exported symbol name is the ABI the web host calls."
)]
#[unsafe(no_mangle)]
pub extern "C" fn grdr_output_word(index: u32) -> u32 {
    let Ok(buffers) = BUFFERS.lock() else {
        return 0;
    };
    let start = usize::try_from(index)
        .unwrap_or(usize::MAX)
        .saturating_mul(WORD_BYTES);
    let mut word = [0u8; WORD_BYTES];
    for (slot, byte) in word.iter_mut().zip(buffers.output.iter().skip(start)) {
        *slot = *byte;
    }
    u32::from_le_bytes(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pushing_beyond_max_request_bytes_fails_and_clears_buffer() {
        assert_eq!(grdr_input_reset(), RUN_OK);
        for _ in 0..(MAX_REQUEST_BYTES / WORD_BYTES) {
            assert_eq!(grdr_input_push_word(0x4141_4141, 4), RUN_OK);
        }
        assert_eq!(grdr_input_push_word(0x42, 1), ERR_TOO_LARGE);
        let len = BUFFERS.lock().map_or(usize::MAX, |b| b.input.len());
        assert_eq!(len, 0);
    }
}
