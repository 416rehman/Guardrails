// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![no_main]

use grdr_sensor_linux::ebpf_wire::{DecodedPayload, decode_raw_frame};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    if let Ok(event) = decode_raw_frame(data)
        && let DecodedPayload::Execve { argv_preview, .. } = &event.payload
    {
        assert!(argv_preview.len() <= 4 * grdr_sensor_linux::ebpf_wire::MAX_ARGV_PREVIEW_LEN);
    }
});
