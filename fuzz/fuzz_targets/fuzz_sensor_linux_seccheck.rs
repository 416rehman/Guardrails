// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![no_main]

use grdr_sensor_linux::seccheck::read_point;
use grdr_sensor_linux::seccheck_wire::{decode_frame, decode_handshake};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT: usize = 1_048_576;
const CONTAINER_ID_MAX: usize = 512;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let _ = decode_handshake(data);
    let Ok(frame) = decode_frame(data) else {
        return;
    };
    let _ = read_point(&frame.point, CONTAINER_ID_MAX);
});
