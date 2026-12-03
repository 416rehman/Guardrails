// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![no_main]

use grdr_sensor_linux::seccheck::{SeccheckLimits, parse_seccheck_json_line};
use libfuzzer_sys::fuzz_target;

const MAX_INPUT: usize = 65_536;
const LINE_LIMIT: usize = 32_768;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    let Ok(line) = std::str::from_utf8(data) else {
        return;
    };
    let limits = SeccheckLimits {
        max_line_bytes: LINE_LIMIT,
    };
    let _ = parse_seccheck_json_line(line, None, &limits);
});
