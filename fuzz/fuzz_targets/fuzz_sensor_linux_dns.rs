// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![no_main]

use grdr_sensor_linux::cgroup_dns::parse_dns_response;
use libfuzzer_sys::fuzz_target;

const MAX_INPUT: usize = 4096;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }
    if let Ok(parsed) = parse_dns_response(data) {
        let kept = parsed.answers_in_bailiwick();
        assert!(kept.len() <= parsed.answers.len());
    }
});
