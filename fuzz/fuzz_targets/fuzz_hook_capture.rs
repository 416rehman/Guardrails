// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![no_main]

use grdr_hook_capture::{
    AgentSelection, DialectRegistry, HookCodecError, HookDialect, HookObservation,
    MAX_RAW_PAYLOAD_STORE_BYTES, capture_hook, extract_prompt_target, max_hook_stdin_bytes,
    observe_response,
};
use libfuzzer_sys::fuzz_target;

fn check_observation_invariants(obs: &HookObservation) {
    assert_eq!(obs.dialect_id(), obs.agent_id());
    assert!(obs.raw_payload().len() <= MAX_RAW_PAYLOAD_STORE_BYTES);
    assert_eq!(obs.payload_sha256().len(), 64);
    assert_eq!(obs.observe_response(), observe_response(obs.dialect()));
    assert_eq!(obs.observe_response().exit_code, 0);
}

fuzz_target!(|data: &[u8]| {
    let cap = max_hook_stdin_bytes().saturating_add(1024);
    if data.len() > cap {
        return;
    }

    if let Ok(obs) = capture_hook(data, AgentSelection::Auto) {
        check_observation_invariants(&obs);
    }

    assert!(capture_hook(data, AgentSelection::Unknown).is_err());

    for spec in DialectRegistry::embedded().dialects {
        let Some(dialect) = HookDialect::from_cli_name(spec.id) else {
            continue;
        };
        match capture_hook(data, AgentSelection::Known(dialect)) {
            Ok(obs) => {
                assert_eq!(obs.dialect_id(), spec.id);
                check_observation_invariants(&obs);
            }
            Err(HookCodecError::NoHookFormat) => {
                panic!(
                    "known catalogued dialect `{}` returned NoHookFormat",
                    spec.id
                );
            }
            Err(_) => {}
        }
    }

    let _ = extract_prompt_target(data);
});
