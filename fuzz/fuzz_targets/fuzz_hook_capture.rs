// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![no_main]

use grdr_hook_capture::{
    AgentSelection, DialectRegistry, HookCodecError, HookDialect, HookObservation,
    MAX_RAW_PAYLOAD_STORE_BYTES, capture_hook, max_hook_stdin_bytes, observe_response,
};
use libfuzzer_sys::fuzz_target;

struct OracleContext {
    max_bytes: usize,
    oversized: bool,
    is_empty_ws: bool,
    serde_accepts_object: bool,
    serde_non_object: bool,
    serde_syntax_or_utf8_err: bool,
}

impl OracleContext {
    fn from_bytes(data: &[u8], max_bytes: usize) -> Self {
        let oversized = data.len() > max_bytes;
        let clean = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
        let is_empty_ws = clean
            .iter()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
        let clean_str = std::str::from_utf8(clean).ok();
        let serde_res = clean_str.map(serde_json::from_str::<serde_json::Value>);
        let serde_number_overflow = matches!(
            serde_res,
            Some(Err(ref err)) if err.to_string().starts_with("number out of range")
        );
        Self {
            max_bytes,
            oversized,
            is_empty_ws,
            serde_accepts_object: matches!(serde_res, Some(Ok(serde_json::Value::Object(_))))
                || serde_number_overflow,
            serde_non_object: matches!(serde_res, Some(Ok(ref val)) if !val.is_object()),
            serde_syntax_or_utf8_err: clean_str.is_none()
                || (matches!(serde_res, Some(Err(_))) && !serde_number_overflow),
        }
    }

    fn assert_outcome(&self, res: &Result<HookObservation, HookCodecError>) {
        match res {
            Ok(obs) => {
                assert!(!self.oversized);
                check_observation_invariants(obs, self.serde_accepts_object);
            }
            Err(_) if self.oversized => {
                assert_eq!(
                    *res,
                    Err(HookCodecError::PayloadTooLarge {
                        max: self.max_bytes
                    })
                );
            }
            Err(_) if self.is_empty_ws => {
                assert_eq!(*res, Err(HookCodecError::EmptyPayload));
            }
            Err(_) if self.serde_non_object => {
                assert!(matches!(res, Err(HookCodecError::MalformedJson { .. })));
            }
            Err(_) if self.serde_syntax_or_utf8_err => {
                assert!(res.is_err());
            }
            Err(_) => {}
        }
    }
}

fn check_observation_invariants(obs: &HookObservation, serde_accepts_object: bool) {
    assert!(serde_accepts_object);
    assert_eq!(obs.dialect_id(), obs.agent_id());
    assert!(obs.raw_payload().len() <= MAX_RAW_PAYLOAD_STORE_BYTES);
    assert_eq!(obs.payload_sha256().len(), 64);
    assert_eq!(obs.observe_response(), observe_response(obs.dialect()));
    assert_eq!(obs.observe_response().exit_code, 0);
    let stdout = obs.observe_response().stdout;
    if !stdout.is_empty() {
        assert!(serde_json::from_str::<serde_json::Value>(stdout).is_ok_and(|v| v.is_object()));
    }
}

fuzz_target!(|data: &[u8]| {
    let max_bytes = max_hook_stdin_bytes();
    let cap = max_bytes.saturating_add(1024);
    if data.len() > cap {
        return;
    }

    let oracle = OracleContext::from_bytes(data, max_bytes);
    let auto_res = capture_hook(data, AgentSelection::Auto);
    oracle.assert_outcome(&auto_res);

    assert!(capture_hook(data, AgentSelection::Unknown).is_err());

    for spec in DialectRegistry::embedded().dialects {
        let Some(dialect) = HookDialect::from_cli_name(spec.id) else {
            continue;
        };
        let res = capture_hook(data, AgentSelection::Known(dialect));
        if let Ok(ref obs) = res {
            assert_eq!(obs.dialect_id(), spec.id);
        }
        assert!(!matches!(res, Err(HookCodecError::NoHookFormat)));
        oracle.assert_outcome(&res);
    }
});
