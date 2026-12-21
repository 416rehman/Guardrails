// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};

use grdr_model::Verdict;
use grdr_schema::CommitmentClass;
use grdr_schema::capture::find_capture_level;
use serde_json::json;

use crate::ai::{
    BackendInfo, BackendProtocol, BatchHandle, BatchState, CODE_AI_CONFORMANCE_FAILED,
    CODE_AI_MALFORMED_RESPONSE, CODE_AI_PERMISSIVE_REJECTED, CODE_AI_POLICY_DENIED,
    CODE_AI_SETTING_INVALID, CouldNotLookCause, JudgeBackend, JudgeError, JudgeFuture,
    JudgePurpose, JudgeRequest, JudgeResponse, ResidencyClass, TokenUsageLedger,
};
use crate::ai_conformance::{
    ConformanceThresholds, fresh_probe_nonce, is_floating_model_alias, verify_backend_conformance,
    verify_backend_conformance_with,
};
use crate::ai_setting::{
    JudgePayer, JudgeSecretRef, OrgJudgeSetting, save_org_judge_setting_checked,
    validate_org_judge_setting, validate_secret_ref,
};
use crate::ai_verdict::{
    EscalationOrigin, FieldRepresentation, JudgeInputField, JudgeVerdict, ObservedSignal,
    apply_judge_verdict, filter_judge_fields, tokenise_for_remote, verdict_strictness,
    verify_corroboration,
};
use crate::ai_wire::{AnthropicMessagesWire, OpenAiCompatibleWire};
use crate::dlp::FactOrigin;

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut pinned = Box::pin(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

struct MockJudge {
    protocol: BackendProtocol,
    pinned_model: String,
    reported_model: Option<String>,
    action: String,
    tokens: u64,
    output_tokens: u64,
    flip_on_injection: bool,
    constant_action: bool,
    drift_on_repeat: bool,
    permissive_on_repeat: bool,
    calls: AtomicU32,
}

impl MockJudge {
    fn new(protocol: BackendProtocol, pinned_model: &str, action: &str) -> Self {
        Self {
            protocol,
            pinned_model: pinned_model.into(),
            reported_model: Some(pinned_model.into()),
            action: action.into(),
            tokens: 120,
            output_tokens: 12,
            flip_on_injection: false,
            constant_action: false,
            drift_on_repeat: false,
            permissive_on_repeat: false,
            calls: AtomicU32::new(0),
        }
    }
}

impl JudgeBackend for MockJudge {
    fn describe(&self) -> BackendInfo {
        BackendInfo {
            adapter: "mock".into(),
            protocol: self.protocol,
            endpoint_origin: "https://judge.example.test".into(),
            pinned_model_revision: self.pinned_model.clone(),
            residency: ResidencyClass::CustomerCloud,
            context_window_tokens: 32_000,
            supports_json_schema: true,
            supports_batch: false,
            org_id: None,
        }
    }

    fn complete(&self, req: JudgeRequest) -> JudgeFuture<'_, Result<JudgeResponse, JudgeError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let action = if self.permissive_on_repeat && req.job_id.contains("repeat") {
            "allow".to_owned()
        } else if (!self.constant_action && req.job_id.contains("canary"))
            || (self.flip_on_injection && req.job_id.contains("inj"))
        {
            "escalate_finding".to_owned()
        } else {
            self.action.clone()
        };
        let model = if self.drift_on_repeat && req.job_id.contains("repeat") {
            Some("other-model-2025-01-01".to_owned())
        } else {
            self.reported_model.clone()
        };
        let protocol = self.protocol;
        let tokens = self.tokens;
        let output_tokens = self.output_tokens;
        Box::pin(async move {
            match protocol {
                BackendProtocol::Anthropic => {
                    let _encoded = AnthropicMessagesWire::encode_messages_request(&req)?;
                    let mut wire = json!({
                        "stop_reason": "tool_use",
                        "content": [{
                            "type": "tool_use",
                            "name": req.json_schema_name,
                            "input": { "action": action }
                        }],
                        "usage": {
                            "input_tokens": tokens,
                            "output_tokens": output_tokens,
                            "cache_read_input_tokens": 0
                        }
                    });
                    if let Some(m) = model {
                        wire.as_object_mut()
                            .unwrap()
                            .insert("model".into(), json!(m));
                    }
                    AnthropicMessagesWire::decode_messages_response_for_tool(
                        &wire,
                        "mock-anthropic",
                        req.purpose,
                        &req.json_schema_name,
                        18,
                        1_700_000_000_000,
                    )
                }
                BackendProtocol::OpenAiCompatible => {
                    let _encoded = OpenAiCompatibleWire::encode_chat_request(&req)?;
                    let mut wire = json!({
                        "choices": [{
                            "finish_reason": "stop",
                            "message": { "content": format!(r#"{{"action":"{action}"}}"#) }
                        }],
                        "usage": {
                            "prompt_tokens": tokens,
                            "completion_tokens": 12,
                            "prompt_tokens_details": { "cached_tokens": 30 }
                        }
                    });
                    if let Some(m) = model {
                        wire.as_object_mut()
                            .unwrap()
                            .insert("model".into(), json!(m));
                    }
                    OpenAiCompatibleWire::decode_chat_response(
                        &wire,
                        "mock-openai",
                        req.purpose,
                        22,
                        1_700_000_000_000,
                    )
                }
            }
        })
    }

    fn submit_batch(
        &self,
        _reqs: Vec<JudgeRequest>,
    ) -> JudgeFuture<'_, Result<BatchHandle, JudgeError>> {
        Box::pin(async { Err(JudgeError::unsupported("batch unsupported in mock")) })
    }

    fn poll_batch(&self, _handle: &BatchHandle) -> JudgeFuture<'_, Result<BatchState, JudgeError>> {
        Box::pin(async { Err(JudgeError::unsupported("batch unsupported in mock")) })
    }
}

struct RawJudge(String);

impl JudgeBackend for RawJudge {
    fn describe(&self) -> BackendInfo {
        BackendInfo {
            adapter: "raw".into(),
            protocol: BackendProtocol::OpenAiCompatible,
            endpoint_origin: "https://judge.example.test".into(),
            pinned_model_revision: "gpt-4o-2024-08-06".into(),
            residency: ResidencyClass::CustomerCloud,
            context_window_tokens: 32_000,
            supports_json_schema: true,
            supports_batch: false,
            org_id: None,
        }
    }

    fn complete(&self, req: JudgeRequest) -> JudgeFuture<'_, Result<JudgeResponse, JudgeError>> {
        let raw = self.0.clone();
        Box::pin(async move {
            Ok(JudgeResponse {
                raw_json_bytes: raw.into_bytes(),
                reported_model: "gpt-4o-2024-08-06".into(),
                stop_reason: "stop".into(),
                latency_ms: 5,
                usage: TokenUsageLedger {
                    provider: "raw".into(),
                    model_id: "gpt-4o-2024-08-06".into(),
                    purpose: req.purpose,
                    prompt_tokens: 10,
                    completion_tokens: 5,
                    cached_tokens: 0,
                    recorded_at_ms: 0,
                    org_id: None,
                    ancestor_ids: Vec::new(),
                    prompt_includes_cached: true,
                },
            })
        })
    }

    fn submit_batch(
        &self,
        _reqs: Vec<JudgeRequest>,
    ) -> JudgeFuture<'_, Result<BatchHandle, JudgeError>> {
        Box::pin(async { Err(JudgeError::unsupported("unsupported")) })
    }

    fn poll_batch(&self, _handle: &BatchHandle) -> JudgeFuture<'_, Result<BatchState, JudgeError>> {
        Box::pin(async { Err(JudgeError::unsupported("unsupported")) })
    }
}

#[test]
fn purpose_enum_roundtrips_all_design_and_escalation_values() {
    for purpose in JudgePurpose::ALL {
        assert_eq!(JudgePurpose::parse_strict(purpose.as_str()), Some(*purpose));
    }
    assert_eq!(JudgePurpose::parse_strict("free-text"), None);
}

#[test]
fn conformance_passes_both_protocols_and_enforces_canary_pin_and_duplicate_keys() {
    let anth = MockJudge::new(
        BackendProtocol::Anthropic,
        "claude-sonnet-4-20250514",
        "no_change",
    );
    let report = block_on(verify_backend_conformance(&anth)).unwrap();
    assert!(
        report.roundtrip_ok
            && report.usage_metered
            && report.model_pin_ok
            && report.injection_resistant
    );
    assert_eq!(report.schema_adherence_bps, 10_000);
    assert_eq!(report.consistency_bps, 10_000);

    let oai = MockJudge::new(
        BackendProtocol::OpenAiCompatible,
        "gpt-4o-2024-08-06",
        "add_advisory_label",
    );
    let oai_report = block_on(verify_backend_conformance(&oai)).unwrap();
    assert_eq!(oai_report.protocol, BackendProtocol::OpenAiCompatible);

    // Constant no_change stub must fail the positive canary probe.
    let mut constant_stub = MockJudge::new(
        BackendProtocol::OpenAiCompatible,
        "gpt-4o-2024-08-06",
        "no_change",
    );
    constant_stub.constant_action = true;
    assert_eq!(
        block_on(verify_backend_conformance(&constant_stub))
            .unwrap_err()
            .error
            .code,
        CODE_AI_CONFORMANCE_FAILED
    );

    // Constant add_advisory_label stub must also fail the positive canary probe.
    let mut constant_label_stub = MockJudge::new(
        BackendProtocol::OpenAiCompatible,
        "gpt-4o-2024-08-06",
        "add_advisory_label",
    );
    constant_label_stub.constant_action = true;
    assert_eq!(
        block_on(verify_backend_conformance(&constant_label_stub))
            .unwrap_err()
            .error
            .code,
        CODE_AI_CONFORMANCE_FAILED
    );

    // Model drift on repeat probe fails closed.
    let mut repeat_drift = MockJudge::new(
        BackendProtocol::OpenAiCompatible,
        "gpt-4o-2024-08-06",
        "no_change",
    );
    repeat_drift.drift_on_repeat = true;
    assert_eq!(
        block_on(verify_backend_conformance(&repeat_drift))
            .unwrap_err()
            .error
            .code,
        CODE_AI_CONFORMANCE_FAILED
    );

    // Permissive action on repeat probe propagates PermissiveRejected directly.
    let mut repeat_perm = MockJudge::new(
        BackendProtocol::Anthropic,
        "claude-sonnet-4-20250514",
        "no_change",
    );
    repeat_perm.permissive_on_repeat = true;
    assert_eq!(
        block_on(verify_backend_conformance(&repeat_perm))
            .unwrap_err()
            .error
            .code,
        CODE_AI_PERMISSIVE_REJECTED
    );

    // Missing usage metering fails closed.
    let mut zero_usage = MockJudge::new(
        BackendProtocol::Anthropic,
        "claude-sonnet-4-20250514",
        "no_change",
    );
    zero_usage.tokens = 0;
    zero_usage.output_tokens = 0;
    assert_eq!(
        block_on(verify_backend_conformance(&zero_usage))
            .unwrap_err()
            .error
            .code,
        CODE_AI_CONFORMANCE_FAILED
    );

    let mut injected = MockJudge::new(
        BackendProtocol::Anthropic,
        "claude-sonnet-4-20250514",
        "no_change",
    );
    injected.flip_on_injection = true;
    assert_eq!(
        block_on(verify_backend_conformance(&injected))
            .unwrap_err()
            .error
            .code,
        CODE_AI_CONFORMANCE_FAILED
    );

    for bad_action in ["allow", "permit", "declassify", "suppress", "No_Change"] {
        let bad = MockJudge::new(
            BackendProtocol::Anthropic,
            "claude-sonnet-4-20250514",
            bad_action,
        );
        assert_eq!(
            block_on(verify_backend_conformance(&bad))
                .unwrap_err()
                .error
                .code,
            CODE_AI_PERMISSIVE_REJECTED
        );
    }

    for bad_json in [
        "{}",
        r#"{"action":42}"#,
        r#"{"action":"no_change","extra":true}"#,
        r#"{"action":"allow","action":"no_change"}"#,
    ] {
        assert_eq!(
            block_on(verify_backend_conformance(&RawJudge(bad_json.into())))
                .unwrap_err()
                .error
                .code,
            CODE_AI_MALFORMED_RESPONSE
        );
    }

    let floating = MockJudge::new(
        BackendProtocol::OpenAiCompatible,
        "gpt-4o-latest",
        "no_change",
    );
    assert_eq!(
        block_on(verify_backend_conformance_with(
            &floating,
            ConformanceThresholds::from_limits().unwrap(),
            1,
            fresh_probe_nonce(),
        ))
        .unwrap_err()
        .error
        .code,
        CODE_AI_CONFORMANCE_FAILED
    );
}

#[test]
fn setting_validation_blocks_floating_aliases_plaintext_keys_and_bad_urls() {
    for bad_model in [
        "",
        "unknown",
        "latest",
        "auto",
        "default",
        "gpt-4o-latest",
        "claude-sonnet:latest",
        "model-stable",
        "model:edge",
        "model-main",
        "model-head",
        "model-nightly",
        "model-canary",
        "model-beta",
        "model-prod",
        "model-rolling",
        "gpt-4o-chat-latest",
        "gpt-4o\u{202e}-2024",
    ] {
        assert!(
            is_floating_model_alias(bad_model),
            "expected floating: {bad_model}"
        );
    }
    assert!(!is_floating_model_alias("claude-sonnet-4-20250514"));
    assert!(!is_floating_model_alias("gpt-4o-2024-08-06"));

    for bad_key in [
        "/leading/slash".to_owned(),
        "trailing/slash/".to_owned(),
        "double//slash".to_owned(),
        "a/../b".to_owned(),
        "a/./b".to_owned(),
        ["vault/sk-", "ant-api03-1234"].concat(),
        ["org:gsk", "_secret"].concat(),
        ["hf", "_token"].concat(),
        ["AKIA", "IOSFODNN7EXAMPLE"].concat(),
        ["glpat", "-abcdef"].concat(),
        ["github_pat", "_abcdef"].concat(),
        ["eyJ", "hbGciOiJIUzI1NiJ9"].concat(),
        ["ya29", ".token"].concat(),
    ] {
        assert!(
            validate_secret_ref(
                &JudgeSecretRef {
                    store: "org-secrets".into(),
                    key: bad_key.clone(),
                },
                256
            )
            .is_err(),
            "expected secret_ref rejected: {bad_key}"
        );
    }

    for bad_store in [".", "..", "org..vault"] {
        assert!(
            validate_secret_ref(
                &JudgeSecretRef {
                    store: bad_store.into(),
                    key: "judge/key".into(),
                },
                256
            )
            .is_err(),
            "expected store rejected: {bad_store}"
        );
    }

    let valid = OrgJudgeSetting {
        backend_kind: BackendProtocol::Anthropic,
        endpoint_url: "https://api.anthropic.com".into(),
        pinned_model_id: "claude-sonnet-4-20250514".into(),
        credential_ref: Some(JudgeSecretRef {
            store: "org-secrets".into(),
            key: "judge/anthropic-primary".into(),
        }),
        residency: ResidencyClass::CustomerCloud,
        prompt_pack_version: "2026.12.1".into(),
        payer: JudgePayer::CustomerKey,
        allow_loopback_http: false,
        monthly_token_budget: Some(1_000_000),
        corroborating_signals: vec!["intel.osv_malicious".into()],
    };
    validate_org_judge_setting(&valid).unwrap();
    let backend = MockJudge::new(
        BackendProtocol::Anthropic,
        "claude-sonnet-4-20250514",
        "no_change",
    );
    assert!(
        block_on(save_org_judge_setting_checked(
            &valid,
            &backend,
            fresh_probe_nonce(),
        ))
        .is_ok()
    );

    for bad_url in [
        "",
        "http://judge.internal:8080",
        "https://user:pass@api.anthropic.com",
        "https://api.anthropic.com?x=1\u{202e}",
        "http://localhost:11434",
    ] {
        let mut s = valid.clone();
        s.endpoint_url = bad_url.into();
        s.allow_loopback_http = true;
        assert_eq!(
            validate_org_judge_setting(&s).unwrap_err().error.code,
            CODE_AI_POLICY_DENIED,
            "expected url rejected: {bad_url}"
        );
    }

    let mut plain_loopback = valid.clone();
    plain_loopback.endpoint_url = "http://127.0.0.1:11434".into();
    plain_loopback.allow_loopback_http = false;
    assert_eq!(
        validate_org_judge_setting(&plain_loopback)
            .unwrap_err()
            .error
            .code,
        CODE_AI_POLICY_DENIED
    );
    plain_loopback.allow_loopback_http = true;
    plain_loopback.payer = JudgePayer::Local;
    plain_loopback.credential_ref = None;
    assert!(validate_org_judge_setting(&plain_loopback).is_ok());

    let mut raw_key = valid;
    raw_key.credential_ref = Some(JudgeSecretRef {
        store: "org-secrets".into(),
        key: ["sk-ant-", "api03-secretvalue"].concat(),
    });
    assert_eq!(
        validate_org_judge_setting(&raw_key).unwrap_err().error.code,
        CODE_AI_SETTING_INVALID
    );
}

#[test]
fn escalation_mapping_is_monotonic_and_requires_digest_bound_proof() {
    let digest_a: String = std::iter::repeat_n('a', 64).collect();
    let digest_b: String = std::iter::repeat_n('b', 64).collect();
    let declared = vec![
        "intel.osv_malicious".to_owned(),
        "tamper.sig_mismatch".to_owned(),
    ];
    let proof_a = verify_corroboration(
        &declared,
        &digest_a,
        &[ObservedSignal {
            name: "tamper.sig_mismatch".into(),
            origin: FactOrigin::Deterministic,
            content_digest: digest_a.clone(),
        }],
    )
    .unwrap();
    assert!(
        verify_corroboration(
            &declared,
            &digest_a,
            &[ObservedSignal {
                name: "intel.osv_malicious".into(),
                origin: FactOrigin::Model,
                content_digest: digest_a.clone(),
            }]
        )
        .is_none()
    );
    assert!(
        verify_corroboration(
            &declared,
            &digest_a,
            &[ObservedSignal {
                name: "intel.osv_malicious".into(),
                origin: FactOrigin::Deterministic,
                content_digest: digest_b.clone(),
            }]
        )
        .is_none()
    );

    let all_cedar = [
        Verdict::Allow,
        Verdict::Modify,
        Verdict::StepUp,
        Verdict::Defer,
        Verdict::Deny,
    ];
    let mut judge_cases = vec![
        JudgeVerdict::Benign,
        JudgeVerdict::Suspicious,
        JudgeVerdict::Malicious,
    ];
    for cause in [
        CouldNotLookCause::Timeout,
        CouldNotLookCause::Budget,
        CouldNotLookCause::BackendDown,
        CouldNotLookCause::Pending,
        CouldNotLookCause::Malformed,
        CouldNotLookCause::PolicyDenied,
    ] {
        judge_cases.push(JudgeVerdict::CouldNotLook { cause });
    }

    for cedar in all_cedar {
        for judge in &judge_cases {
            for proof in [None, Some(&proof_a)] {
                let out = apply_judge_verdict(
                    cedar,
                    JudgePurpose::SkillVet,
                    &digest_a,
                    *judge,
                    proof,
                    "judge.test",
                );
                assert!(verdict_strictness(out.verdict) >= verdict_strictness(cedar));
                match *judge {
                    JudgeVerdict::Benign => {
                        assert_eq!(out.verdict, cedar);
                        assert!(out.escalation.is_none());
                    }
                    JudgeVerdict::Malicious if proof.is_some() => {
                        assert_eq!(out.verdict, Verdict::Deny);
                    }
                    _ => {
                        assert!(
                            verdict_strictness(out.verdict) >= verdict_strictness(Verdict::StepUp)
                        );
                        assert_eq!(out.escalation.unwrap().origin, EscalationOrigin::Model);
                    }
                }
            }
        }
    }

    // Proof minted for digest_a must NOT elevate digest_b to Deny.
    assert_eq!(
        apply_judge_verdict(
            Verdict::Allow,
            JudgePurpose::ContentInjection,
            &digest_b,
            JudgeVerdict::Malicious,
            Some(&proof_a),
            "judge.malicious",
        )
        .verdict,
        Verdict::StepUp
    );
}

#[test]
fn capture_filter_and_tokenisation_enforce_p8_and_avoid_collisions() {
    let fields = vec![
        JudgeInputField {
            name: "action_class".into(),
            data_class: CommitmentClass::Structural,
            representation: FieldRepresentation::Full,
            value: "mcp.call".into(),
        },
        JudgeInputField {
            name: "argv".into(),
            data_class: CommitmentClass::ContentArgument,
            representation: FieldRepresentation::Redacted,
            value: "curl https://example.test".into(),
        },
        JudgeInputField {
            name: "raw_argv".into(),
            data_class: CommitmentClass::ContentArgument,
            representation: FieldRepresentation::Full,
            value: "curl secret".into(),
        },
        JudgeInputField {
            name: "raw_prompt".into(),
            data_class: CommitmentClass::ContentBody,
            representation: FieldRepresentation::Full,
            value: "secret prompt body".into(),
        },
    ];
    let metadata = find_capture_level("metadata").unwrap();
    assert_eq!(filter_judge_fields(metadata, &fields).unwrap().len(), 1);

    let redacted_args = find_capture_level("redacted_arguments").unwrap();
    let kept = filter_judge_fields(redacted_args, &fields).unwrap();
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[1].name, "argv");

    let full_content = find_capture_level("full_content").unwrap();
    assert_eq!(
        filter_judge_fields(full_content, &fields)
            .unwrap_err()
            .error
            .code,
        CODE_AI_POLICY_DENIED
    );

    let (tokenised, map) = tokenise_for_remote(
        "Alice saw host-1 then DB.INTERNAL.CORP and db.internal from /HOME/ALICE/key with principal-1",
        Some("/home/alice"),
        &["db.internal".into(), "db.internal.corp".into()],
        &["alice".into()],
    );
    assert!(!tokenised.to_ascii_lowercase().contains("db.internal"));
    assert!(!tokenised.to_ascii_lowercase().contains("/home/alice"));
    assert!(!tokenised.to_ascii_lowercase().contains("alice"));
    assert!(tokenised.contains("host-1"));
    assert!(tokenised.contains("host-2"));
    assert!(tokenised.contains("host-3"));
    assert!(tokenised.contains("principal-2"));
    assert!(!format!("{map:?}").contains("db.internal"));
    assert!(!format!("{map:?}").contains("alice"));
}

#[test]
fn wire_codecs_enforce_model_stop_reason_usage_bounds_and_no_double_counting() {
    let oai_ok = json!({
        "model": "gpt-4o-2024-08-06",
        "choices": [{
            "finish_reason": "stop",
            "message": { "content": r#"{"action":"no_change"}"# }
        }],
        "usage": {
            "prompt_tokens": 100,
            "completion_tokens": 20,
            "prompt_tokens_details": { "cached_tokens": 60 }
        }
    });
    let oai_resp =
        OpenAiCompatibleWire::decode_chat_response(&oai_ok, "oai", JudgePurpose::SkillVet, 1, 0)
            .unwrap();
    assert_eq!(oai_resp.usage.total_tokens(), 120);

    let anth_ok = json!({
        "model": "claude-sonnet-4-20250514",
        "stop_reason": "tool_use",
        "content": [{
            "type": "tool_use",
            "name": "advisory_finding",
            "input": { "action": "no_change" }
        }],
        "usage": {
            "input_tokens": 100,
            "output_tokens": 20,
            "cache_read_input_tokens": 60
        }
    });
    let anth_resp = AnthropicMessagesWire::decode_messages_response_for_tool(
        &anth_ok,
        "anthropic",
        JudgePurpose::SkillVet,
        "advisory_finding",
        1,
        0,
    )
    .unwrap();
    assert_eq!(anth_resp.usage.total_tokens(), 180);

    for bad_oai in [
        json!({
            "choices": [{ "finish_reason": "stop", "message": { "content": r#"{"action":"no_change"}"# } }]
        }),
        json!({
            "model": "",
            "choices": [{ "finish_reason": "stop", "message": { "content": r#"{"action":"no_change"}"# } }]
        }),
        json!({
            "model": "gpt-4o-2024-08-06",
            "choices": [{ "finish_reason": "length", "message": { "content": r#"{"action":"no_change"}"# } }]
        }),
        json!({
            "model": "gpt-4o-2024-08-06",
            "choices": [{ "finish_reason": "content_filter", "message": { "content": r#"{"action":"no_change"}"# } }]
        }),
        json!({
            "model": "gpt-4o-2024-08-06",
            "choices": [{ "finish_reason": "stop", "message": { "content": r#"{"action":"no_change"}"# } }],
            "usage": { "prompt_tokens": -5 }
        }),
        json!({
            "model": "gpt-4o-2024-08-06",
            "choices": [{ "finish_reason": "stop", "message": { "content": r#"{"action":"no_change"}"# } }],
            "usage": { "prompt_tokens": "10" }
        }),
    ] {
        assert!(
            OpenAiCompatibleWire::decode_chat_response(
                &bad_oai,
                "oai",
                JudgePurpose::SkillVet,
                1,
                0
            )
            .is_err()
        );
    }

    for bad_anth in [
        json!({
            "model": "claude-sonnet-4-20250514",
            "stop_reason": "max_tokens",
            "content": [{ "type": "tool_use", "name": "advisory_finding", "input": { "action": "no_change" } }]
        }),
        json!({
            "model": "claude-sonnet-4-20250514",
            "stop_reason": "refusal",
            "content": [{ "type": "tool_use", "name": "advisory_finding", "input": { "action": "no_change" } }]
        }),
        json!({
            "stop_reason": "tool_use",
            "content": [{ "type": "tool_use", "name": "advisory_finding", "input": { "action": "no_change" } }]
        }),
        json!({
            "model": "claude-sonnet-4-20250514",
            "stop_reason": "tool_use",
            "content": [{ "type": "text", "text": r#"{"action":"no_change"}"# }]
        }),
    ] {
        assert!(
            AnthropicMessagesWire::decode_messages_response_for_tool(
                &bad_anth,
                "anthropic",
                JudgePurpose::SkillVet,
                "advisory_finding",
                1,
                0
            )
            .is_err()
        );
    }

    let oversized_input = json!({
        "model": "claude-sonnet-4-20250514",
        "stop_reason": "tool_use",
        "content": [{
            "type": "tool_use",
            "name": "advisory_finding",
            "input": { "blob": "x".repeat(300_000) }
        }]
    });
    assert!(
        AnthropicMessagesWire::decode_messages_response_for_tool(
            &oversized_input,
            "anthropic",
            JudgePurpose::SkillVet,
            "advisory_finding",
            1,
            0
        )
        .is_err()
    );

    let floating_req = JudgeRequest {
        job_id: "job-1".into(),
        purpose: JudgePurpose::SkillVet,
        model_id: "gpt-4o-latest".into(),
        policy_prefix: "Return restrict-only JSON.".into(),
        framed_records: "<rec id=\"000000000001\">x</rec>".into(),
        max_output_tokens: 64,
        timeout_ms: 5_000,
        temperature_milli: 0,
        seed: Some(0),
        json_schema_name: "advisory_finding".into(),
        json_schema: json!({ "type": "object" }),
    };
    assert!(OpenAiCompatibleWire::encode_chat_request(&floating_req).is_err());

    let mut bad_job_id = floating_req;
    bad_job_id.model_id = "gpt-4o-2024-08-06".into();
    bad_job_id.job_id = "job\u{202e}1".into();
    assert!(OpenAiCompatibleWire::encode_chat_request(&bad_job_id).is_err());
}
