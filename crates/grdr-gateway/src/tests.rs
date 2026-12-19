// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{ActionClass, Verdict};
use serde_json::json;

use super::*;

const BOUNDS: GatewayBounds = GatewayBounds {
    max_body_bytes: 65_536,
    max_inspected_strings: 64,
    max_json_depth: 8,
};

const SERVICE: GatewayCaller<'static> = GatewayCaller::Service {
    fallback_session_id: None,
};

fn normalize(
    adapter: &str,
    body: &serde_json::Value,
    caller: GatewayCaller<'_>,
) -> Result<NormalizedGatewayRequest, GatewayError> {
    let manifest = embedded_gateway_manifest().expect("manifest");
    normalize_gateway_payload(
        adapter,
        body.to_string().as_bytes(),
        manifest,
        caller,
        None,
        &BOUNDS,
    )
}

#[test]
fn embedded_manifest_lists_every_adapter_with_closed_failure() {
    let manifest = embedded_gateway_manifest().expect("manifest");
    let ids: Vec<&str> = manifest.adapters.iter().map(|a| a.id.as_str()).collect();
    for id in [
        "grdr_guard_v1",
        "authzen_evaluation_v1",
        "litellm_generic_guardrail",
        "agentgateway_ext_mcp",
        "agent_router_ext_proc",
        "kong_ai_proxy",
    ] {
        assert!(ids.contains(&id), "{id} missing");
        assert_eq!(
            manifest.adapter(id).map(|a| a.default_on_failure),
            Some(GatewayOnFailure::Closed)
        );
    }
}

#[test]
fn each_adapter_normalises_its_vendor_shape() {
    let litellm = normalize(
        "litellm_generic_guardrail",
        &json!({"session_id": "s1", "model": "gpt", "texts": ["hello"]}),
        SERVICE,
    )
    .expect("litellm");
    assert_eq!(litellm.action_class, ActionClass::LlmRequest);
    assert_eq!(litellm.target, "litellm://gpt");

    let mcp = normalize(
        "agentgateway_ext_mcp",
        &json!({"session_id": "s1", "mcp": {"params": {"name": "read_file"}}}),
        SERVICE,
    )
    .expect("agentgateway");
    assert_eq!(mcp.action_class, ActionClass::McpCall);
    assert_eq!(mcp.target, "mcp://read_file");

    let router = normalize(
        "agent_router_ext_proc",
        &json!({"session_id": "s1", "attributes": {"request": {"http": {"path": "/v1/chat"}}}}),
        SERVICE,
    )
    .expect("agent router");
    assert_eq!(router.target, "/v1/chat");

    let kong = normalize(
        "kong_ai_proxy",
        &json!({"session_id": "s1", "service": {"host": "llm.internal"}}),
        SERVICE,
    )
    .expect("kong");
    assert_eq!(kong.target, "llm.internal");

    let authzen = normalize(
        "authzen_evaluation_v1",
        &json!({
            "subject": {"type": "agent", "id": "agent-1"},
            "resource": {"type": "tool", "id": "tool-x"},
            "action": {"name": "SendMessage"},
            "context": {"session_id": "s1"}
        }),
        SERVICE,
    )
    .expect("authzen");
    assert_eq!(authzen.action_class, ActionClass::AgentSpawn);
    assert_eq!(authzen.a2a_method.as_deref(), Some("SendMessage"));
}

#[test]
fn a_session_credential_binds_the_session_and_refuses_another() {
    let caller = GatewayCaller::Session {
        session_id: "sess-a",
        agent_name: "codex",
    };
    let bound = normalize("kong_ai_proxy", &json!({}), caller).expect("bound");
    assert_eq!(bound.session_id, "sess-a");
    assert_eq!(bound.agent_name, "codex");

    let err =
        normalize("kong_ai_proxy", &json!({"session_id": "sess-b"}), caller).expect_err("mismatch");
    assert!(matches!(err, GatewayError::PolicyDenied(_)));
}

#[test]
fn a_service_credential_needs_a_session_from_the_payload_or_the_host() {
    let err = normalize("kong_ai_proxy", &json!({}), SERVICE).expect_err("no session");
    assert!(matches!(err, GatewayError::Rejected(_)));

    let fallback = normalize(
        "kong_ai_proxy",
        &json!({}),
        GatewayCaller::Service {
            fallback_session_id: Some("trace-1"),
        },
    )
    .expect("fallback");
    assert_eq!(fallback.session_id, "trace-1");

    let claimed = normalize(
        "kong_ai_proxy",
        &json!({"session_id": "claimed"}),
        GatewayCaller::Service {
            fallback_session_id: Some("trace-1"),
        },
    )
    .expect("claimed");
    assert_eq!(claimed.session_id, "claimed");
}

#[test]
fn a_request_cannot_ask_for_fail_open() {
    let err = normalize(
        "litellm_generic_guardrail",
        &json!({"session_id": "s", "on_failure": "open"}),
        SERVICE,
    )
    .expect_err("escalation");
    assert!(matches!(err, GatewayError::PolicyDenied(_)));

    let manifest = embedded_gateway_manifest().expect("manifest");
    let allowed = normalize_gateway_payload(
        "litellm_generic_guardrail",
        json!({"session_id": "s", "on_failure": "open"})
            .to_string()
            .as_bytes(),
        manifest,
        SERVICE,
        Some(GatewayOnFailure::Open),
        &BOUNDS,
    )
    .expect("deployment opted in");
    assert_eq!(allowed.on_failure, GatewayOnFailure::Open);
}

#[test]
fn template_injection_and_master_key_tokens_are_refused() {
    for token in ["${env}", "{{ x }}", "proxy_master_key"] {
        let err = normalize(
            "litellm_generic_guardrail",
            &json!({"session_id": "s", "texts": [token]}),
            SERVICE,
        )
        .expect_err(token);
        assert!(matches!(err, GatewayError::PolicyDenied(_)), "{token}");
    }
}

#[test]
fn payload_bounds_are_enforced() {
    let manifest = embedded_gateway_manifest().expect("manifest");
    let too_big = vec![b' '; BOUNDS.max_body_bytes + 1];
    assert!(
        normalize_gateway_payload("kong_ai_proxy", &too_big, manifest, SERVICE, None, &BOUNDS)
            .is_err()
    );

    let many: Vec<String> = (0..BOUNDS.max_inspected_strings + 1)
        .map(|i| format!("t{i}"))
        .collect();
    let err = normalize(
        "kong_ai_proxy",
        &json!({"session_id": "s", "texts": many}),
        SERVICE,
    )
    .expect_err("too many strings");
    assert!(matches!(err, GatewayError::Rejected(_)));

    let mut deep = json!("x");
    for _ in 0..=BOUNDS.max_json_depth {
        deep = json!({"a": deep});
    }
    assert!(normalize("kong_ai_proxy", &deep, SERVICE).is_err());

    assert!(matches!(
        normalize_gateway_payload("kong_ai_proxy", b"[1]", manifest, SERVICE, None, &BOUNDS),
        Err(GatewayError::Rejected(_))
    ));
}

#[test]
fn an_unknown_adapter_is_refused_not_guessed() {
    let err = normalize("nope", &json!({"session_id": "s"}), SERVICE).expect_err("unknown");
    assert!(matches!(err, GatewayError::Rejected(_)));
}

#[test]
fn spoofable_host_headers_are_refused() {
    let manifest = embedded_gateway_manifest().expect("manifest");
    assert!(check_forbidden_host_headers(["content-type", "authorization"], manifest).is_ok());
    for header in ["x-forwarded-host", "x-original-url", "forwarded"] {
        assert!(
            matches!(
                check_forbidden_host_headers(["content-type", header], manifest),
                Err(GatewayError::Rejected(_))
            ),
            "{header}"
        );
    }
}

#[test]
fn replies_follow_each_vendor_shape_and_status() {
    let closed = GatewayOnFailure::Closed;
    let litellm_deny = adapter_reply(
        "litellm_generic_guardrail",
        Verdict::Deny,
        closed,
        false,
        "no",
        "rcpt-1",
    );
    assert_eq!(litellm_deny.status, 200);
    assert_eq!(litellm_deny.body["action"], "BLOCKED");
    assert_eq!(litellm_deny.body["receipt_id"], "rcpt-1");

    let litellm_allow = adapter_reply(
        "litellm_generic_guardrail",
        Verdict::Allow,
        closed,
        false,
        "ok",
        "rcpt-2",
    );
    assert_eq!(litellm_allow.body["action"], "NONE");

    let authzen_deny = adapter_reply(
        "authzen_evaluation_v1",
        Verdict::Deny,
        closed,
        false,
        "no",
        "rcpt-3",
    );
    assert_eq!(authzen_deny.status, 200);
    assert_eq!(authzen_deny.body["decision"], false);

    let kong_deny = adapter_reply(
        "kong_ai_proxy",
        Verdict::Deny,
        closed,
        false,
        "no",
        "rcpt-4",
    );
    assert_eq!(kong_deny.status, 403);
    assert_eq!(kong_deny.body["decision"], false);
    let kong_allow = adapter_reply(
        "kong_ai_proxy",
        Verdict::Allow,
        closed,
        false,
        "ok",
        "rcpt-5",
    );
    assert_eq!(kong_allow.status, 200);
    assert_eq!(kong_allow.body["decision"], true);
}

#[test]
fn reply_reasons_lose_terminal_control_sequences() {
    let reply = adapter_reply(
        "kong_ai_proxy",
        Verdict::Deny,
        GatewayOnFailure::Closed,
        false,
        "bad\u{1b}[31m thing",
        "r",
    );
    let reason = reply.body["reason"].as_str().expect("reason");
    assert!(
        !reason.contains('\u{1b}') && !reason.contains("[31m"),
        "{reason:?}"
    );
    assert!(
        reason.starts_with("bad") && reason.ends_with("thing"),
        "{reason:?}"
    );
}

#[test]
fn sensitive_sinks_match_case_insensitively() {
    let manifest = embedded_gateway_manifest().expect("manifest");
    assert!(manifest.is_sensitive_sink(" SendMessage "));
    assert!(manifest.is_sensitive_sink("message/send"));
    assert!(!manifest.is_sensitive_sink("tools/list"));
}
