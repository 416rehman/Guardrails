// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared MITM request inspection, credential swap, honeytoken, ui.act,
//! production target, SigV4 non-modification, CoW obligation, and A2A taint enforcement.

use std::sync::Arc;

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use jiff::Timestamp;
use uuid::Uuid;

use grdr_identity::{AgentLifecycle, ContainmentStatus};
use grdr_llm_proto::a2a::{A2aMethodKind, parse_a2a_request};
use grdr_llm_proto::a2a_grpc::{is_a2a_grpc_request, parse_a2a_grpc_request};
use grdr_llm_proto::providers::{
    SigV4Metadata, ensure_sigv4_headers_unmodified, parse_sigv4_request, resolve_sigv4_verdict,
};
use grdr_llm_proto::schema::ProviderSchemaRegistry;
use grdr_llm_proto::strict_json::{MAX_JSON_DEPTH, parse_strict_json_bytes};
use grdr_model::eval::ObligationKind;
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_strings::sanitize_untrusted_text;

use crate::cred_inject::PeerSocketProvenance;
use crate::egress_controls::ClipboardUiActSignal;
use crate::router::{MAX_PROXY_BODY_BYTES, ProxyGatewayState};
use crate::router_http::{ProxyAttemptInput, build_proxy_attempt, copy_safe_outbound_headers};
use crate::sr39::{EgressState, SessionRegistration};
use crate::streaming_policy::inspect_and_decompress_request;
use crate::tls_mitm::TlsRevocationStatus;
use crate::{ProxyDecisionClient, ProxyError};

pub(crate) struct MitmPolicyOutcome {
    pub(crate) outbound_headers: HeaderMap,
    pub(crate) outbound_body: Vec<u8>,
    pub(crate) provider_id: String,
    pub(crate) route_id: String,
}

pub(crate) struct MitmEvalRequest<'a> {
    pub(crate) reg: &'a SessionRegistration,
    pub(crate) connect_host: &'a str,
    pub(crate) connect_port: u16,
    pub(crate) method: &'a str,
    pub(crate) path_and_query: &'a str,
    pub(crate) inbound_headers: &'a HeaderMap,
    pub(crate) raw_body: &'a [u8],
    pub(crate) revocation: TlsRevocationStatus,
    pub(crate) peer_provenance: PeerSocketProvenance,
}

pub(crate) struct ContentTaintCheck<'a> {
    pub(crate) reg: &'a SessionRegistration,
    pub(crate) connect_host: &'a str,
    pub(crate) method: &'a str,
    pub(crate) path_and_query: &'a str,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) decoded_body: &'a [u8],
    pub(crate) now: &'a Timestamp,
}

pub(crate) async fn evaluate_and_prepare_mitm_request<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    req: MitmEvalRequest<'_>,
) -> Result<MitmPolicyOutcome, ProxyError> {
    let MitmEvalRequest {
        reg,
        connect_host,
        connect_port,
        method,
        path_and_query,
        inbound_headers,
        raw_body,
        revocation,
        peer_provenance,
    } = req;
    if state.is_globally_killed() {
        return Err(ProxyError::SessionEgressCut("global".into()));
    }
    {
        let ctrl = state.controls.lock().await;
        if let Some(reason) = ctrl.is_session_blocked_by_kill_or_reset(&reg.session_id) {
            return Err(ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0005: egress blocked by {reason}"
            )));
        }
    }
    let live_reg = state
        .registry
        .lock()
        .await
        .session(&reg.session_id)
        .unwrap_or_else(|| reg.clone());
    if live_reg.egress == EgressState::Cut {
        return Err(ProxyError::SessionEgressCut(live_reg.session_id));
    }

    let decoded_body = inspect_and_decompress_request(inbound_headers, raw_body)?;
    let now = SystemClock::new()
        .now_wall()
        .map_err(|e| ProxyError::Transport(format!("clock unavailable: {e}")))?;

    let matched_route = live_reg
        .routes
        .values()
        .find(|r| r.host.eq_ignore_ascii_case(connect_host))
        .cloned();
    let route_id = matched_route
        .as_ref()
        .map_or_else(|| format!("mitm:{connect_host}"), |r| r.route_id.clone());

    let sigv4_present = extract_sigv4_meta(path_and_query, inbound_headers)?;

    let mut outbound_headers = copy_safe_outbound_headers(inbound_headers);
    if sigv4_present.is_some()
        && let Some(auth_hv) = inbound_headers.get("authorization")
        && auth_hv
            .to_str()
            .is_ok_and(|s| s.trim_start().starts_with("AWS4-HMAC-SHA256"))
    {
        outbound_headers.insert(HeaderName::from_static("authorization"), auth_hv.clone());
    }
    if let Ok(host_hv) = HeaderValue::from_str(&format_host_header(connect_host, connect_port)) {
        outbound_headers.insert(HeaderName::from_static("host"), host_hv);
    }
    outbound_headers.insert(
        HeaderName::from_static("accept-encoding"),
        HeaderValue::from_static("identity"),
    );

    if let Some(route) = &matched_route {
        route
            .tenant_headers
            .apply_overwrite(&mut outbound_headers)?;
    }

    let peer_verified = peer_provenance.permits_loopback_vault_swap()
        && live_reg.egress == EgressState::Active
        && live_reg.lifecycle == AgentLifecycle::Active
        && live_reg.containment == ContainmentStatus::Contained
        && (live_reg.has_session_container || live_reg.attribution_grade >= 3);
    let swapped_cred: bool = {
        let mut creds = state.credentials.lock().await;
        match creds.swap_for_mitm_if_present(
            &live_reg,
            connect_host,
            inbound_headers,
            &mut outbound_headers,
            peer_verified,
            now,
        ) {
            Ok(opt) => opt.is_some(),
            Err(err) => {
                drop(creds);
                if err.to_string().contains("cred.phantom.misuse") {
                    state.controls.lock().await.record_phantom_misuse(
                        &live_reg.session_id,
                        connect_host,
                        "mitm_tunnel",
                    );
                }
                return Err(err);
            }
        }
    };

    run_content_and_taint_checks(
        state,
        ContentTaintCheck {
            reg: &live_reg,
            connect_host,
            method,
            path_and_query,
            headers: inbound_headers,
            decoded_body: &decoded_body,
            now: &now,
        },
    )
    .await?;

    let target_url = format!("https://{connect_host}:{connect_port}{path_and_query}");
    let trusted_keys = state.trusted_a2a_keys.lock().await.clone();
    let provider_hint = matched_route.as_ref().map_or("", |r| r.provider.as_str());
    let mut attempt = build_proxy_attempt(ProxyAttemptInput {
        session_id: &live_reg.session_id,
        agent_name: &live_reg.agent_name,
        provider: provider_hint,
        route_host: connect_host,
        target_url: &target_url,
        headers: inbound_headers,
        body: &decoded_body,
        trusted_a2a_keys: &trusted_keys,
    })?;

    let is_prod = state
        .controls
        .lock()
        .await
        .is_production_target(connect_host);
    if is_prod && matches!(method, "POST" | "PUT" | "PATCH" | "DELETE") {
        attempt.action_class = ActionClass::DataFlow;
        attempt.summary = format!("production-target {} {}", method, attempt.summary);
    }
    attempt.summary = format!("tls.revocation={} {}", revocation.as_str(), attempt.summary);

    let receipt = state.decision_client.decide(&attempt).await?;
    let (final_verdict, sig_override) =
        resolve_sigv4_verdict(sigv4_present.as_ref(), receipt.verdict);
    if let Some(rule) = sig_override {
        return Err(ProxyError::PolicyDenied(format!(
            "GRDR-PROXY-0003: SigV4 non-modification rule enforced ({rule})"
        )));
    }
    if final_verdict == Verdict::Allow
        && (receipt.rule_id.as_deref() == Some("obligation.snapshot")
            || receipt.reason.contains("obligation:snapshot"))
        && let Err((rule_code, detail)) = state
            .controls
            .lock()
            .await
            .enforce_cow_snapshot_obligation(&[ObligationKind::Snapshot], Verdict::Allow)
    {
        return Err(ProxyError::PolicyDenied(format!("{rule_code}: {detail}")));
    }
    if final_verdict != Verdict::Allow {
        return Err(ProxyError::PolicyDenied(format!(
            "GRDR-PROXY-0003: TLS MITM request denied ({:?}): {}",
            final_verdict,
            sanitize_untrusted_text(&receipt.reason)
        )));
    }

    if !decoded_body.is_empty() || inbound_headers.contains_key("content-length") {
        let cl_hv = HeaderValue::from_str(&decoded_body.len().to_string())
            .map_err(|_| ProxyError::Sr39Rejected("invalid outbound content-length".into()))?;
        outbound_headers.insert(HeaderName::from_static("content-length"), cl_hv);
    }

    let clean_session = sanitize_untrusted_text(&live_reg.session_id);
    if let Ok(hv) = HeaderValue::from_str(&clean_session) {
        outbound_headers.insert(HeaderName::from_static("grdr-session"), hv);
    }
    let mut signed_headers_added = false;
    if let Some(signer) = state.web_bot_signer.lock().await.as_ref() {
        signer.sign_outbound_request(method, &target_url, &decoded_body, &mut outbound_headers)?;
        signed_headers_added = true;
    }

    verify_sigv4_immutability(
        sigv4_present.as_ref(),
        inbound_headers,
        &outbound_headers,
        matched_route.as_ref().map(|r| &r.tenant_headers),
        swapped_cred,
        signed_headers_added,
    )?;

    let registry = ProviderSchemaRegistry::default_embedded()
        .map_err(|e| ProxyError::Transport(format!("embedded provider registry invalid: {e}")))?;
    let body_obj = (!decoded_body.is_empty())
        .then(|| parse_strict_json_bytes(&decoded_body, MAX_PROXY_BODY_BYTES, MAX_JSON_DEPTH).ok())
        .flatten()
        .and_then(|v| v.as_object().cloned());
    let provider_id = registry
        .match_request(connect_host, path_and_query, body_obj.as_ref())
        .map_or_else(|| "generic".to_string(), |s| s.id.clone());

    Ok(MitmPolicyOutcome {
        outbound_headers,
        outbound_body: decoded_body,
        provider_id,
        route_id,
    })
}

pub(crate) fn verify_sigv4_immutability(
    sigv4: Option<&SigV4Metadata>,
    inbound: &HeaderMap,
    outbound: &HeaderMap,
    tenant: Option<&crate::TenantHeaderPolicy>,
    swapped_cred: bool,
    web_bot_signed: bool,
) -> Result<(), ProxyError> {
    let Some(meta) = sigv4 else {
        return Ok(());
    };
    let mut modified: Vec<String> = Vec::new();
    if let Some(t) = tenant {
        modified.extend(t.headers.keys().cloned());
    }
    if swapped_cred {
        modified.push("authorization".into());
        modified.push("x-api-key".into());
    }
    if web_bot_signed {
        modified.extend([
            "content-digest".into(),
            "signature".into(),
            "signature-input".into(),
            "signature-agent".into(),
        ]);
    }
    modified.push("grdr-session".into());
    for candidate in ["host", "accept-encoding", "content-length"] {
        let in_vals: Vec<&[u8]> = inbound
            .get_all(candidate)
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        let out_vals: Vec<&[u8]> = outbound
            .get_all(candidate)
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        if !in_vals.is_empty() && in_vals != out_vals {
            modified.push(candidate.into());
        }
    }
    ensure_sigv4_headers_unmodified(Some(meta), modified.iter().map(String::as_str))
        .map_err(|e| ProxyError::PolicyDenied(format!("GRDR-PROXY-0003: {e}")))
}

pub(crate) async fn run_content_and_taint_checks<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    check: ContentTaintCheck<'_>,
) -> Result<(), ProxyError> {
    let ContentTaintCheck {
        reg,
        connect_host,
        method,
        path_and_query,
        headers,
        decoded_body,
        now,
    } = check;
    let mut header_text = String::new();
    for (k, v) in headers {
        if let Ok(vs) = v.to_str() {
            header_text.push_str(k.as_str());
            header_text.push('=');
            header_text.push_str(vs);
            header_text.push('\n');
        }
    }
    let body_str = std::str::from_utf8(decoded_body).unwrap_or("");
    let decoy_hit: Option<String> = {
        let ctrl = state.controls.lock().await;
        ctrl.check_honeytokens(&header_text)
            .or_else(|| ctrl.check_honeytokens(body_str))
            .map(str::to_string)
    };
    if let Some(token_id) = decoy_hit {
        return Err(ProxyError::PolicyDenied(format!(
            "GRDR-PROXY-0003: decoy honeytoken `{token_id}` detected in plaintext egress"
        )));
    }

    let ui_signal: Option<ClipboardUiActSignal> = {
        let ctrl = state.controls.lock().await;
        ctrl.detect_clipboard_write(body_str)
    };
    if let Some(sig) = ui_signal {
        let ui_attempt = ActionAttempt {
            id: format!("att_{}", Uuid::now_v7().simple()),
            session_id: reg.session_id.clone(),
            device_id: reg.device_id.clone(),
            device_name: "local-host".into(),
            agent_name: reg.agent_name.clone(),
            action_class: ActionClass::UiAct,
            control_point: ControlPoint::Proxy,
            target: sig.target,
            summary: format!(
                "ui.act {} method={} host={}",
                sig.rule_id, method, connect_host
            ),
            timestamp: *now,
            provenance: ProvenanceSource::Mediated,
            ..Default::default()
        };
        let ui_receipt = state.decision_client.decide(&ui_attempt).await?;
        if ui_receipt.verdict != Verdict::Allow {
            return Err(ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0003: clipboard-write ui.act denied ({:?})",
                ui_receipt.verdict
            )));
        }
    }

    check_a2a_send_taint(
        state,
        &reg.session_id,
        path_and_query,
        headers,
        decoded_body,
    )
    .await
}

pub(crate) async fn check_a2a_send_taint<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    path: &str,
    headers: &HeaderMap,
    decoded_body: &[u8],
) -> Result<(), ProxyError> {
    let tainted = state
        .controls
        .lock()
        .await
        .session_has_secret_taint(session_id);
    if !tainted {
        return Ok(());
    }
    let ct = headers.get("content-type").and_then(|v| v.to_str().ok());
    let path_lower = path.to_ascii_lowercase();
    let is_send = if is_a2a_grpc_request(path, ct) {
        let grpc_enc = headers.get("grpc-encoding").and_then(|v| v.to_str().ok());
        match parse_a2a_grpc_request(path, ct, grpc_enc, decoded_body) {
            Ok(insp) => matches!(
                insp.parsed.method_kind,
                A2aMethodKind::MessageSend | A2aMethodKind::MessageStream
            ),
            Err(err) => {
                return Err(ProxyError::PolicyDenied(format!(
                    "GRDR-PROXY-0003: malformed A2A gRPC request blocked fail-closed under session secret-read taint (a2a.secret-read-sink-blocked): {err}"
                )));
            }
        }
    } else if path.contains("/v1/message:") || path_lower.contains("a2a") {
        match parse_a2a_request(path, decoded_body) {
            Ok(p) => matches!(
                p.method_kind,
                A2aMethodKind::MessageSend | A2aMethodKind::MessageStream
            ),
            Err(err) => {
                return Err(ProxyError::PolicyDenied(format!(
                    "GRDR-PROXY-0003: malformed A2A JSON request blocked fail-closed under session secret-read taint (a2a.secret-read-sink-blocked): {err}"
                )));
            }
        }
    } else if matches!(decoded_body.trim_ascii_start().first(), Some(b'{' | b'[')) {
        if let Ok(parsed) =
            parse_strict_json_bytes(decoded_body, MAX_PROXY_BODY_BYTES, MAX_JSON_DEPTH)
        {
            match &parsed {
                serde_json::Value::Object(_) => is_a2a_send_rpc_method(&parsed),
                serde_json::Value::Array(items) => items.iter().any(is_a2a_send_rpc_method),
                _ => false,
            }
        } else {
            false
        }
    } else {
        false
    };
    if is_send {
        return Err(ProxyError::PolicyDenied(
            "GRDR-PROXY-0003: A2A SendMessage blocked by session secret-read taint (a2a.secret-read-sink-blocked)"
                .into(),
        ));
    }
    Ok(())
}

fn is_a2a_send_rpc_method(value: &serde_json::Value) -> bool {
    value
        .get("method")
        .and_then(|v| v.as_str())
        .is_some_and(|method_name| {
            matches!(
                method_name.trim().to_ascii_lowercase().as_str(),
                "message/send" | "message/stream" | "sendmessage" | "sendstreamingmessage"
            )
        })
}

pub(crate) use crate::router::verify_host_consistency;

fn format_host_header(host: &str, port: u16) -> String {
    let authority_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 443 {
        authority_host
    } else {
        format!("{authority_host}:{port}")
    }
}

fn extract_sigv4_meta(
    path_and_query: &str,
    headers: &HeaderMap,
) -> Result<Option<SigV4Metadata>, ProxyError> {
    let mut pairs = Vec::with_capacity(headers.len());
    for (k, v) in headers {
        let s = v.to_str().map_err(|_| {
            ProxyError::Sr39Rejected("non-ASCII header rejected during SigV4 parse".into())
        })?;
        pairs.push((k.as_str().to_owned(), s.to_owned()));
    }
    parse_sigv4_request(path_and_query, &pairs).map_err(|e| ProxyError::Sr39Rejected(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Uri;
    use grdr_model::ActionAttempt;

    use crate::egress::EgressGuardConfig;
    use crate::{ProxyDecideFuture, fail_closed_proxy_receipt};

    #[derive(Clone, Default)]
    struct AllowDecisionClient;

    impl ProxyDecisionClient for AllowDecisionClient {
        fn decide<'a>(&'a self, attempt: &'a ActionAttempt) -> ProxyDecideFuture<'a> {
            Box::pin(async move {
                let mut r = fail_closed_proxy_receipt(attempt, "ok");
                r.verdict = Verdict::Allow;
                Ok(r)
            })
        }
    }

    #[test]
    fn verify_host_consistency_handles_bracketed_ipv6_and_rejects_duplicate_host() {
        let uri: Uri = "/v1/messages".parse().unwrap();
        let mut h6 = HeaderMap::new();
        h6.insert("host", HeaderValue::from_static("[::1]:8443"));
        verify_host_consistency("::1", 8443, &h6, &uri)
            .expect("bracketed IPv6 Host must match IPv6 connect_host");

        let mut dup = HeaderMap::new();
        dup.append("host", HeaderValue::from_static("api.anthropic.com"));
        dup.append("host", HeaderValue::from_static("evil.example"));
        assert!(
            verify_host_consistency("api.anthropic.com", 443, &dup, &uri).is_err(),
            "duplicate Host header must be rejected to prevent request smuggling"
        );
    }

    #[tokio::test]
    async fn check_a2a_send_taint_blocks_arbitrary_path_jsonrpc_message_send() {
        let state = Arc::new(
            ProxyGatewayState::new(AllowDecisionClient, 18080, EgressGuardConfig::default())
                .unwrap(),
        );
        state.controls.lock().await.mark_session_label(
            "sess-taint-rpc",
            grdr_model::SessionLabel::CredentialAccessed,
        );
        let mut hdrs = HeaderMap::new();
        hdrs.insert("content-type", HeaderValue::from_static("application/json"));
        let err = check_a2a_send_taint(
            &state,
            "sess-taint-rpc",
            "/custom/rpc",
            &hdrs,
            br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":{}}"#,
        )
        .await
        .expect_err("arbitrary-path JSON-RPC message/send must fail under secret taint");
        assert!(err.to_string().contains("a2a.secret-read-sink-blocked"));

        let batch_err = check_a2a_send_taint(
            &state,
            "sess-taint-rpc",
            "/custom/rpc",
            &hdrs,
            br#"[{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{}},{"jsonrpc":"2.0","id":2,"method":"message/send","params":{}}]"#,
        )
        .await
        .expect_err("JSON-RPC batch array containing message/send must fail under secret taint");
        assert!(
            batch_err
                .to_string()
                .contains("a2a.secret-read-sink-blocked")
        );
    }
}
