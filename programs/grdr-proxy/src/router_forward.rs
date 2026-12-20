// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! SR-39 explicit base-URL HTTP route forwarding (`/t/{token}/{route_id}`) enforcing
//! egress controls, honeytokens, SigV4 non-modification, phantom swaps, and pinned sockets.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use grdr_llm_proto::providers::{parse_sigv4_request, resolve_sigv4_verdict};
use grdr_model::eval::ObligationKind;
use grdr_model::{ActionClass, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_strings::sanitize_untrusted_text;

use crate::egress::resolve_and_vet_target;
use crate::mitm_policy::{
    ContentTaintCheck, run_content_and_taint_checks, verify_sigv4_immutability,
};
use crate::router::ProxyGatewayState;
use crate::router_http::{
    ProxyAttemptInput, bad_gateway_response, build_proxy_attempt_with_tenant, build_upstream_url,
    copy_safe_outbound_headers, denial_403,
};
use crate::sr39::{RouteUpstream, SessionRegistration};
use crate::streaming::{inspect_and_decompress_request_body, stream_upstream_response};
use crate::{ProxyDecisionClient, ProxyError};

pub(crate) struct PinnedForwardInput {
    pub(crate) reg: SessionRegistration,
    pub(crate) route: RouteUpstream,
    pub(crate) method: Method,
    pub(crate) target_url: String,
    pub(crate) inbound_headers: HeaderMap,
    pub(crate) outbound_body: Bytes,
    pub(crate) sigv4: Option<grdr_llm_proto::providers::SigV4Metadata>,
}

pub(crate) async fn handle_base_url_root<C: ProxyDecisionClient + 'static>(
    State(state): State<Arc<ProxyGatewayState<C>>>,
    Path((token, route_id)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_base_url(state, token, route_id, String::new(), method, headers, body).await
}

pub(crate) async fn handle_base_url_tail<C: ProxyDecisionClient + 'static>(
    State(state): State<Arc<ProxyGatewayState<C>>>,
    Path((token, route_id, tail)): Path<(String, String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_base_url(state, token, route_id, tail, method, headers, body).await
}

async fn handle_base_url<C: ProxyDecisionClient + 'static>(
    state: Arc<ProxyGatewayState<C>>,
    token: String,
    route_id: String,
    tail: String,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if state.is_globally_killed() {
        return denial_403(&ProxyError::SessionEgressCut("global-kill-switch".into()));
    }
    let inspected_body = match inspect_and_decompress_request_body(&headers, &body) {
        Ok(b) => b,
        Err(err) => return denial_403(&err),
    };

    let (reg, route) = match state.registry.lock().await.resolve_sr39_route(
        &headers,
        state.listener_port,
        &token,
        &route_id,
        !inspected_body.is_empty(),
    ) {
        Ok(found) => found,
        Err(err) => return denial_403(&err),
    };

    {
        let ctrl = state.controls.lock().await;
        if let Some(reason) = ctrl.is_session_blocked_by_kill_or_reset(&reg.session_id) {
            return denial_403(&ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0005: egress blocked by {reason}"
            )));
        }
    }

    let now = match SystemClock::new().now_wall() {
        Ok(t) => t,
        Err(e) => return denial_403(&ProxyError::Transport(format!("clock unavailable: {e}"))),
    };
    let tail_path = if tail.is_empty() {
        "/".to_owned()
    } else {
        format!("/{tail}")
    };
    if let Err(err) = run_content_and_taint_checks(
        &state,
        ContentTaintCheck {
            reg: &reg,
            connect_host: &route.host,
            method: method.as_str(),
            path_and_query: &tail_path,
            headers: &headers,
            decoded_body: &inspected_body,
            now: &now,
        },
    )
    .await
    {
        return denial_403(&err);
    }

    let target_url = match build_upstream_url(&route.base_url, &tail) {
        Ok(url) => url,
        Err(err) => return denial_403(&err),
    };
    let trusted_a2a = state.trusted_a2a_keys.lock().await.clone();
    let mut attempt = match build_proxy_attempt_with_tenant(
        ProxyAttemptInput {
            session_id: &reg.session_id,
            agent_name: &reg.agent_name,
            provider: &route.provider,
            route_host: &route.host,
            target_url: &target_url,
            headers: &headers,
            body: &inspected_body,
            trusted_a2a_keys: &trusted_a2a,
        },
        Some(&route.tenant_headers),
    ) {
        Ok(a) => a,
        Err(err) => return denial_403(&err),
    };

    if let Err(err) = crate::request_inspect::enforce_a2a_push_webhook_if_present(
        &state,
        &reg.session_id,
        &reg.agent_name,
        &mut attempt,
    )
    .await
    {
        return denial_403(&err);
    }

    if state
        .controls
        .lock()
        .await
        .is_production_target(&route.host)
        && matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
    {
        attempt.action_class = ActionClass::DataFlow;
        attempt.summary = format!("production-target {} {}", method, attempt.summary);
    }

    let mut sigv4_pairs = Vec::with_capacity(headers.len());
    for (k, v) in &headers {
        let Ok(vs) = v.to_str() else {
            return denial_403(&ProxyError::Sr39Rejected(
                "non-ASCII header rejected during SigV4 parse".into(),
            ));
        };
        sigv4_pairs.push((k.as_str().to_owned(), vs.to_owned()));
    }
    let sigv4 = match parse_sigv4_request(&tail_path, &sigv4_pairs) {
        Ok(s) => s,
        Err(err) => return denial_403(&ProxyError::Sr39Rejected(err.to_string())),
    };

    let receipt = match state.decide_action(&attempt).await {
        Ok(r) => r,
        Err(err) => return denial_403(&err),
    };
    let (mut final_verdict, sig_override) = resolve_sigv4_verdict(sigv4.as_ref(), receipt.verdict);
    let mut denial_reason = receipt.reason.clone();
    if let Some(rule) = sig_override {
        return denial_403(&ProxyError::PolicyDenied(format!(
            "GRDR-PROXY-0003: SigV4 non-modification rule enforced ({rule})"
        )));
    }
    if final_verdict == Verdict::Allow
        && (receipt.rule_id.as_deref() == Some("obligation.snapshot")
            || receipt.reason.contains("obligation:snapshot"))
        && let Err((rule_code, detail)) =
            state.controls.lock().await.enforce_cow_snapshot_obligation(
                &[ObligationKind::Snapshot],
                Verdict::Allow,
                &reg.session_id,
                &[],
            )
    {
        final_verdict = Verdict::Deny;
        denial_reason = format!("{rule_code}: {detail}");
    }
    if final_verdict != Verdict::Allow {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({
                "error": sanitize_untrusted_text(&denial_reason),
                "code": "GRDR-PROXY-0003",
                "receipt_id": receipt.receipt_id,
                "verdict": format!("{final_verdict:?}"),
            })),
        )
            .into_response();
    }

    execute_pinned_route_request(
        state,
        PinnedForwardInput {
            reg,
            route,
            method,
            target_url,
            inbound_headers: headers,
            outbound_body: inspected_body,
            sigv4,
        },
    )
    .await
}

pub(crate) async fn execute_pinned_route_request<C: ProxyDecisionClient + 'static>(
    state: Arc<ProxyGatewayState<C>>,
    input: PinnedForwardInput,
) -> Response {
    let PinnedForwardInput {
        reg,
        route,
        method,
        target_url,
        inbound_headers,
        outbound_body,
        sigv4,
    } = input;
    let vetted = match resolve_and_vet_target(&route.host, route.port, &state.egress_config).await {
        Ok(v) => v,
        Err(err) => return denial_403(&err),
    };
    let Some(&pinned_addr) = vetted.pinned_addrs.first() else {
        return denial_403(&ProxyError::SsrfDenied(
            "SSRF guard produced empty pinned address list".into(),
        ));
    };

    let mut outbound_headers = copy_safe_outbound_headers(&inbound_headers);
    outbound_headers.insert(
        HeaderName::from_static("accept-encoding"),
        HeaderValue::from_static("identity"),
    );
    if let Err(err) = route.tenant_headers.apply_overwrite(&mut outbound_headers) {
        return denial_403(&err);
    }

    let mut swapped_cred = false;
    if let Some(cred_id) = route.credential_id.as_deref() {
        let now = match SystemClock::new().now_wall() {
            Ok(t) => t,
            Err(e) => return denial_403(&ProxyError::Transport(format!("clock unavailable: {e}"))),
        };
        let mut creds = state.credentials.lock().await;
        if let Err(err) = creds.inject_for_route(
            &reg,
            cred_id,
            &vetted.host,
            &inbound_headers,
            &mut outbound_headers,
            now,
        ) {
            drop(creds);
            if err.to_string().to_ascii_lowercase().contains("phantom") {
                state.controls.lock().await.record_phantom_misuse(
                    &reg.session_id,
                    &vetted.host,
                    "explicit_route",
                );
            }
            return denial_403(&err);
        }
        swapped_cred = true;
    } else if let Some(misuse) =
        state
            .credentials
            .lock()
            .await
            .detect_phantom_misuse(&reg, &vetted.host, &inbound_headers)
    {
        state.controls.lock().await.record_phantom_misuse(
            &reg.session_id,
            &vetted.host,
            "explicit_route",
        );
        return denial_403(&ProxyError::CredentialDenied(misuse));
    }

    if (!outbound_body.is_empty() || inbound_headers.contains_key("content-length"))
        && let Ok(cl_hv) = HeaderValue::from_str(&outbound_body.len().to_string())
    {
        outbound_headers.insert(HeaderName::from_static("content-length"), cl_hv);
    }

    let clean_session = sanitize_untrusted_text(&reg.session_id);
    if let Ok(session_val) = HeaderValue::from_str(&clean_session) {
        outbound_headers.insert(HeaderName::from_static("grdr-session"), session_val);
    }

    let mut signed_added = false;
    if let Some(signer) = state.web_bot_signer.lock().await.as_ref() {
        if let Err(err) = signer.sign_outbound_request(
            method.as_str(),
            &target_url,
            &outbound_body,
            &mut outbound_headers,
        ) {
            return denial_403(&err);
        }
        signed_added = true;
    }

    if let Err(err) = verify_sigv4_immutability(
        sigv4.as_ref(),
        &inbound_headers,
        &outbound_headers,
        Some(&route.tenant_headers),
        swapped_cred,
        signed_added,
    ) {
        return denial_403(&err);
    }

    let (pinned_client, expected_peer) = match state
        .build_pinned_route_client(&vetted.host, pinned_addr)
        .await
    {
        Ok(pair) => pair,
        Err(err) => return denial_403(&err),
    };

    let req_builder = pinned_client
        .request(method, target_url)
        .headers(outbound_headers)
        .body(outbound_body);

    match req_builder.send().await {
        Ok(upstream_resp) => {
            if upstream_resp.remote_addr() != Some(expected_peer) {
                return denial_403(&ProxyError::SsrfDenied(
                    "upstream remote_addr did not match pinned SSRF socket".into(),
                ));
            }
            stream_upstream_response(
                state,
                reg.session_id,
                route.route_id,
                &route.provider,
                upstream_resp,
            )
            .await
        }
        Err(err) => bad_gateway_response(&ProxyError::Transport(err.to_string())),
    }
}
