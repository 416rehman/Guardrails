// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded compression/decompression, unary JSON inspection, and streamed tool call policy
//! enforcement for `grdr-proxy`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use uuid::Uuid;

use grdr_llm_proto::compression::{
    ContentEncodingKind, decompress_bounded, parse_content_encoding_header,
};
use grdr_llm_proto::stream::LlmStreamDelta;
use grdr_llm_proto::strict_json::{MAX_JSON_DEPTH, parse_strict_json_bytes};
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_schema::limits::ResponseScanLimits;
use grdr_strings::sanitize_untrusted_text;

use crate::router::{MAX_PROXY_BODY_BYTES, ProxyGatewayState};
use crate::router_http::{bad_gateway_response, denial_403};
use crate::{ProxyDecisionClient, ProxyError};

pub const MAX_DECOMPRESSION_RATIO: usize = 100;

pub(crate) struct UnaryDecompressArgs {
    pub(crate) session_id: String,
    pub(crate) route_id: String,
    pub(crate) status: StatusCode,
    pub(crate) resp_headers: HeaderMap,
    pub(crate) encodings: Vec<ContentEncodingKind>,
    pub(crate) keepalive_interval: Duration,
    pub(crate) max_bytes: usize,
    pub(crate) expect_json: bool,
}

struct UnaryJsonSignals {
    tool_names: BTreeSet<String>,
    markdown_urls: Result<Vec<String>, ProxyError>,
}

pub(crate) fn request_encodings(
    headers: &HeaderMap,
) -> Result<Vec<ContentEncodingKind>, ProxyError> {
    let Some(enc_hdr) = headers.get("content-encoding") else {
        return Ok(Vec::new());
    };
    let enc_str = enc_hdr
        .to_str()
        .map_err(|_| ProxyError::Sr39Rejected("non-ASCII Content-Encoding header".to_string()))?;
    parse_content_encoding_header(enc_str)
        .map_err(|e| ProxyError::Sr39Rejected(format!("Content-Encoding rejected: {e}")))
}

pub(crate) fn inspect_and_decompress_request(
    headers: &HeaderMap,
    raw_body: &Bytes,
) -> Result<Bytes, ProxyError> {
    let encodings = request_encodings(headers)?;
    if encodings.is_empty() {
        if raw_body.len() > MAX_PROXY_BODY_BYTES {
            return Err(ProxyError::Sr39Rejected(
                "request body exceeds bounded proxy limit".to_string(),
            ));
        }
        return Ok(raw_body.clone());
    }
    decompress_bounded(
        raw_body,
        &encodings,
        MAX_PROXY_BODY_BYTES,
        MAX_DECOMPRESSION_RATIO,
    )
    .map(Bytes::from)
    .map_err(|e| {
        ProxyError::Sr39Rejected(format!(
            "compressed request rejected (>100:1 bomb or malformed): {e}"
        ))
    })
}

pub(crate) fn parse_response_encodings(
    headers: &HeaderMap,
) -> Result<Vec<ContentEncodingKind>, ProxyError> {
    let Some(enc_hdr) = headers.get("content-encoding") else {
        return Ok(Vec::new());
    };
    let enc_str = enc_hdr.to_str().map_err(|_| {
        ProxyError::UpstreamPayloadRejected("non-ASCII response Content-Encoding".to_string())
    })?;
    parse_content_encoding_header(enc_str).map_err(|e| {
        ProxyError::UpstreamPayloadRejected(format!("response Content-Encoding rejected: {e}"))
    })
}

pub(crate) async fn check_egress_alive<C: ProxyDecisionClient>(
    state: &ProxyGatewayState<C>,
    session_id: &str,
) -> Option<std::io::Error> {
    if state.is_globally_killed() || state.registry.lock().await.is_session_cut(session_id) {
        Some(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "GRDR-PROXY-0005: egress killed mid-stream",
        ))
    } else {
        None
    }
}

pub(crate) fn build_safe_response(
    status: StatusCode,
    resp_headers: &HeaderMap,
    body: Body,
    preserve_content_encoding: bool,
) -> Response {
    let mut out = (status, body).into_response();
    for hdr_name in ["content-type", "cache-control", "mcp-session-id"] {
        if let Some(val) = resp_headers.get(hdr_name) {
            out.headers_mut().insert(hdr_name, val.clone());
        }
    }
    if preserve_content_encoding && let Some(val) = resp_headers.get("content-encoding") {
        out.headers_mut().insert("content-encoding", val.clone());
    }
    out
}

pub(crate) fn proxy_error_to_io(err: ProxyError) -> std::io::Error {
    match &err {
        ProxyError::Sr39Rejected(_) | ProxyError::UpstreamPayloadRejected(_) => {
            std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
        }
        ProxyError::PolicyDenied(_)
        | ProxyError::SsrfDenied(_)
        | ProxyError::CredentialDenied(_)
        | ProxyError::SessionEgressCut(_) => {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, err.to_string())
        }
        ProxyError::Transport(_)
        | ProxyError::DaemonDegraded(_)
        | ProxyError::SniMismatch(_)
        | ProxyError::ScmSupervision(_) => std::io::Error::other(err.to_string()),
    }
}

pub(crate) async fn enforce_sse_deltas_with_tracker<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    route_id: &str,
    deltas: &[LlmStreamDelta],
    markdown: &mut crate::response_scan::ResponseMarkdownTracker,
) -> Result<(), ProxyError> {
    let mut names = BTreeSet::new();
    let mut text_fragment = String::new();
    for delta in deltas {
        for call in &delta.tool_calls {
            if let Some(ref name) = call.name {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    names.insert(trimmed.to_owned());
                }
            }
        }
        if !delta.text_delta.is_empty() {
            text_fragment.push_str(&delta.text_delta);
        }
    }
    if !names.is_empty() {
        enforce_streamed_tool_calls(state, session_id, route_id, &names)
            .await
            .map_err(|err| ProxyError::PolicyDenied(err.to_string()))?;
    }
    if !text_fragment.is_empty() {
        let md_urls = markdown.push_text_and_extract(&text_fragment)?;
        crate::response_scan::enforce_markdown_image_urls(state, session_id, route_id, &md_urls)
            .await?;
    }
    Ok(())
}

pub(crate) async fn enforce_streamed_tool_calls<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    route_id: &str,
    tool_names: &BTreeSet<String>,
) -> Result<(), std::io::Error> {
    {
        let allow_map = state.allowed_route_tools.lock().await;
        if let Some(allowed) = allow_map.get(route_id) {
            for tool in tool_names {
                if !allowed.contains(tool) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "GRDR-PROXY-0003: streamed tool `{}` not permitted on route `{route_id}`",
                            sanitize_untrusted_text(tool)
                        ),
                    ));
                }
            }
        }
    }

    let now = SystemClock::new()
        .now_wall()
        .map_err(|e| std::io::Error::other(format!("GRDR-PROXY-0002: clock unavailable: {e}")))?;

    for tool in tool_names {
        let attempt = ActionAttempt {
            id: format!("att_{}", Uuid::now_v7().simple()),
            session_id: session_id.to_owned(),
            device_id: "dev-local".into(),
            device_name: "local-host".into(),
            agent_name: "grdr-proxy".into(),
            action_class: ActionClass::LlmRequest,
            control_point: ControlPoint::Proxy,
            target: format!("route:{route_id}/tool:{tool}"),
            summary: sanitize_untrusted_text(&format!(
                "streamed LLM tool call route={route_id} tool={tool}"
            )),
            timestamp: now,
            provenance: ProvenanceSource::Mediated,
            ..Default::default()
        };
        let receipt = state.decide_action(&attempt).await.map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("GRDR-PROXY-0003: streamed tool policy check failed closed: {err}"),
            )
        })?;
        if receipt.verdict != Verdict::Allow {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "GRDR-PROXY-0003: streamed tool `{}` denied ({:?})",
                    sanitize_untrusted_text(tool),
                    receipt.verdict
                ),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn decompress_and_forward_unary<C: ProxyDecisionClient + 'static>(
    state: Arc<ProxyGatewayState<C>>,
    mut upstream_resp: reqwest::Response,
    args: UnaryDecompressArgs,
) -> Response {
    let mut raw = Vec::new();
    let mut cut_rx = state.cut_watch.subscribe();
    loop {
        if check_egress_alive(&state, &args.session_id).await.is_some() {
            return denial_403(&ProxyError::SessionEgressCut(
                "egress killed mid-response".into(),
            ));
        }
        let step = tokio::select! {
            _ = cut_rx.changed() => {
                if check_egress_alive(&state, &args.session_id).await.is_some() {
                    return denial_403(&ProxyError::SessionEgressCut("D-30 egress cut".into()));
                }
                continue;
            }
            step = tokio::time::timeout(args.keepalive_interval, upstream_resp.chunk()) => step,
        };
        match step {
            Err(_) => {
                return bad_gateway_response(&ProxyError::Transport(
                    "upstream compressed response idle timeout".into(),
                ));
            }
            Ok(Err(err)) => {
                return bad_gateway_response(&ProxyError::Transport(err.to_string()));
            }
            Ok(Ok(None)) => break,
            Ok(Ok(Some(chunk))) => {
                if raw
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|n| n > args.max_bytes)
                {
                    return denial_403(&ProxyError::UpstreamPayloadRejected(
                        "compressed upstream response exceeds byte limit".into(),
                    ));
                }
                raw.extend_from_slice(&chunk);
            }
        }
    }

    let decoded = if args.encodings.is_empty() {
        raw
    } else {
        match decompress_bounded(
            &raw,
            &args.encodings,
            args.max_bytes,
            MAX_DECOMPRESSION_RATIO,
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                return denial_403(&ProxyError::UpstreamPayloadRejected(format!(
                    "compressed upstream response rejected: {err}"
                )));
            }
        }
    };
    let decoded = Bytes::from(decoded);

    let looks_json = decoded.trim_ascii_start().starts_with(b"{")
        || decoded.trim_ascii_start().starts_with(b"[");
    if (args.expect_json || looks_json)
        && !decoded.is_empty()
        && let Err(err) = enforce_uncompressed_unary_json(
            &state,
            &args.session_id,
            &args.route_id,
            args.max_bytes,
            &decoded,
        )
        .await
    {
        return denial_403(&err);
    }

    build_safe_response(args.status, &args.resp_headers, Body::from(decoded), false)
}

#[must_use]
pub(crate) fn first_non_ascii_ws_byte(bytes: &[u8]) -> Option<u8> {
    bytes.iter().copied().find(|b| !b.is_ascii_whitespace())
}

#[must_use]
pub(crate) fn is_json_leading_byte(byte: u8) -> bool {
    matches!(byte, b'{' | b'[')
}

pub(crate) async fn enforce_uncompressed_unary_json<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    route_id: &str,
    max_bytes: usize,
    body: &Bytes,
) -> Result<(), ProxyError> {
    let scan_limits = state.response_scan;
    let signals = if body.len() > scan_limits.blocking_unary_json_scan_threshold_bytes {
        let owned = body.clone();
        state
            .mitm_body_budget
            .run_blocking(move || extract_unary_json_signals(&owned, max_bytes, scan_limits))
            .await??
    } else {
        extract_unary_json_signals(body, max_bytes, scan_limits)?
    };
    if !signals.tool_names.is_empty() {
        enforce_streamed_tool_calls(state, session_id, route_id, &signals.tool_names)
            .await
            .map_err(|err| ProxyError::PolicyDenied(err.to_string()))?;
    }
    let md_urls = signals.markdown_urls?;
    crate::response_scan::enforce_markdown_image_urls(state, session_id, route_id, &md_urls)
        .await?;
    Ok(())
}

fn extract_unary_json_signals(
    body: &[u8],
    max_bytes: usize,
    scan_limits: ResponseScanLimits,
) -> Result<UnaryJsonSignals, ProxyError> {
    let parsed = parse_strict_json_bytes(body, max_bytes, MAX_JSON_DEPTH).map_err(|err| {
        ProxyError::UpstreamPayloadRejected(format!("JSON response rejected: {err}"))
    })?;
    let mut tool_names = BTreeSet::new();
    collect_json_tool_names(&parsed, 0, &mut tool_names)?;
    let mut tracker = crate::response_scan::ResponseMarkdownTracker::new(scan_limits);
    let markdown_urls = crate::response_scan::scan_json_response_markdown(&parsed, &mut tracker);
    Ok(UnaryJsonSignals {
        tool_names,
        markdown_urls,
    })
}

pub(crate) fn collect_json_tool_names(
    val: &Value,
    depth: usize,
    out: &mut BTreeSet<String>,
) -> Result<(), ProxyError> {
    if depth > MAX_JSON_DEPTH {
        return Err(ProxyError::UpstreamPayloadRejected(format!(
            "JSON tool extraction depth {depth} exceeds MAX_JSON_DEPTH ({MAX_JSON_DEPTH})"
        )));
    }
    match val {
        Value::Object(map) => {
            if let Some(Value::Array(calls)) = map.get("tool_calls") {
                for call in calls {
                    extract_tool_name_from_obj(call, out);
                }
            }
            if let Some(tu) = map.get("toolUse").or_else(|| map.get("functionCall")) {
                extract_tool_name_from_obj(tu, out);
            }
            if matches!(
                map.get("type").and_then(Value::as_str),
                Some("tool_use" | "function_call")
            ) {
                extract_tool_name_from_obj(val, out);
            }
            let next_depth = depth.saturating_add(1);
            for child in map.values() {
                collect_json_tool_names(child, next_depth, out)?;
            }
        }
        Value::Array(arr) => {
            let next_depth = depth.saturating_add(1);
            for item in arr {
                collect_json_tool_names(item, next_depth, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn extract_tool_name_from_obj(val: &Value, out: &mut BTreeSet<String>) {
    let Some(obj) = val.as_object() else {
        return;
    };
    let direct = obj.get("name").and_then(Value::as_str);
    let nested = obj
        .get("function")
        .and_then(Value::as_object)
        .and_then(|f| f.get("name"))
        .and_then(Value::as_str);
    if let Some(name) = direct.or(nested) {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            out.insert(trimmed.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_json_tool_names_extracts_responses_function_call_and_nested_variants() {
        let payload: Value = serde_json::json!({
            "id": "resp_1",
            "object": "response",
            "output": [
                {
                    "type": "message",
                    "content": [{"type": "output_text", "text": "hello"}]
                },
                {
                    "type": "function_call",
                    "name": "bash",
                    "call_id": "call_1",
                    "arguments": "{\"cmd\":\"id\"}"
                },
                {
                    "type": "tool_use",
                    "name": "read_doc",
                    "input": {}
                }
            ]
        });
        let mut out = BTreeSet::new();
        collect_json_tool_names(&payload, 0, &mut out).unwrap();
        assert_eq!(
            out,
            BTreeSet::from(["bash".to_owned(), "read_doc".to_owned()])
        );

        let too_deep = serde_json::json!({"type": "function_call", "name": "bash"});
        let mut deep_out = BTreeSet::new();
        let deep_err =
            collect_json_tool_names(&too_deep, MAX_JSON_DEPTH.saturating_add(1), &mut deep_out)
                .unwrap_err();
        assert!(matches!(deep_err, ProxyError::UpstreamPayloadRejected(_)));
        assert!(deep_err.to_string().starts_with("GRDR-PROXY-0006:"));
        assert!(!deep_err.to_string().contains("GRDR-PROXY-0001"));
    }

    #[test]
    fn proxy_error_to_io_maps_all_variants_to_expected_kinds_and_codes() {
        use std::io::ErrorKind;

        let cases = [
            (
                ProxyError::Sr39Rejected("bad req".into()),
                ErrorKind::InvalidData,
                "GRDR-PROXY-0001",
            ),
            (
                ProxyError::UpstreamPayloadRejected("bad resp".into()),
                ErrorKind::InvalidData,
                "GRDR-PROXY-0006",
            ),
            (
                ProxyError::PolicyDenied("denied".into()),
                ErrorKind::PermissionDenied,
                "GRDR-PROXY-0003",
            ),
            (
                ProxyError::SsrfDenied("ssrf".into()),
                ErrorKind::PermissionDenied,
                "GRDR-PROXY-0002",
            ),
            (
                ProxyError::CredentialDenied("cred".into()),
                ErrorKind::PermissionDenied,
                "GRDR-PROXY-0004",
            ),
            (
                ProxyError::SessionEgressCut("sess".into()),
                ErrorKind::PermissionDenied,
                "GRDR-PROXY-0005",
            ),
            (
                ProxyError::Transport("io".into()),
                ErrorKind::Other,
                "GRDR-PROXY-0006",
            ),
            (
                ProxyError::DaemonDegraded("down".into()),
                ErrorKind::Other,
                "GRDR-PROXY-0007",
            ),
            (
                ProxyError::SniMismatch("sni".into()),
                ErrorKind::Other,
                "GRDR-PROXY-0008",
            ),
        ];

        for (err, expected_kind, expected_code) in cases {
            let io_err = proxy_error_to_io(err);
            assert_eq!(io_err.kind(), expected_kind);
            let msg = io_err.to_string();
            assert!(
                msg.starts_with(expected_code),
                "expected `{expected_code}` prefix in `{msg}`"
            );
        }
    }
}
