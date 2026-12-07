// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Request-side security inspection for `grdr-proxy`: bounded streaming deterministic
//! secret scanning, RFC 6455 Realtime WebSocket inner JSON inspection, and A2A
//! `push_webhook_url` egress host validation (`D-16`, `P8`).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

use axum::http::HeaderMap;
use grdr_core::analyze::Resolution;
use grdr_core::analyze::content::{FindingDetectorKind, try_scan_deterministic_content};
use grdr_core::analyze::net::{HostClass, HostClassifierConfig, classify_url_or_host};
use grdr_core::analyze::types::AnalyzeLimits;
use grdr_llm_proto::a2a::{A2aMethodKind, parse_a2a_request};
use grdr_llm_proto::a2a_grpc::{is_a2a_grpc_request, parse_a2a_grpc_request};
use grdr_llm_proto::realtime::{WsOpcode, parse_realtime_frame_json, parse_ws_frames};
use grdr_llm_proto::schema::{
    GENERIC_PROVIDER_ID, ProviderProtocolKind, ProviderSchemaRegistry, ProviderSchemaSpec,
};
use grdr_llm_proto::strict_json::{MAX_JSON_DEPTH, MAX_LLM_REQUEST_BYTES, parse_strict_json_bytes};
use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource, Verdict};
use grdr_os_clock::{Clock, SystemClock};
use grdr_strings::sanitize_untrusted_text;
use url::Url;
use uuid::Uuid;

use crate::egress::{LoopbackUpstreamPolicy, validate_ip};
use crate::router::{MAX_PROXY_BODY_BYTES, ProxyGatewayState};
use crate::{ProxyDecisionClient, ProxyError};

pub(crate) const ATTR_A2A_PUSH_WEBHOOK_URL: &str = "a2a.push_webhook_url";
const CHUNK_OVERLAP_CAP_BYTES: usize = 512;

#[derive(Debug, Clone, Default)]
pub(crate) struct SecretScanSummary {
    pub(crate) detected: bool,
    pub(crate) rule_label: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct RealtimeWsSummary {
    pub(crate) frame_count: usize,
    pub(crate) event_types: Vec<String>,
    pub(crate) tools: BTreeSet<String>,
    pub(crate) decoded_json_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsFragmentKind {
    Text,
    Binary,
}

/// Scans an HTTP or decoded request body in bounded overlapping slices using
/// `try_scan_deterministic_content`, detecting secrets without retaining raw secret bytes.
pub(crate) fn scan_body_streaming_for_secrets(
    body: &[u8],
) -> Result<SecretScanSummary, ProxyError> {
    if body.is_empty() {
        return Ok(SecretScanSummary::default());
    }
    let capped_len = body.len().min(MAX_LLM_REQUEST_BYTES);
    let max_scan = AnalyzeLimits::from_schema()
        .content_max_scan_bytes
        .max(1024);
    let overlap = CHUNK_OVERLAP_CAP_BYTES.min(max_scan / 2);
    let mut offset = 0usize;

    while offset < capped_len {
        let end = offset.saturating_add(max_scan).min(capped_len);
        let slice = body.get(offset..end).unwrap_or(&[]);
        let report = try_scan_deterministic_content(slice).map_err(|err| {
            ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0006: deterministic content catalog unavailable: {err}"
            ))
        })?;
        if let Some(found) = report
            .matches
            .into_iter()
            .find(|m| m.detector_kind == FindingDetectorKind::Secret)
        {
            return Ok(SecretScanSummary {
                detected: true,
                rule_label: Some(found.label),
            });
        }
        if end == capped_len {
            break;
        }
        let step = max_scan.saturating_sub(overlap).max(1);
        offset = offset.saturating_add(step);
    }

    Ok(SecretScanSummary::default())
}

/// Inspects every RFC 6455 frame inside a Realtime WebSocket request payload, reassembling
/// fragmented messages cleanly and enforcing strict JSON parsing on every inner payload.
pub(crate) fn inspect_realtime_ws_frames(body: &[u8]) -> Result<RealtimeWsSummary, ProxyError> {
    let (ws_frames, consumed) = parse_ws_frames(body, MAX_LLM_REQUEST_BYTES)
        .map_err(|e| ProxyError::Sr39Rejected(format!("invalid realtime WS frame: {e}")))?;
    if consumed != body.len() {
        return Err(ProxyError::Sr39Rejected(
            "trailing unframed bytes after realtime WebSocket frames".into(),
        ));
    }

    let mut summary = RealtimeWsSummary {
        frame_count: ws_frames.len(),
        ..Default::default()
    };
    let mut pending_kind: Option<WsFragmentKind> = None;
    let mut pending_buf = Vec::new();

    for frame in ws_frames {
        match frame.opcode {
            WsOpcode::Close | WsOpcode::Ping | WsOpcode::Pong => continue,
            WsOpcode::Text | WsOpcode::Binary => {
                if pending_kind.is_some() {
                    return Err(ProxyError::Sr39Rejected(
                        "interleaved WebSocket data frame while fragment open".into(),
                    ));
                }
                let kind = match frame.opcode {
                    WsOpcode::Text => WsFragmentKind::Text,
                    _ => WsFragmentKind::Binary,
                };
                if frame.fin {
                    inspect_ws_message_payload(kind, &frame.payload, &mut summary)?;
                } else {
                    if frame.payload.len() > MAX_LLM_REQUEST_BYTES {
                        return Err(ProxyError::Sr39Rejected(
                            "WebSocket fragmented payload exceeds bound".into(),
                        ));
                    }
                    pending_kind = Some(kind);
                    pending_buf.extend_from_slice(&frame.payload);
                }
            }
            WsOpcode::Continuation => {
                let Some(kind) = pending_kind else {
                    return Err(ProxyError::Sr39Rejected(
                        "unexpected WebSocket continuation frame".into(),
                    ));
                };
                let next_len = pending_buf
                    .len()
                    .checked_add(frame.payload.len())
                    .ok_or_else(|| ProxyError::Sr39Rejected("WS payload length overflow".into()))?;
                if next_len > MAX_LLM_REQUEST_BYTES {
                    return Err(ProxyError::Sr39Rejected(
                        "WebSocket fragmented payload exceeds bound".into(),
                    ));
                }
                pending_buf.extend_from_slice(&frame.payload);
                if frame.fin {
                    inspect_ws_message_payload(kind, &pending_buf, &mut summary)?;
                    pending_buf.clear();
                    pending_kind = None;
                }
            }
        }
    }

    if pending_kind.is_some() {
        return Err(ProxyError::Sr39Rejected(
            "unterminated fragmented WebSocket message".into(),
        ));
    }

    Ok(summary)
}

fn inspect_ws_message_payload(
    kind: WsFragmentKind,
    payload: &[u8],
    summary: &mut RealtimeWsSummary,
) -> Result<(), ProxyError> {
    let trimmed = payload.trim_ascii_start();
    let should_parse_json = match kind {
        WsFragmentKind::Text => {
            if std::str::from_utf8(payload).is_err() {
                return Err(ProxyError::Sr39Rejected(
                    "invalid UTF-8 in realtime WebSocket text frame".into(),
                ));
            }
            !trimmed.is_empty()
        }
        WsFragmentKind::Binary => trimmed.starts_with(b"{") || trimmed.starts_with(b"["),
    };
    if !should_parse_json {
        return Ok(());
    }
    let meta = parse_realtime_frame_json(payload)
        .map_err(|e| ProxyError::Sr39Rejected(format!("invalid realtime WS JSON: {e}")))?;
    if !meta.event_type.is_empty() {
        summary.event_types.push(meta.event_type);
    }
    for tool in meta.tools {
        if !tool.trim().is_empty() {
            summary.tools.insert(tool);
        }
    }
    let remaining = MAX_LLM_REQUEST_BYTES.saturating_sub(summary.decoded_json_bytes.len());
    if !payload.is_empty() && remaining > 1 {
        if !summary.decoded_json_bytes.is_empty() {
            summary.decoded_json_bytes.push(b'\n');
        }
        let copy_len = payload.len().min(remaining.saturating_sub(1));
        if let Some(slice) = payload.get(..copy_len) {
            summary.decoded_json_bytes.extend_from_slice(slice);
        }
    }
    Ok(())
}

/// Performs synchronous structural and static SSRF/domain vetting on an A2A
/// `push_webhook_url`.
pub(crate) fn vet_a2a_push_webhook_url_static(
    raw_url: &str,
    loopback_policy: LoopbackUpstreamPolicy,
) -> Result<(Url, String, u16), ProxyError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(ProxyError::SsrfDenied(
            "GRDR-PROXY-0002: empty or control-character A2A push_webhook_url rejected".into(),
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        ProxyError::SsrfDenied(format!(
            "GRDR-PROXY-0002: invalid A2A push_webhook_url `{trimmed}`: {e}"
        ))
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ProxyError::SsrfDenied(
            "GRDR-PROXY-0002: A2A push_webhook_url must not contain credentials".into(),
        ));
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(ProxyError::SsrfDenied(format!(
            "GRDR-PROXY-0002: unsupported A2A push_webhook_url scheme `{scheme}`"
        )));
    }
    let host = parsed
        .host_str()
        .map(|h| {
            h.trim_matches(['[', ']'])
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|h| !h.is_empty())
        .ok_or_else(|| ProxyError::SsrfDenied("A2A push_webhook_url missing host".into()))?;
    let port = parsed
        .port_or_known_default()
        .filter(|&p| p != 0)
        .ok_or_else(|| ProxyError::SsrfDenied("A2A push_webhook_url missing port".into()))?;

    let egress_cfg = crate::egress::EgressGuardConfig { loopback_policy };
    if let Ok(ip) = host.parse::<IpAddr>() {
        validate_ip(ip, &egress_cfg)?;
    }
    if (host == "localhost" || host.ends_with(".localhost"))
        && loopback_policy != LoopbackUpstreamPolicy::AllowExplicitLoopbackUpstreams
    {
        return Err(ProxyError::SsrfDenied(format!(
            "GRDR-PROXY-0002: A2A push_webhook_url loopback host `{host}` denied"
        )));
    }
    if host == "metadata.google.internal" || host.ends_with(".internal") || host.ends_with(".local")
    {
        return Err(ProxyError::PolicyDenied(format!(
            "GRDR-PROXY-0003: A2A push_webhook_url internal/metadata host `{host}` denied"
        )));
    }
    if let Resolution::Resolved(norm) =
        classify_url_or_host(parsed.as_str(), &HostClassifierConfig::default())
        && norm.classes.iter().any(|c| {
            matches!(
                c,
                HostClass::CloudMetadata | HostClass::PasteCapture | HostClass::TunnelService
            )
        })
    {
        return Err(ProxyError::PolicyDenied(format!(
            "GRDR-PROXY-0003: A2A push_webhook_url high-risk host `{host}` denied by egress policy"
        )));
    }

    Ok((parsed, host, port))
}

/// Validates an A2A `push_webhook_url` against static SSRF/host rules, live DNS resolution
/// checks (when resolvable), and the daemon egress policy engine.
pub(crate) async fn enforce_a2a_push_webhook_if_present<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    agent_name: &str,
    attempt: &mut ActionAttempt,
) -> Result<(), ProxyError> {
    let Some(webhook_url) = attempt.attributes.remove(ATTR_A2A_PUSH_WEBHOOK_URL) else {
        return Ok(());
    };
    let (parsed, host, port) =
        vet_a2a_push_webhook_url_static(&webhook_url, state.egress_config.loopback_policy)?;

    if let Ok(addrs) = tokio::net::lookup_host((host.as_str(), port)).await {
        for addr in addrs {
            validate_ip(addr.ip(), &state.egress_config)?;
        }
    }

    let now = SystemClock::new()
        .now_wall()
        .map_err(|e| ProxyError::Transport(format!("wall clock unavailable: {e}")))?;
    let webhook_attempt = ActionAttempt {
        id: format!("att_{}", Uuid::now_v7().simple()),
        session_id: session_id.to_owned(),
        device_id: "dev-local".into(),
        device_name: "local-host".into(),
        agent_name: agent_name.to_owned(),
        action_class: ActionClass::NetRequest,
        control_point: ControlPoint::Proxy,
        target: parsed.as_str().to_owned(),
        summary: sanitize_untrusted_text(&format!(
            "a2a push_webhook_url destination host={host} port={port}"
        )),
        timestamp: now,
        provenance: ProvenanceSource::Mediated,
        ..Default::default()
    };
    let receipt = state.decision_client.decide(&webhook_attempt).await?;
    if receipt.verdict != Verdict::Allow {
        return Err(ProxyError::PolicyDenied(format!(
            "GRDR-PROXY-0003: A2A push_webhook_url `{host}` denied by egress policy ({})",
            receipt.reason
        )));
    }
    Ok(())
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

pub(crate) fn canonical_spec_host(spec: &ProviderSchemaSpec, fallback_host: &str) -> String {
    let Some(pat) = spec.host_patterns.first() else {
        return fallback_host.to_owned();
    };
    if pat.starts_with('.') {
        format!("bedrock{pat}")
    } else if pat.starts_with('-') {
        format!("us{pat}")
    } else {
        pat.clone()
    }
}

pub(crate) fn resolve_route_spec<'a>(
    registry: &'a ProviderSchemaRegistry,
    provider: &str,
    matched_spec: Option<&'a ProviderSchemaSpec>,
) -> Option<&'a ProviderSchemaSpec> {
    let lower = provider.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return matched_spec;
    }
    for spec in registry.providers() {
        let id_lower = spec.id.to_ascii_lowercase();
        let label_lower = spec.display_label().to_ascii_lowercase();
        if lower == id_lower
            || lower == label_lower
            || spec.host_patterns.iter().any(|p| lower.contains(p))
            || lower.contains(&id_lower)
        {
            return Some(spec);
        }
    }
    if lower.contains("a2a") {
        return registry
            .providers()
            .iter()
            .find(|s| s.protocol_kind == ProviderProtocolKind::A2a);
    }
    if lower.contains("realtime") {
        return registry
            .providers()
            .iter()
            .find(|s| s.protocol_kind == ProviderProtocolKind::RealtimeWs);
    }
    let _ = GENERIC_PROVIDER_ID;
    matched_spec
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_test_ws_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let b0 = if fin { 0x80 | opcode } else { opcode };
        out.push(b0);
        let mask_bit = 0x80u8;
        if payload.len() < 126 {
            out.push(mask_bit | (payload.len() as u8));
        } else {
            out.push(mask_bit | 126u8);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        out.extend_from_slice(&mask);
        for (idx, &byte) in payload.iter().enumerate() {
            out.push(byte ^ mask.get(idx & 3).copied().unwrap_or(0));
        }
        out
    }

    #[test]
    fn streaming_secret_scan_detects_secrets_across_chunk_overlap_and_clean_payloads() {
        let clean = br#"{"model":"claude-3-7-sonnet","messages":[{"role":"user","content":"summarize README"}]}"#;
        let clean_res = scan_body_streaming_for_secrets(clean).unwrap();
        assert!(!clean_res.detected);

        let max_scan = AnalyzeLimits::from_schema()
            .content_max_scan_bytes
            .max(1024);
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let pad_len = max_scan.saturating_sub(6);
        let mut spanning = vec![b' '; pad_len];
        spanning.extend_from_slice(secret.as_bytes());
        spanning.extend_from_slice(b" trailing");
        let span_res = scan_body_streaming_for_secrets(&spanning).unwrap();
        assert!(span_res.detected);
    }

    #[test]
    fn realtime_ws_parser_extracts_fragmented_frames_and_rejects_malformed_json() {
        let json_bytes =
            br#"{"type":"session.update","session":{"tools":[{"name":"shell_exec"}]}}"#;
        let split_at = json_bytes.len() >> 1;
        let mut wire = encode_test_ws_frame(false, 0x01, json_bytes.get(..split_at).unwrap_or(&[]));
        wire.extend_from_slice(&encode_test_ws_frame(
            true,
            0x00,
            json_bytes.get(split_at..).unwrap_or(&[]),
        ));

        let parsed = inspect_realtime_ws_frames(&wire).unwrap();
        assert_eq!(parsed.frame_count, 2);
        assert_eq!(parsed.event_types, vec!["session.update".to_owned()]);
        assert!(parsed.tools.contains("shell_exec"));
        assert_eq!(parsed.decoded_json_bytes, json_bytes);

        let bad_wire = encode_test_ws_frame(true, 0x02, br#"{"dup":1,"dup":2}"#);
        assert!(inspect_realtime_ws_frames(&bad_wire).is_err());
    }

    #[test]
    fn a2a_push_webhook_static_validation_blocks_ssrf_internal_and_high_risk_hosts() {
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:9000/hook",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://secret.internal/hook",
            "https://pastebin.com/raw/abc",
            "ftp://webhooks.partner.example/a2a",
        ] {
            assert!(
                vet_a2a_push_webhook_url_static(bad, LoopbackUpstreamPolicy::DenyAll).is_err(),
                "{bad} must be rejected"
            );
        }
        assert!(
            vet_a2a_push_webhook_url_static(
                "https://webhooks.partner.example/a2a",
                LoopbackUpstreamPolicy::DenyAll
            )
            .is_ok()
        );
    }
}
