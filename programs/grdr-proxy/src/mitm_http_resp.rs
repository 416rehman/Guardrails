// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! HTTP/1.1 MITM response framing, SSE keepalive/delta enforcement, AWS EventStream inspection,
//! and unary JSON decompression + tool_calls enforcement (`B4`).

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming};
use tokio::sync::mpsc;
use tokio::time::timeout;

use grdr_llm_proto::bedrock_stream::decode_aws_eventstream_frames;
use grdr_llm_proto::compression::{ContentEncodingKind, decompress_bounded};
use grdr_llm_proto::stream::LlmStreamInspector;
use grdr_llm_proto::strict_json::{MAX_JSON_DEPTH, MAX_SSE_EVENT_BYTES, parse_strict_json_bytes};

use crate::h2_wire::is_this_session_cut;
use crate::mitm_http::{MitmBoxBody, mitm_denial_response, read_bounded_incoming};
use crate::router::{MAX_UPSTREAM_RESPONSE_BYTES, ProxyGatewayState};
use crate::streaming::{
    DEFAULT_SSE_KEEPALIVE_INTERVAL, MAX_SSE_FRAME_BUFFER_BYTES, find_sse_event_boundary,
};
use crate::streaming_policy::{
    MAX_DECOMPRESSION_RATIO, collect_json_tool_names, enforce_sse_deltas,
    enforce_streamed_tool_calls, enforce_uncompressed_unary_json, first_non_ascii_ws_byte,
    is_json_leading_byte,
};
use crate::{ProxyDecisionClient, ProxyError};

const MAX_AWS_BUFFER_BYTES: usize = 1_048_576;

pub(crate) struct MitmUnaryRespInput {
    pub(crate) session_id: String,
    pub(crate) route_id: String,
    pub(crate) status: StatusCode,
    pub(crate) resp_headers: HeaderMap,
    pub(crate) encodings: Vec<ContentEncodingKind>,
    pub(crate) incoming: Incoming,
}

pub(crate) enum MitmStreamFlavor {
    Plain,
    SniffPlain {
        ws_buf: Vec<u8>,
    },
    BufferedUnaryJson {
        body_buf: Vec<u8>,
    },
    Sse {
        inspector: Box<LlmStreamInspector>,
        raw_event_buf: Vec<u8>,
    },
    AwsEventStream {
        buf: Vec<u8>,
    },
}

pub(crate) async fn inspect_and_forward_unary_h1_response<C: ProxyDecisionClient + 'static>(
    state: Arc<ProxyGatewayState<C>>,
    input: MitmUnaryRespInput,
) -> Response<MitmBoxBody> {
    let MitmUnaryRespInput {
        session_id,
        route_id,
        status,
        mut resp_headers,
        encodings,
        incoming,
    } = input;
    let raw = match read_bounded_incoming(incoming, MAX_UPSTREAM_RESPONSE_BYTES).await {
        Ok(b) => b,
        Err(err) => return mitm_denial_response(&err),
    };
    let decoded = if encodings.is_empty() {
        raw
    } else {
        match decompress_bounded(
            &raw,
            &encodings,
            MAX_UPSTREAM_RESPONSE_BYTES,
            MAX_DECOMPRESSION_RATIO,
        ) {
            Ok(b) => b,
            Err(err) => {
                return mitm_denial_response(&ProxyError::Sr39Rejected(format!(
                    "compressed upstream MITM response rejected: {err}"
                )));
            }
        }
    };
    let ct_json = resp_headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains("json"));
    let looks_json = first_non_ascii_ws_byte(&decoded).is_some_and(is_json_leading_byte);
    if !decoded.is_empty()
        && (ct_json || looks_json)
        && let Err(err) = enforce_uncompressed_unary_json(
            &state,
            &session_id,
            &route_id,
            MAX_UPSTREAM_RESPONSE_BYTES,
            &decoded,
        )
        .await
    {
        return mitm_denial_response(&err);
    }
    resp_headers.remove("content-encoding");
    if let Ok(cl_hv) = HeaderValue::from_str(&decoded.len().to_string()) {
        resp_headers.insert(HeaderName::from_static("content-length"), cl_hv);
    }
    let body = http_body_util::Full::new(Bytes::from(decoded))
        .map_err(|never| -> ProxyError { match never {} })
        .boxed();
    build_h1_outbound_response(status, &resp_headers, body, true)
}

pub(crate) fn build_h1_outbound_response(
    status: StatusCode,
    resp_headers: &HeaderMap,
    body: MitmBoxBody,
    keep_content_length: bool,
) -> Response<MitmBoxBody> {
    let mut out = Response::new(body);
    *out.status_mut() = status;
    for (k, v) in resp_headers {
        let kl = k.as_str().to_ascii_lowercase();
        let skip = matches!(
            kl.as_str(),
            "transfer-encoding" | "connection" | "keep-alive"
        ) || (!keep_content_length && kl == "content-length");
        if !skip {
            out.headers_mut().append(k.clone(), v.clone());
        }
    }
    out
}

pub(crate) async fn pump_h1_response_frames<C: ProxyDecisionClient + 'static>(
    mut body: Incoming,
    mut flavor: MitmStreamFlavor,
    state: Arc<ProxyGatewayState<C>>,
    session_id: String,
    route_id: String,
    tx: mpsc::Sender<Result<Frame<Bytes>, ProxyError>>,
) {
    let mut cut_rx = state.cut_watch.subscribe();
    let mut sent = 0usize;
    loop {
        if is_this_session_cut(&state, &session_id).await {
            if tx
                .send(Err(ProxyError::SessionEgressCut(session_id)))
                .await
                .is_err()
            {
                tracing::debug!("downstream closed during egress cut abort");
            }
            break;
        }
        let next_step = tokio::select! {
            changed = cut_rx.changed() => {
                if changed.is_err() || is_this_session_cut(&state, &session_id).await {
                    if tx.send(Err(ProxyError::SessionEgressCut(session_id))).await.is_err() {
                        tracing::debug!("downstream closed during egress cut");
                    }
                    break;
                }
                continue;
            }
            step = timeout(DEFAULT_SSE_KEEPALIVE_INTERVAL, body.frame()) => match step {
                Ok(frame_res) => frame_res,
                Err(_) => {
                    if matches!(flavor, MitmStreamFlavor::Sse { .. }) {
                        let ping = Bytes::from_static(b": keepalive\n\n");
                        sent = sent.saturating_add(ping.len());
                        if sent > MAX_UPSTREAM_RESPONSE_BYTES {
                            if tx.send(Err(ProxyError::Sr39Rejected("stream keepalive exceeded max bytes".into()))).await.is_err() {
                                tracing::debug!("downstream closed on keepalive limit");
                            }
                            break;
                        }
                        if tx.send(Ok(Frame::data(ping))).await.is_err() {
                            break;
                        }
                        continue;
                    }
                    if tx
                        .send(Err(ProxyError::Transport(
                            "upstream MITM response idle timeout".into(),
                        )))
                        .await
                        .is_err()
                    {
                        tracing::debug!("downstream closed on idle timeout");
                    }
                    break;
                }
            }
        };
        let frame = match next_step {
            Some(Ok(frame)) => frame,
            Some(Err(err)) => {
                if tx
                    .send(Err(ProxyError::Transport(format!(
                        "upstream MITM frame read error: {err}"
                    ))))
                    .await
                    .is_err()
                {
                    tracing::debug!("downstream closed on upstream read error");
                }
                break;
            }
            None => {
                match finish_mitm_eof(&mut flavor, &state, &session_id, &route_id).await {
                    Ok(Some(tail_bytes)) => {
                        if tx.send(Ok(Frame::data(tail_bytes))).await.is_err() {
                            tracing::debug!("downstream closed on trailing SSE bytes");
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        if tx.send(Err(err)).await.is_err() {
                            tracing::debug!("downstream closed on EOF inspection denial");
                        }
                    }
                }
                break;
            }
        };
        if let Some(chunk) = frame.data_ref() {
            sent = sent.saturating_add(chunk.len());
            if sent > MAX_UPSTREAM_RESPONSE_BYTES {
                if tx
                    .send(Err(ProxyError::Sr39Rejected(
                        "MITM response stream exceeded byte limit".into(),
                    )))
                    .await
                    .is_err()
                {
                    tracing::debug!("downstream closed on byte limit");
                }
                break;
            }
            match inspect_and_collect_mitm_frames(
                &mut flavor,
                chunk,
                &state,
                &session_id,
                &route_id,
            )
            .await
            {
                Ok(out_frames) => {
                    for out in out_frames {
                        if tx.send(Ok(out)).await.is_err() {
                            return;
                        }
                    }
                }
                Err(err) => {
                    if tx.send(Err(err)).await.is_err() {
                        tracing::debug!("downstream closed on stream policy abort");
                    }
                    break;
                }
            }
        } else if tx.send(Ok(frame)).await.is_err() {
            break;
        }
    }
}

async fn finish_mitm_eof<C: ProxyDecisionClient + 'static>(
    flavor: &mut MitmStreamFlavor,
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    route_id: &str,
) -> Result<Option<Bytes>, ProxyError> {
    match flavor {
        MitmStreamFlavor::Sse {
            inspector,
            raw_event_buf,
        } => {
            if !raw_event_buf.is_empty() {
                let deltas = inspector
                    .push_sse_chunk(raw_event_buf)
                    .map_err(|e| ProxyError::Sr39Rejected(e.to_string()))?;
                enforce_sse_deltas(state, session_id, route_id, &deltas)
                    .await
                    .map_err(|e| ProxyError::PolicyDenied(e.to_string()))?;
            }
            if let Some(delta) = inspector
                .finish_sse()
                .map_err(|e| ProxyError::Sr39Rejected(e.to_string()))?
            {
                enforce_sse_deltas(state, session_id, route_id, &[delta])
                    .await
                    .map_err(|e| ProxyError::PolicyDenied(e.to_string()))?;
            }
            if raw_event_buf.is_empty() {
                Ok(None)
            } else {
                Ok(Some(Bytes::from(std::mem::take(raw_event_buf))))
            }
        }
        MitmStreamFlavor::AwsEventStream { buf } if !buf.is_empty() => {
            Err(ProxyError::Sr39Rejected(
                "GRDR-PROXY-0006: truncated AWS EventStream frame at EOF".into(),
            ))
        }
        MitmStreamFlavor::SniffPlain { ws_buf } => {
            if ws_buf.is_empty() {
                Ok(None)
            } else {
                Ok(Some(Bytes::from(std::mem::take(ws_buf))))
            }
        }
        MitmStreamFlavor::BufferedUnaryJson { body_buf } => {
            if body_buf.is_empty() {
                Ok(None)
            } else {
                enforce_uncompressed_unary_json(
                    state,
                    session_id,
                    route_id,
                    MAX_UPSTREAM_RESPONSE_BYTES,
                    body_buf,
                )
                .await?;
                Ok(Some(Bytes::from(std::mem::take(body_buf))))
            }
        }
        _ => Ok(None),
    }
}

async fn inspect_and_collect_mitm_frames<C: ProxyDecisionClient + 'static>(
    flavor: &mut MitmStreamFlavor,
    chunk: &Bytes,
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    route_id: &str,
) -> Result<Vec<Frame<Bytes>>, ProxyError> {
    match flavor {
        MitmStreamFlavor::Plain => Ok(vec![Frame::data(chunk.clone())]),
        MitmStreamFlavor::SniffPlain { ws_buf } => {
            ws_buf.extend_from_slice(chunk);
            let Some(first_byte) = first_non_ascii_ws_byte(ws_buf) else {
                return Ok(Vec::new());
            };
            let buf = std::mem::take(ws_buf);
            if is_json_leading_byte(first_byte) {
                *flavor = MitmStreamFlavor::BufferedUnaryJson { body_buf: buf };
                Ok(Vec::new())
            } else {
                *flavor = MitmStreamFlavor::Plain;
                Ok(vec![Frame::data(Bytes::from(buf))])
            }
        }
        MitmStreamFlavor::BufferedUnaryJson { body_buf } => {
            body_buf.extend_from_slice(chunk);
            Ok(Vec::new())
        }
        MitmStreamFlavor::Sse {
            inspector,
            raw_event_buf,
        } => {
            let next_len = raw_event_buf
                .len()
                .checked_add(chunk.len())
                .ok_or_else(|| ProxyError::Sr39Rejected("SSE buffer overflow".into()))?;
            if next_len > MAX_SSE_FRAME_BUFFER_BYTES {
                return Err(ProxyError::Sr39Rejected(
                    "GRDR-PROXY-0006: MITM SSE frame exceeded 2 MiB buffer bound".into(),
                ));
            }
            raw_event_buf.extend_from_slice(chunk);
            let mut ready = Vec::new();
            while let Some(end_idx) = find_sse_event_boundary(raw_event_buf) {
                let event_bytes: Vec<u8> = raw_event_buf.drain(..end_idx).collect();
                let deltas = if event_bytes.ends_with(b"\r") {
                    let mut normalized = Vec::with_capacity(event_bytes.len().saturating_add(1));
                    normalized.extend_from_slice(&event_bytes);
                    normalized.push(b'\n');
                    inspector.push_sse_chunk(&normalized)
                } else {
                    inspector.push_sse_chunk(&event_bytes)
                }
                .map_err(|e| ProxyError::Sr39Rejected(e.to_string()))?;
                if inspector.has_unflushed_state() {
                    return Err(ProxyError::Sr39Rejected(
                        "GRDR-PROXY-0006: MITM SSE inspector retained unflushed state".into(),
                    ));
                }
                enforce_sse_deltas(state, session_id, route_id, &deltas)
                    .await
                    .map_err(|e| ProxyError::PolicyDenied(e.to_string()))?;
                ready.push(Frame::data(Bytes::from(event_bytes)));
            }
            Ok(ready)
        }
        MitmStreamFlavor::AwsEventStream { buf } => {
            if buf
                .len()
                .checked_add(chunk.len())
                .is_none_or(|n| n > MAX_AWS_BUFFER_BYTES)
            {
                return Err(ProxyError::Sr39Rejected("EventStream overflow".into()));
            }
            buf.extend_from_slice(chunk);
            let (frames, consumed) = decode_aws_eventstream_frames(buf, MAX_AWS_BUFFER_BYTES)
                .map_err(|e| ProxyError::Sr39Rejected(e.to_string()))?;
            if consumed == 0 {
                return Ok(Vec::new());
            }
            let validated_bytes: Vec<u8> = buf.drain(..consumed).collect();
            let mut names = BTreeSet::new();
            for frame in frames {
                let trim = frame.payload.trim_ascii_start();
                let is_json = frame.content_type.contains("json")
                    || trim.starts_with(b"{")
                    || trim.starts_with(b"[");
                if is_json && !frame.payload.is_empty() {
                    let val = parse_strict_json_bytes(
                        &frame.payload,
                        MAX_SSE_EVENT_BYTES,
                        MAX_JSON_DEPTH,
                    )
                    .map_err(|e| {
                        ProxyError::Sr39Rejected(format!(
                            "GRDR-PROXY-0006: MITM AWS EventStream JSON rejected: {e}"
                        ))
                    })?;
                    collect_json_tool_names(&val, 0, &mut names)?;
                }
            }
            if !names.is_empty() {
                enforce_streamed_tool_calls(state, session_id, route_id, &names)
                    .await
                    .map_err(|e| ProxyError::PolicyDenied(e.to_string()))?;
            }
            Ok(vec![Frame::data(Bytes::from(validated_bytes))])
        }
    }
}
