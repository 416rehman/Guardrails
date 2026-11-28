// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! HTTP/2 MITM response body inspection helpers: plaintext JSON sniffing, buffered SSE event
//! boundary enforcement, strict AWS EventStream validation, and UnaryJson decompression (`B1`, `B3`, `H1`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use axum::http::HeaderMap;
use axum::http::header::{HeaderName, HeaderValue};
use grdr_llm_proto::bedrock_stream::decode_aws_eventstream_frames;
use grdr_llm_proto::compression::{ContentEncodingKind, decompress_bounded};
use grdr_llm_proto::schema::ProviderSchemaRegistry;
use grdr_llm_proto::stream::LlmStreamInspector;
use grdr_llm_proto::strict_json::{MAX_JSON_DEPTH, MAX_SSE_EVENT_BYTES, parse_strict_json_bytes};

use crate::h2_hpack::{DecodedH2Headers, encode_hpack_response_block};
use crate::h2_wire::{MAX_H2_AGGREGATE_BUF_BYTES, StreamInspectCtx, charge_h2_buf, release_h2_buf};
use crate::router::{MAX_UPSTREAM_RESPONSE_BYTES, ProxyGatewayState};
use crate::streaming::{MAX_SSE_FRAME_BUFFER_BYTES, find_sse_event_boundary};
use crate::streaming_policy::{
    MAX_DECOMPRESSION_RATIO, collect_json_tool_names, enforce_sse_deltas,
    enforce_streamed_tool_calls, enforce_uncompressed_unary_json, first_non_ascii_ws_byte,
    is_json_leading_byte, parse_response_encodings,
};
use crate::{ProxyDecisionClient, ProxyError};

pub(crate) const MAX_AWS_BUFFER_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RespDisposition {
    Active,
    ClosingOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RespHeaderStage {
    AwaitingInitialHeaders { end_stream: bool },
    BodyOrTrailers { trailer_end_stream: bool },
}

pub(crate) enum RespInspectFlavor {
    PendingHeaders,
    Plain,
    SniffPlain {
        ws_buf: Vec<u8>,
    },
    Sse {
        inspector: Box<LlmStreamInspector>,
        raw_event_buf: Vec<u8>,
    },
    AwsEventStream {
        buf: Vec<u8>,
    },
    UnaryJson {
        encodings: Vec<ContentEncodingKind>,
        expect_json: bool,
        body_buf: Vec<u8>,
    },
}

pub(crate) struct PendingRespStream {
    pub(crate) ctx: StreamInspectCtx,
    pub(crate) disposition: RespDisposition,
    pub(crate) header_stage: RespHeaderStage,
    pub(crate) header_block: Vec<u8>,
    pub(crate) pending_unary_headers: Option<(String, HeaderMap)>,
    pub(crate) flavor: RespInspectFlavor,
    pub(crate) bytes_seen: usize,
}

pub(crate) enum RespChunkOut {
    Hold,
    EmitPlain,
    EmitBytes(Vec<u8>),
    FlushUnary(FinalizedResp),
}

pub(crate) struct FinalizedResp {
    pub(crate) header_block: Option<Vec<u8>>,
    pub(crate) body_bytes: Vec<u8>,
}

impl PendingRespStream {
    pub(crate) fn buffered_bytes(&self) -> usize {
        let flavor_bytes = match &self.flavor {
            RespInspectFlavor::SniffPlain { ws_buf } => ws_buf.len(),
            RespInspectFlavor::Sse { raw_event_buf, .. } => raw_event_buf.len(),
            RespInspectFlavor::AwsEventStream { buf } => buf.len(),
            RespInspectFlavor::UnaryJson { body_buf, .. } => body_buf.len(),
            _ => 0,
        };
        self.header_block.len().saturating_add(flavor_bytes)
    }
}

pub(crate) fn select_resp_flavor(
    decoded: &DecodedH2Headers,
    ctx: &StreamInspectCtx,
) -> Result<RespInspectFlavor, ProxyError> {
    let ct = decoded
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_sse = ct.contains("text/event-stream");
    let is_aws = ct.contains("application/vnd.amazon.eventstream");
    let encodings = parse_response_encodings(&decoded.headers)?;
    if !encodings.is_empty() && (is_sse || is_aws) {
        return Err(ProxyError::Sr39Rejected(
            "compressed HTTP/2 SSE or AWS EventStream responses are forbidden".into(),
        ));
    }
    if is_sse {
        let insp = ProviderSchemaRegistry::default_embedded()
            .ok()
            .and_then(|reg| LlmStreamInspector::for_provider(&reg, &ctx.provider_id))
            .unwrap_or_else(LlmStreamInspector::generic);
        return Ok(RespInspectFlavor::Sse {
            inspector: Box::new(insp),
            raw_event_buf: Vec::new(),
        });
    }
    if is_aws {
        return Ok(RespInspectFlavor::AwsEventStream { buf: Vec::new() });
    }
    let expect_json = ct.contains("json");
    if expect_json || !encodings.is_empty() {
        return Ok(RespInspectFlavor::UnaryJson {
            encodings,
            expect_json,
            body_buf: Vec::new(),
        });
    }
    Ok(RespInspectFlavor::SniffPlain { ws_buf: Vec::new() })
}

pub(crate) async fn inspect_resp_chunk<C: ProxyDecisionClient + 'static>(
    entry: &mut PendingRespStream,
    chunk: &[u8],
    end_stream: bool,
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    shared_buf: &Arc<AtomicUsize>,
) -> Result<RespChunkOut, ProxyError> {
    let route_id = entry.ctx.route_id.clone();
    match &mut entry.flavor {
        RespInspectFlavor::PendingHeaders => Err(ProxyError::Sr39Rejected(
            "HTTP/2 DATA before response headers".into(),
        )),
        RespInspectFlavor::Plain => Ok(RespChunkOut::EmitPlain),
        RespInspectFlavor::SniffPlain { ws_buf } => {
            if ws_buf.len().saturating_add(chunk.len()) > MAX_UPSTREAM_RESPONSE_BYTES {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 sniffed response exceeded limit".into(),
                ));
            }
            charge_h2_buf(shared_buf, chunk.len(), MAX_H2_AGGREGATE_BUF_BYTES)?;
            ws_buf.extend_from_slice(chunk);
            if let Some(first_byte) = first_non_ascii_ws_byte(ws_buf) {
                let buf = std::mem::take(ws_buf);
                if is_json_leading_byte(first_byte) {
                    entry.flavor = RespInspectFlavor::UnaryJson {
                        encodings: Vec::new(),
                        expect_json: true,
                        body_buf: buf,
                    };
                    return Ok(RespChunkOut::Hold);
                }
                release_h2_buf(shared_buf, buf.len());
                entry.flavor = RespInspectFlavor::Plain;
                return Ok(RespChunkOut::EmitBytes(buf));
            }
            Ok(RespChunkOut::Hold)
        }
        RespInspectFlavor::Sse {
            inspector,
            raw_event_buf,
        } => {
            if raw_event_buf.len().saturating_add(chunk.len()) > MAX_SSE_FRAME_BUFFER_BYTES {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 SSE frame buffer exceeded limit".into(),
                ));
            }
            charge_h2_buf(shared_buf, chunk.len(), MAX_H2_AGGREGATE_BUF_BYTES)?;
            raw_event_buf.extend_from_slice(chunk);

            let mut out = Vec::new();
            while let Some(end_idx) = find_sse_event_boundary(raw_event_buf) {
                let event_bytes: Vec<u8> = raw_event_buf.drain(..end_idx).collect();
                release_h2_buf(shared_buf, event_bytes.len());
                let deltas = if event_bytes.ends_with(b"\r") {
                    let mut norm = Vec::with_capacity(event_bytes.len().saturating_add(1));
                    norm.extend_from_slice(&event_bytes);
                    norm.push(b'\n');
                    inspector.push_sse_chunk(&norm)
                } else {
                    inspector.push_sse_chunk(&event_bytes)
                }
                .map_err(|e| ProxyError::Sr39Rejected(e.to_string()))?;
                if inspector.has_unflushed_state() {
                    return Err(ProxyError::Sr39Rejected(
                        "HTTP/2 SSE inspector retained unflushed state".into(),
                    ));
                }
                enforce_sse_deltas(state, session_id, &route_id, &deltas)
                    .await
                    .map_err(|e| ProxyError::PolicyDenied(e.to_string()))?;
                out.extend_from_slice(&event_bytes);
            }
            if end_stream {
                if !raw_event_buf.is_empty() {
                    let tail_bytes = std::mem::take(raw_event_buf);
                    release_h2_buf(shared_buf, tail_bytes.len());
                    let deltas = inspector
                        .push_sse_chunk(&tail_bytes)
                        .map_err(|e| ProxyError::Sr39Rejected(e.to_string()))?;
                    enforce_sse_deltas(state, session_id, &route_id, &deltas)
                        .await
                        .map_err(|e| ProxyError::PolicyDenied(e.to_string()))?;
                    out.extend_from_slice(&tail_bytes);
                }
                if let Some(delta) = inspector
                    .finish_sse()
                    .map_err(|e| ProxyError::Sr39Rejected(e.to_string()))?
                {
                    enforce_sse_deltas(state, session_id, &route_id, &[delta])
                        .await
                        .map_err(|e| ProxyError::PolicyDenied(e.to_string()))?;
                }
            }
            if out.is_empty() && !end_stream {
                Ok(RespChunkOut::Hold)
            } else {
                Ok(RespChunkOut::EmitBytes(out))
            }
        }
        RespInspectFlavor::AwsEventStream { buf } => {
            if buf.len().saturating_add(chunk.len()) > MAX_AWS_BUFFER_BYTES {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 EventStream overflow".into(),
                ));
            }
            charge_h2_buf(shared_buf, chunk.len(), MAX_H2_AGGREGATE_BUF_BYTES)?;
            buf.extend_from_slice(chunk);
            let (frames, consumed) = decode_aws_eventstream_frames(buf, MAX_AWS_BUFFER_BYTES)
                .map_err(|e| ProxyError::Sr39Rejected(e.to_string()))?;
            let validated_bytes = if consumed > 0 {
                let bytes: Vec<u8> = buf.drain(..consumed).collect();
                release_h2_buf(shared_buf, bytes.len());
                bytes
            } else {
                Vec::new()
            };
            if end_stream && !buf.is_empty() {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 truncated AWS EventStream frame at EOF".into(),
                ));
            }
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
                            "HTTP/2 AWS EventStream JSON rejected: {e}"
                        ))
                    })?;
                    collect_json_tool_names(&val, 0, &mut names)?;
                }
            }
            if !names.is_empty() {
                enforce_streamed_tool_calls(state, session_id, &route_id, &names)
                    .await
                    .map_err(|e| ProxyError::PolicyDenied(e.to_string()))?;
            }
            if validated_bytes.is_empty() && !end_stream {
                Ok(RespChunkOut::Hold)
            } else {
                Ok(RespChunkOut::EmitBytes(validated_bytes))
            }
        }
        RespInspectFlavor::UnaryJson { body_buf, .. } => {
            if body_buf.len().saturating_add(chunk.len()) > MAX_UPSTREAM_RESPONSE_BYTES {
                return Err(ProxyError::Sr39Rejected(
                    "HTTP/2 UnaryJson body exceeds limit".into(),
                ));
            }
            charge_h2_buf(shared_buf, chunk.len(), MAX_H2_AGGREGATE_BUF_BYTES)?;
            body_buf.extend_from_slice(chunk);
            Ok(RespChunkOut::Hold)
        }
    }
}

pub(crate) async fn finalize_resp_on_end_stream<C: ProxyDecisionClient + 'static>(
    entry: &mut PendingRespStream,
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    shared_buf: &Arc<AtomicUsize>,
) -> Result<FinalizedResp, ProxyError> {
    let route_id = entry.ctx.route_id.clone();
    match &mut entry.flavor {
        RespInspectFlavor::SniffPlain { ws_buf } => {
            let tail = std::mem::take(ws_buf);
            release_h2_buf(shared_buf, tail.len());
            Ok(FinalizedResp {
                header_block: None,
                body_bytes: tail,
            })
        }
        RespInspectFlavor::UnaryJson {
            encodings,
            expect_json,
            body_buf,
        } => {
            let raw = std::mem::take(body_buf);
            release_h2_buf(shared_buf, raw.len());
            let decoded = if encodings.is_empty() {
                raw
            } else {
                decompress_bounded(
                    &raw,
                    encodings,
                    MAX_UPSTREAM_RESPONSE_BYTES,
                    MAX_DECOMPRESSION_RATIO,
                )
                .map_err(|e| {
                    ProxyError::Sr39Rejected(format!("HTTP/2 decompression rejected: {e}"))
                })?
            };
            let looks_json = first_non_ascii_ws_byte(&decoded).is_some_and(is_json_leading_byte);
            if !decoded.is_empty() && (*expect_json || looks_json) {
                enforce_uncompressed_unary_json(
                    state,
                    session_id,
                    &route_id,
                    MAX_UPSTREAM_RESPONSE_BYTES,
                    &decoded,
                )
                .await?;
            }
            let header_block = match entry.pending_unary_headers.take() {
                Some((status, mut hdrs)) => {
                    if !encodings.is_empty() {
                        hdrs.remove("content-encoding");
                        if let Ok(cl) = HeaderValue::from_str(&decoded.len().to_string()) {
                            hdrs.insert(HeaderName::from_static("content-length"), cl);
                        }
                    }
                    Some(encode_hpack_response_block(&status, &hdrs)?)
                }
                None => None,
            };
            Ok(FinalizedResp {
                header_block,
                body_bytes: decoded,
            })
        }
        RespInspectFlavor::Sse {
            inspector,
            raw_event_buf,
        } => {
            let tail = std::mem::take(raw_event_buf);
            release_h2_buf(shared_buf, tail.len());
            if !tail.is_empty() {
                let deltas = inspector
                    .push_sse_chunk(&tail)
                    .map_err(|e| ProxyError::Sr39Rejected(e.to_string()))?;
                enforce_sse_deltas(state, session_id, &route_id, &deltas)
                    .await
                    .map_err(|e| ProxyError::PolicyDenied(e.to_string()))?;
            }
            if let Some(delta) = inspector
                .finish_sse()
                .map_err(|e| ProxyError::Sr39Rejected(e.to_string()))?
            {
                enforce_sse_deltas(state, session_id, &route_id, &[delta])
                    .await
                    .map_err(|e| ProxyError::PolicyDenied(e.to_string()))?;
            }
            Ok(FinalizedResp {
                header_block: None,
                body_bytes: tail,
            })
        }
        RespInspectFlavor::AwsEventStream { buf } if !buf.is_empty() => Err(
            ProxyError::Sr39Rejected("HTTP/2 truncated AWS EventStream frame at EOF".into()),
        ),
        _ => Ok(FinalizedResp {
            header_block: None,
            body_bytes: Vec::new(),
        }),
    }
}
