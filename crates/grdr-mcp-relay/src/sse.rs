// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded Streamable HTTP SSE reader and byte-preserving hook dispatcher.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::http::header::{HeaderName, HeaderValue};
use axum::response::{IntoResponse, Response};
use tokio::sync::Mutex;

use grdr_llm_proto::ProtoError;
use grdr_llm_proto::compression::parse_content_encoding_header;
use grdr_llm_proto::stream::{SseFrame, SseLineDecoder, next_raw_sse_line};
use grdr_schema::limits::EndpointMcpLimits;

use crate::McpRelayError;
use crate::error::{embedded_diagnostic_max_chars, sanitize_diagnostic_with_limit};
use crate::hook::{McpRelayHook, McpServerIdentity, RelayChannel, ServerResponseOutcome};
use crate::pending::{PendingRequestLifecycle, PendingRequestPayload};

/// Session header and request abort context attached to an upstream SSE response.
#[derive(Debug, Clone, Default)]
pub struct SseStreamOptions<'a> {
    pub override_session_id: Option<&'a str>,
    pub pending_request_frame: Option<Bytes>,
}

enum SsePumpStep {
    Continue,
    Emit(Result<Bytes, io::Error>),
    Done,
}

struct DecodedSseEvent {
    raw_bytes: Vec<u8>,
    frame: SseFrame,
}

struct SseRelayState<H: McpRelayHook + 'static> {
    hook: Arc<Mutex<H>>,
    server: McpServerIdentity,
    limits: EndpointMcpLimits,
    resp: reqwest::Response,
    decoder: SseLineDecoder,
    incoming: Vec<u8>,
    current_frame_raw: Vec<u8>,
    total_bytes: usize,
    pending_out: VecDeque<Bytes>,
    pending_request: PendingRequestLifecycle,
    done: bool,
}

impl<H: McpRelayHook + 'static> SseRelayState<H> {
    async fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), io::Error> {
        let max_event = self.limits.sse_event_max_bytes;
        let mut rest = chunk;
        loop {
            let remaining_budget = max_event.saturating_sub(self.current_frame_raw.len());
            let next = next_raw_sse_line(&mut self.incoming, &mut rest, remaining_budget)
                .map_err(|e| map_sse_line_error(e, max_event))?;
            let Some(raw_line) = next else {
                break;
            };
            self.process_raw_line(&raw_line).await?;
        }
        Ok(())
    }

    async fn process_raw_line(&mut self, raw_line: &[u8]) -> Result<(), io::Error> {
        let max_event = self.limits.sse_event_max_bytes;
        if self.current_frame_raw.len().saturating_add(raw_line.len()) > max_event {
            let err = McpRelayError::FrameLimitExceeded {
                kind: "sse_event",
                max_bytes: max_event,
            };
            return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string()));
        }
        self.current_frame_raw.extend_from_slice(raw_line);
        if let Some(frame) = self
            .decoder
            .push_raw_line(raw_line)
            .map_err(|e| map_sse_line_error(e, max_event))?
        {
            let raw_bytes = std::mem::take(&mut self.current_frame_raw);
            dispatch_sse_event(self, DecodedSseEvent { raw_bytes, frame }).await?;
            return Ok(());
        }
        let is_blank = raw_line == b"\n" || raw_line == b"\r\n" || raw_line == b"\r";
        if is_blank && !self.decoder.has_unflushed_state() {
            let raw_comment_block = std::mem::take(&mut self.current_frame_raw);
            self.pending_out.push_back(Bytes::from(raw_comment_block));
        }
        Ok(())
    }

    async fn abort_pending_request(&mut self) {
        self.pending_request
            .notify_abort(&self.hook, &self.server, &self.limits)
            .await;
    }
}

impl<H: McpRelayHook + 'static> Drop for SseRelayState<H> {
    fn drop(&mut self) {
        self.pending_request
            .try_notify_abort_in_drop(&self.hook, &self.server, &self.limits);
    }
}

pub fn reject_non_identity_encoding(
    headers: &reqwest::header::HeaderMap,
) -> Result<(), McpRelayError> {
    reject_non_identity_encoding_with_diag_limit(headers, embedded_diagnostic_max_chars())
}

pub(crate) fn reject_non_identity_encoding_with_diag_limit(
    headers: &reqwest::header::HeaderMap,
    diag_max_chars: usize,
) -> Result<(), McpRelayError> {
    let Some(hdr) = headers.get("content-encoding") else {
        return Ok(());
    };
    let enc_str = hdr.to_str().map_err(|_| {
        McpRelayError::InvalidUtf8OrFraming("non-ASCII upstream Content-Encoding header".into())
    })?;
    let encodings = parse_content_encoding_header(enc_str).map_err(|e| {
        McpRelayError::InvalidUtf8OrFraming(format!(
            "upstream Content-Encoding rejected: {}",
            sanitize_diagnostic_with_limit(&e.to_string(), diag_max_chars)
        ))
    })?;
    if !encodings.is_empty() {
        return Err(McpRelayError::InvalidUtf8OrFraming(
            "compressed upstream MCP response forbidden".into(),
        ));
    }
    Ok(())
}

pub fn stream_upstream_sse<H: McpRelayHook + 'static>(
    hook: Arc<Mutex<H>>,
    server: McpServerIdentity,
    limits: EndpointMcpLimits,
    resp: reqwest::Response,
    options: SseStreamOptions<'_>,
) -> Response {
    let pending = options
        .pending_request_frame
        .map(|raw| PendingRequestLifecycle::armed(raw, &limits, None))
        .unwrap_or(PendingRequestLifecycle::Resolved);
    stream_upstream_sse_inner(
        hook,
        server,
        limits,
        resp,
        options.override_session_id,
        pending,
    )
}

pub(crate) fn stream_upstream_sse_with_pending<H: McpRelayHook + 'static>(
    hook: Arc<Mutex<H>>,
    server: McpServerIdentity,
    limits: EndpointMcpLimits,
    resp: reqwest::Response,
    override_session_id: Option<&str>,
    pending_payload: Option<PendingRequestPayload>,
) -> Response {
    let pending = PendingRequestLifecycle::from_optional_payload(pending_payload);
    stream_upstream_sse_inner(hook, server, limits, resp, override_session_id, pending)
}

fn stream_upstream_sse_inner<H: McpRelayHook + 'static>(
    hook: Arc<Mutex<H>>,
    server: McpServerIdentity,
    limits: EndpointMcpLimits,
    resp: reqwest::Response,
    override_session_id: Option<&str>,
    pending_request: PendingRequestLifecycle,
) -> Response {
    let status = resp.status();
    let upstream_sid = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let resolved_sid = override_session_id
        .or(upstream_sid.as_deref())
        .map(str::to_owned);
    let max_event_bytes = limits.sse_event_max_bytes;
    let state = SseRelayState {
        hook,
        server,
        limits,
        resp,
        decoder: SseLineDecoder::with_done_payload(max_event_bytes, "[DONE]"),
        incoming: Vec::new(),
        current_frame_raw: Vec::new(),
        total_bytes: 0,
        pending_out: VecDeque::new(),
        pending_request,
        done: false,
    };
    let stream = futures_util::stream::unfold(state, |mut st| async move {
        loop {
            if let Some(chunk) = st.pending_out.pop_front() {
                return Some((Ok::<Bytes, io::Error>(chunk), st));
            }
            if st.done {
                return None;
            }
            match step_sse_stream(&mut st).await {
                SsePumpStep::Continue => {}
                SsePumpStep::Emit(item) => return Some((item, st)),
                SsePumpStep::Done => return None,
            }
        }
    });
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache");
    if let Some(sid) = resolved_sid.as_deref()
        && let Ok(hv) = HeaderValue::from_str(sid)
    {
        builder = builder.header(HeaderName::from_static("mcp-session-id"), hv);
    }
    builder
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn step_sse_stream<H: McpRelayHook + 'static>(st: &mut SseRelayState<H>) -> SsePumpStep {
    let idle = Duration::from_secs(st.limits.sse_chunk_idle_timeout_s);
    let chunk = match tokio::time::timeout(idle, st.resp.chunk()).await {
        Err(_) => {
            st.done = true;
            st.abort_pending_request().await;
            return SsePumpStep::Emit(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                McpRelayError::Transport("upstream MCP SSE chunk idle timeout".into()).to_string(),
            )));
        }
        Ok(Err(err)) => {
            st.done = true;
            st.abort_pending_request().await;
            let sanitized =
                sanitize_diagnostic_with_limit(&err.to_string(), st.limits.diagnostic_max_chars);
            return SsePumpStep::Emit(Err(io::Error::other(sanitized)));
        }
        Ok(Ok(Some(b))) => b,
        Ok(Ok(None)) => return finish_sse_stream(st).await,
    };

    st.total_bytes = st.total_bytes.saturating_add(chunk.len());
    if st.total_bytes > st.limits.sse_stream_max_bytes {
        st.done = true;
        st.abort_pending_request().await;
        let err = McpRelayError::FrameLimitExceeded {
            kind: "sse_stream",
            max_bytes: st.limits.sse_stream_max_bytes,
        };
        return SsePumpStep::Emit(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            err.to_string(),
        )));
    }

    if let Err(err) = st.push_chunk(&chunk).await {
        st.done = true;
        st.abort_pending_request().await;
        return SsePumpStep::Emit(Err(err));
    }
    SsePumpStep::Continue
}

async fn finish_sse_stream<H: McpRelayHook + 'static>(st: &mut SseRelayState<H>) -> SsePumpStep {
    st.done = true;
    let remaining = std::mem::take(&mut st.incoming);
    if !remaining.is_empty()
        && let Err(err) = st.process_raw_line(&remaining).await
    {
        st.abort_pending_request().await;
        return SsePumpStep::Emit(Err(err));
    }
    match st.decoder.finish() {
        Ok(Some(frame)) => {
            let event = DecodedSseEvent {
                raw_bytes: std::mem::take(&mut st.current_frame_raw),
                frame,
            };
            if let Err(err) = dispatch_sse_event(st, event).await {
                st.abort_pending_request().await;
                return SsePumpStep::Emit(Err(err));
            }
        }
        Ok(None) => {
            if !st.current_frame_raw.is_empty() {
                let trailing = std::mem::take(&mut st.current_frame_raw);
                st.pending_out.push_back(Bytes::from(trailing));
            }
        }
        Err(err) => {
            st.abort_pending_request().await;
            return SsePumpStep::Emit(Err(map_sse_line_error(err, st.limits.sse_event_max_bytes)));
        }
    }
    st.abort_pending_request().await;
    if let Some(next) = st.pending_out.pop_front() {
        return SsePumpStep::Emit(Ok(next));
    }
    SsePumpStep::Done
}

async fn dispatch_sse_event<H: McpRelayHook + 'static>(
    st: &mut SseRelayState<H>,
    event: DecodedSseEvent,
) -> Result<(), io::Error> {
    if event.frame.data.trim().is_empty() || event.frame.is_done {
        st.pending_out.push_back(Bytes::from(event.raw_bytes));
        return Ok(());
    }
    let outcome = {
        let mut guard = st.hook.lock().await;
        guard
            .on_server_response(
                RelayChannel::HttpSse,
                &st.server,
                &event.frame.data,
                &st.limits,
            )
            .await
    };
    match outcome {
        Ok(ServerResponseOutcome::Forward) => {
            st.pending_request
                .disarm_if_resolved(&event.frame.data, &st.limits);
            st.pending_out.push_back(Bytes::from(event.raw_bytes));
            Ok(())
        }
        Ok(ServerResponseOutcome::Replace(replaced)) => {
            st.pending_request
                .disarm_if_resolved(&event.frame.data, &st.limits);
            st.pending_out
                .push_back(encode_sse_frame(&event.frame, &replaced));
            Ok(())
        }
        Ok(ServerResponseOutcome::ReplyToServer(_)) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "MCP SSE relay cannot respond directly to upstream server",
        )),
        Err(err) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            err.to_string(),
        )),
    }
}

fn encode_sse_frame(frame: &SseFrame, data: &str) -> Bytes {
    let mut out = String::new();
    if let Some(ev) = &frame.event {
        out.push_str("event: ");
        out.push_str(ev);
        out.push('\n');
    }
    if let Some(id) = &frame.id {
        out.push_str("id: ");
        out.push_str(id);
        out.push('\n');
    }
    if let Some(retry) = frame.retry_ms {
        out.push_str(&format!("retry: {retry}\n"));
    }
    for line in data.split('\n') {
        out.push_str("data: ");
        out.push_str(line.trim_end_matches('\r'));
        out.push('\n');
    }
    out.push('\n');
    Bytes::from(out)
}

fn map_sse_line_error(err: ProtoError, max_event: usize) -> io::Error {
    match err {
        ProtoError::PayloadTooLarge => {
            let wrapped = McpRelayError::FrameLimitExceeded {
                kind: "sse_event",
                max_bytes: max_event,
            };
            io::Error::new(io::ErrorKind::InvalidData, wrapped.to_string())
        }
        other => io::Error::new(io::ErrorKind::InvalidData, other.to_string()),
    }
}
