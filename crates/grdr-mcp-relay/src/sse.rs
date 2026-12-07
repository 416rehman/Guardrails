// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Bounded Streamable HTTP SSE reader and byte-preserving hook dispatcher.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use tokio::sync::Mutex;

use grdr_llm_proto::compression::parse_content_encoding_header;
use grdr_llm_proto::stream::{SseFrame, SseLineDecoder};
use grdr_schema::limits::EndpointMcpLimits;

use crate::McpRelayError;
use crate::error::sanitize_diagnostic;
use crate::hook::{McpRelayHook, McpServerIdentity, RelayChannel, ServerResponseOutcome};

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
    done: bool,
}

pub fn reject_non_identity_encoding(
    headers: &reqwest::header::HeaderMap,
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
            sanitize_diagnostic(&e.to_string())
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
) -> Response {
    let status = resp.status();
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
    Response::builder()
        .status(status)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn step_sse_stream<H: McpRelayHook + 'static>(st: &mut SseRelayState<H>) -> SsePumpStep {
    let idle = Duration::from_secs(st.limits.sse_chunk_idle_timeout_s);
    let chunk = match tokio::time::timeout(idle, st.resp.chunk()).await {
        Err(_) => {
            st.done = true;
            return SsePumpStep::Emit(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                McpRelayError::Transport("upstream MCP SSE chunk idle timeout".into()).to_string(),
            )));
        }
        Ok(Err(err)) => {
            st.done = true;
            return SsePumpStep::Emit(Err(io::Error::other(err.to_string())));
        }
        Ok(Ok(Some(b))) => b,
        Ok(Ok(None)) => return finish_sse_stream(st).await,
    };

    st.total_bytes = st.total_bytes.saturating_add(chunk.len());
    if st.total_bytes > st.limits.sse_stream_max_bytes {
        st.done = true;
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
        return SsePumpStep::Emit(Err(err));
    }
    SsePumpStep::Continue
}

async fn finish_sse_stream<H: McpRelayHook + 'static>(st: &mut SseRelayState<H>) -> SsePumpStep {
    st.done = true;
    let remaining = std::mem::take(&mut st.incoming);
    if !remaining.is_empty() {
        let max_event = st.limits.sse_event_max_bytes;
        if st.current_frame_raw.len().saturating_add(remaining.len()) > max_event {
            let err = McpRelayError::FrameLimitExceeded {
                kind: "sse_event",
                max_bytes: max_event,
            };
            return SsePumpStep::Emit(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                err.to_string(),
            )));
        }
        st.current_frame_raw.extend_from_slice(&remaining);
        if let Err(err) = st.decoder.push_chunk(&remaining) {
            return SsePumpStep::Emit(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                err.to_string(),
            )));
        }
    }
    match st.decoder.finish() {
        Ok(Some(frame)) => {
            let event = DecodedSseEvent {
                raw_bytes: std::mem::take(&mut st.current_frame_raw),
                frame,
            };
            if let Err(err) = dispatch_sse_event(st, event).await {
                return SsePumpStep::Emit(Err(err));
            }
            if let Some(next) = st.pending_out.pop_front() {
                return SsePumpStep::Emit(Ok(next));
            }
            SsePumpStep::Done
        }
        Ok(None) => {
            if !st.current_frame_raw.is_empty() {
                let trailing = std::mem::take(&mut st.current_frame_raw);
                return SsePumpStep::Emit(Ok(Bytes::from(trailing)));
            }
            SsePumpStep::Done
        }
        Err(err) => SsePumpStep::Emit(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            err.to_string(),
        ))),
    }
}

impl<H: McpRelayHook + 'static> SseRelayState<H> {
    async fn push_chunk(&mut self, chunk: &[u8]) -> Result<(), io::Error> {
        let max_event = self.limits.sse_event_max_bytes;
        if self.incoming.len().saturating_add(chunk.len()) > max_event {
            let err = McpRelayError::FrameLimitExceeded {
                kind: "sse_event",
                max_bytes: max_event,
            };
            return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string()));
        }
        self.incoming.extend_from_slice(chunk);

        while let Some(nl_pos) = self.incoming.iter().position(|&b| b == b'\n') {
            let line_len = nl_pos.saturating_add(1);
            let line_raw: Vec<u8> = self.incoming.drain(..line_len).collect();
            if self.current_frame_raw.len().saturating_add(line_raw.len()) > max_event {
                let err = McpRelayError::FrameLimitExceeded {
                    kind: "sse_event",
                    max_bytes: max_event,
                };
                return Err(io::Error::new(io::ErrorKind::InvalidData, err.to_string()));
            }
            self.current_frame_raw.extend_from_slice(&line_raw);
            let mut frames = self
                .decoder
                .push_chunk(&line_raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

            if let Some(frame) = frames.pop() {
                let raw_bytes = std::mem::take(&mut self.current_frame_raw);
                dispatch_sse_event(self, DecodedSseEvent { raw_bytes, frame }).await?;
                continue;
            }
            let is_blank = line_raw == b"\n" || line_raw == b"\r\n";
            if is_blank && !self.decoder.has_unflushed_state() {
                let raw_comment_block = std::mem::take(&mut self.current_frame_raw);
                self.pending_out.push_back(Bytes::from(raw_comment_block));
            }
        }
        Ok(())
    }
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
            st.pending_out.push_back(Bytes::from(event.raw_bytes));
            Ok(())
        }
        Ok(ServerResponseOutcome::Replace(replaced)) => {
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
