// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Incremental bounded SSE decoder and schema-driven streaming delta inspector.

use serde::{Deserialize, Serialize};

use crate::error::ProtoError;
use crate::schema::{GENERIC_PROVIDER_ID, ProviderSchemaRegistry, SseExtractionRules};
use crate::stream_rules::apply_sse_extraction_rules;
use crate::strict_json::{MAX_JSON_DEPTH, MAX_SSE_EVENT_BYTES, parse_strict_json_str};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseFrame {
    pub event: Option<String>,
    pub id: Option<String>,
    pub data: String,
    pub retry_ms: Option<u64>,
    pub is_done: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamedToolCall {
    pub index: usize,
    pub call_id: Option<String>,
    pub name: Option<String>,
    pub arguments_delta: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmStreamDelta {
    pub provider_id: String,
    pub event_type: Option<String>,
    pub text_delta: String,
    pub tool_calls: Vec<StreamedToolCall>,
    pub stop_reason: Option<String>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub finished: bool,
}

#[derive(Debug, Clone)]
pub struct SseLineDecoder {
    pending: Vec<u8>,
    event_name: Option<String>,
    event_id: Option<String>,
    data_lines: Vec<String>,
    retry_ms: Option<u64>,
    max_event_bytes: usize,
    done_payload: String,
}

#[derive(Debug, Clone)]
pub struct LlmStreamInspector {
    provider_id: String,
    rules: Option<SseExtractionRules>,
    decoder: SseLineDecoder,
}

impl SseLineDecoder {
    #[must_use]
    pub fn new(max_event_bytes: usize) -> Self {
        Self::with_done_payload(max_event_bytes, "[DONE]")
    }

    #[must_use]
    pub fn with_done_payload(max_event_bytes: usize, done_payload: &str) -> Self {
        Self {
            pending: Vec::new(),
            event_name: None,
            event_id: None,
            data_lines: Vec::new(),
            retry_ms: None,
            max_event_bytes: max_event_bytes.min(MAX_SSE_EVENT_BYTES),
            done_payload: done_payload.to_string(),
        }
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<SseFrame>, ProtoError> {
        if self.pending.len().saturating_add(chunk.len()) > self.max_event_bytes {
            return Err(ProtoError::PayloadTooLarge);
        }
        self.pending.extend_from_slice(chunk);
        let mut frames = Vec::new();
        while let Some(line_bytes) = take_next_sse_line(&mut self.pending) {
            let line = std::str::from_utf8(&line_bytes)
                .map_err(|_| ProtoError::Parse("non-UTF8 SSE line".to_string()))?;
            if let Some(frame) = self.consume_line(line)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    #[must_use]
    pub fn has_unflushed_state(&self) -> bool {
        !self.pending.is_empty() || !self.data_lines.is_empty() || self.event_name.is_some()
    }

    pub fn finish(&mut self) -> Result<Option<SseFrame>, ProtoError> {
        if !self.pending.is_empty() {
            let raw = std::mem::take(&mut self.pending);
            let s = std::str::from_utf8(&raw)
                .map_err(|_| ProtoError::Parse("non-UTF8 SSE trailing bytes".to_string()))?;
            let line = s.strip_suffix('\r').unwrap_or(s);
            if let Some(frame) = self.consume_line(line)? {
                return Ok(Some(frame));
            }
        }
        self.flush_event()
    }

    fn consume_line(&mut self, line: &str) -> Result<Option<SseFrame>, ProtoError> {
        if line.is_empty() {
            return self.flush_event();
        }
        if line.starts_with(':') {
            return Ok(None);
        }
        let (field, val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_name = Some(val.to_string()),
            "id" => self.event_id = Some(val.to_string()),
            "retry" => {
                if let Ok(ms) = val.parse::<u64>() {
                    self.retry_ms = Some(ms);
                }
            }
            "data" => {
                let pending_data_bytes: usize = self
                    .data_lines
                    .iter()
                    .map(|l| l.len().saturating_add(1))
                    .sum();
                if pending_data_bytes.saturating_add(val.len()) > self.max_event_bytes {
                    return Err(ProtoError::PayloadTooLarge);
                }
                self.data_lines.push(val.to_string());
            }
            _ => {}
        }
        Ok(None)
    }

    fn flush_event(&mut self) -> Result<Option<SseFrame>, ProtoError> {
        if self.data_lines.is_empty() && self.event_name.is_none() {
            return Ok(None);
        }
        let data = self.data_lines.join("\n");
        let is_done = !self.done_payload.is_empty() && data.trim() == self.done_payload;
        let frame = SseFrame {
            event: self.event_name.take(),
            id: self.event_id.take(),
            data,
            retry_ms: self.retry_ms.take(),
            is_done,
        };
        self.data_lines.clear();
        Ok(Some(frame))
    }
}

impl LlmStreamInspector {
    #[must_use]
    pub fn from_rules(provider_id: impl Into<String>, rules: Option<SseExtractionRules>) -> Self {
        let done_payload = rules
            .as_ref()
            .and_then(|r| r.done_payload.as_deref())
            .unwrap_or("[DONE]");
        let decoder = SseLineDecoder::with_done_payload(MAX_SSE_EVENT_BYTES, done_payload);
        Self {
            provider_id: provider_id.into(),
            rules,
            decoder,
        }
    }

    pub fn for_provider(
        registry: &ProviderSchemaRegistry,
        provider_id_or_label: &str,
    ) -> Option<Self> {
        let spec = registry.find_by_id_or_label(provider_id_or_label)?;
        Some(Self::from_rules(spec.id.clone(), spec.sse_rules.clone()))
    }

    #[must_use]
    pub fn generic() -> Self {
        Self::from_rules(GENERIC_PROVIDER_ID, None)
    }

    #[must_use]
    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }

    pub fn push_sse_chunk(&mut self, chunk: &[u8]) -> Result<Vec<LlmStreamDelta>, ProtoError> {
        let frames = self.decoder.push_chunk(chunk)?;
        let mut out = Vec::with_capacity(frames.len());
        for frame in &frames {
            out.push(self.inspect_sse_frame(frame)?);
        }
        Ok(out)
    }

    pub fn finish_sse(&mut self) -> Result<Option<LlmStreamDelta>, ProtoError> {
        match self.decoder.finish()? {
            Some(frame) => Ok(Some(self.inspect_sse_frame(&frame)?)),
            None => Ok(None),
        }
    }

    #[must_use]
    pub fn has_unflushed_state(&self) -> bool {
        self.decoder.has_unflushed_state()
    }

    pub fn inspect_sse_frame(&self, frame: &SseFrame) -> Result<LlmStreamDelta, ProtoError> {
        if frame.is_done {
            return Ok(empty_delta(&self.provider_id, frame.event.clone(), true));
        }
        let trimmed = frame.data.trim();
        if trimmed.is_empty() {
            return Ok(empty_delta(&self.provider_id, frame.event.clone(), false));
        }
        let val = parse_strict_json_str(trimmed, MAX_SSE_EVENT_BYTES, MAX_JSON_DEPTH)?;
        apply_sse_extraction_rules(
            &self.provider_id,
            self.rules.as_ref(),
            frame.event.clone(),
            &val,
        )
    }
}

fn take_next_sse_line(pending: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut i = 0usize;
    while let Some(&b) = pending.get(i) {
        if b == b'\n' {
            let mut line: Vec<u8> = pending.drain(..i.saturating_add(1)).collect();
            line.truncate(line.len().saturating_sub(1));
            if line.last().copied() == Some(b'\r') {
                line.truncate(line.len().saturating_sub(1));
            }
            return Some(line);
        }
        if b == b'\r' {
            if let Some(&next) = pending.get(i.saturating_add(1)) {
                let drain_len = if next == b'\n' {
                    i.saturating_add(2)
                } else {
                    i.saturating_add(1)
                };
                let mut line: Vec<u8> = pending.drain(..drain_len).collect();
                while matches!(line.last().copied(), Some(b'\r' | b'\n')) {
                    line.truncate(line.len().saturating_sub(1));
                }
                return Some(line);
            }
            return None;
        }
        i = i.saturating_add(1);
    }
    None
}

fn empty_delta(provider_id: &str, event_type: Option<String>, finished: bool) -> LlmStreamDelta {
    LlmStreamDelta {
        provider_id: provider_id.to_string(),
        event_type,
        text_delta: String::new(),
        tool_calls: Vec::new(),
        stop_reason: None,
        input_tokens: None,
        output_tokens: None,
        finished,
    }
}
