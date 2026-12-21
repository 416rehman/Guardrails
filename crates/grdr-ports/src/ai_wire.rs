// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Wire codecs for OpenAI-compatible and Anthropic judge back ends.

use std::io::Write;

use serde_json::{Value, json};

use grdr_schema::limits::{ServerJudgeLimits, embedded_limits};

use crate::ai::{JudgeError, JudgePurpose, JudgeRequest, JudgeResponse, TokenUsageLedger};
use crate::ai_conformance::is_floating_model_alias;

#[derive(Debug, Clone, Copy, Default)]
pub struct OpenAiCompatibleWire;

#[derive(Debug, Clone, Copy, Default)]
pub struct AnthropicMessagesWire;

pub(crate) fn judge_limits() -> Result<&'static ServerJudgeLimits, JudgeError> {
    embedded_limits()
        .map(|cfg| &cfg.server.judge)
        .map_err(|e| JudgeError::invalid_request(format!("embedded judge limits unavailable: {e}")))
}

impl OpenAiCompatibleWire {
    pub fn encode_chat_request(req: &JudgeRequest) -> Result<Value, JudgeError> {
        let limits = judge_limits()?;
        validate_judge_request(req, limits)?;
        let temp = f64::from(req.temperature_milli) / 1000.0;
        let mut body = json!({
            "model": req.model_id,
            "temperature": temp,
            "max_tokens": req.max_output_tokens,
            "messages": [
                { "role": "system", "content": req.policy_prefix },
                { "role": "user", "content": req.framed_records }
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": req.json_schema_name,
                    "strict": true,
                    "schema": req.json_schema
                }
            }
        });
        if let Some(seed) = req.seed
            && let Some(map) = body.as_object_mut()
        {
            map.insert("seed".into(), json!(seed));
        }
        Ok(body)
    }

    pub fn decode_chat_response(
        body: &Value,
        provider_name: &str,
        purpose: JudgePurpose,
        latency_ms: u64,
        recorded_at_ms: i64,
    ) -> Result<JudgeResponse, JudgeError> {
        let limits = judge_limits()?;
        let reported_model = decode_bounded_wire_field(
            body.get("model"),
            limits.max_model_id_bytes,
            true,
            true,
            "model",
        )?;
        let choices = body
            .get("choices")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                JudgeError::malformed("missing choices array in OpenAI-compatible response")
            })?;
        if choices.len() != 1 {
            return Err(JudgeError::malformed(
                "OpenAI-compatible response must contain exactly one choice",
            ));
        }
        let choice = choices.first().ok_or_else(|| {
            JudgeError::malformed("missing choices[0] in OpenAI-compatible response")
        })?;
        let message = choice
            .get("message")
            .ok_or_else(|| JudgeError::malformed("missing choices[0].message"))?;
        if let Some(refusal) = message.get("refusal").and_then(Value::as_str)
            && !refusal.is_empty()
        {
            return Err(JudgeError::unavailable(
                "model backend refused structured evaluation",
            ));
        }
        let raw_json_text = message
            .get("content")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| JudgeError::malformed("empty choices[0].message.content"))?;
        if raw_json_text.len() > limits.max_raw_json_bytes {
            return Err(JudgeError::malformed(
                "judge response exceeds server.judge.max_raw_json_bytes",
            ));
        }
        let stop_reason = decode_bounded_wire_field(
            choice.get("finish_reason"),
            limits.max_stop_reason_bytes,
            true,
            true,
            "finish_reason",
        )?;
        if stop_reason != "stop" {
            return Err(JudgeError::malformed(format!(
                "OpenAI-compatible finish_reason `{stop_reason}` is truncated, filtered, or unsupported"
            )));
        }
        let usage_obj = body.get("usage");
        if let Some(u) = usage_obj
            && !u.is_null()
            && !u.is_object()
        {
            return Err(JudgeError::malformed(
                "judge response `usage` must be an object",
            ));
        }
        let prompt_tokens = parse_optional_usage_u64(usage_obj, "prompt_tokens")?;
        let completion_tokens = parse_optional_usage_u64(usage_obj, "completion_tokens")?;
        let details_obj = usage_obj.and_then(|u| u.get("prompt_tokens_details"));
        if let Some(d) = details_obj
            && !d.is_null()
            && !d.is_object()
        {
            return Err(JudgeError::malformed(
                "judge response `prompt_tokens_details` must be an object",
            ));
        }
        let cached_tokens = parse_optional_usage_u64(details_obj, "cached_tokens")?;

        Ok(JudgeResponse {
            raw_json_bytes: raw_json_text.as_bytes().to_vec(),
            reported_model: reported_model.clone(),
            stop_reason,
            latency_ms,
            usage: TokenUsageLedger {
                provider: provider_name.to_owned(),
                model_id: reported_model,
                purpose,
                prompt_tokens,
                completion_tokens,
                cached_tokens,
                recorded_at_ms,
                org_id: None,
                ancestor_ids: Vec::new(),
                prompt_includes_cached: true,
            },
        })
    }
}

impl AnthropicMessagesWire {
    pub fn encode_messages_request(req: &JudgeRequest) -> Result<Value, JudgeError> {
        let limits = judge_limits()?;
        validate_judge_request(req, limits)?;
        let temp = f64::from(req.temperature_milli) / 1000.0;
        Ok(json!({
            "model": req.model_id,
            "max_tokens": req.max_output_tokens,
            "temperature": temp,
            "system": req.policy_prefix,
            "messages": [
                {
                    "role": "user",
                    "content": req.framed_records
                }
            ],
            "tools": [
                {
                    "name": req.json_schema_name,
                    "description": "Emit restrict-only structured advisory output",
                    "input_schema": req.json_schema
                }
            ],
            "tool_choice": {
                "type": "tool",
                "name": req.json_schema_name
            }
        }))
    }

    pub fn decode_messages_response_for_tool(
        body: &Value,
        provider_name: &str,
        purpose: JudgePurpose,
        expected_tool_name: &str,
        latency_ms: u64,
        recorded_at_ms: i64,
    ) -> Result<JudgeResponse, JudgeError> {
        let limits = judge_limits()?;
        let reported_model = decode_bounded_wire_field(
            body.get("model"),
            limits.max_model_id_bytes,
            true,
            true,
            "model",
        )?;
        let blocks = body
            .get("content")
            .and_then(Value::as_array)
            .ok_or_else(|| JudgeError::malformed("missing content array in Anthropic response"))?;
        let raw_json_text =
            extract_anthropic_json_payload(blocks, expected_tool_name, limits.max_raw_json_bytes)?;
        let stop_reason = decode_bounded_wire_field(
            body.get("stop_reason"),
            limits.max_stop_reason_bytes,
            true,
            true,
            "stop_reason",
        )?;
        if !matches!(stop_reason.as_str(), "tool_use" | "end_turn") {
            return Err(JudgeError::malformed(format!(
                "Anthropic stop_reason `{stop_reason}` is truncated, refused, or unsupported"
            )));
        }
        let usage_obj = body.get("usage");
        if let Some(u) = usage_obj
            && !u.is_null()
            && !u.is_object()
        {
            return Err(JudgeError::malformed(
                "judge response `usage` must be an object",
            ));
        }
        let prompt_tokens = parse_optional_usage_u64(usage_obj, "input_tokens")?;
        let completion_tokens = parse_optional_usage_u64(usage_obj, "output_tokens")?;
        let cached_tokens = parse_optional_usage_u64(usage_obj, "cache_read_input_tokens")?;

        Ok(JudgeResponse {
            raw_json_bytes: raw_json_text.into_bytes(),
            reported_model: reported_model.clone(),
            stop_reason,
            latency_ms,
            usage: TokenUsageLedger {
                provider: provider_name.to_owned(),
                model_id: reported_model,
                purpose,
                prompt_tokens,
                completion_tokens,
                cached_tokens,
                recorded_at_ms,
                org_id: None,
                ancestor_ids: Vec::new(),
                prompt_includes_cached: false,
            },
        })
    }
}

pub(crate) fn validate_judge_request(
    req: &JudgeRequest,
    limits: &ServerJudgeLimits,
) -> Result<(), JudgeError> {
    let schema_bytes = serde_json::to_vec(&req.json_schema)
        .map_err(|_| JudgeError::malformed("failed to serialize JudgeRequest json_schema"))?;
    let schema_name_ok = !req.json_schema_name.is_empty()
        && req.json_schema_name.len() <= limits.max_stop_reason_bytes
        && req
            .json_schema_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if req.job_id.trim().is_empty()
        || req.job_id.len() > limits.max_id_bytes
        || req.job_id.chars().any(is_disallowed_wire_char)
        || req.model_id.trim().is_empty()
        || req.model_id.len() > limits.max_model_id_bytes
        || req.model_id.chars().any(is_disallowed_wire_char)
        || is_floating_model_alias(&req.model_id)
        || req.policy_prefix.trim().is_empty()
        || req.policy_prefix.len() > limits.max_system_bytes
        || req.max_output_tokens == 0
        || req.max_output_tokens > limits.max_output_tokens_ceiling
        || req.timeout_ms == 0
        || req.timeout_ms > limits.max_timeout_ms
        || u32::from(req.temperature_milli) > limits.temperature_max_milli
        || req.framed_records.len() > limits.max_raw_json_bytes
        || !req.json_schema.is_object()
        || schema_bytes.len() > limits.max_schema_bytes
        || !schema_name_ok
    {
        return Err(JudgeError::malformed(
            "invalid JudgeRequest bounds or missing identifier",
        ));
    }
    Ok(())
}

struct BoundedWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "serialized tool_use input exceeds max_raw_json_bytes",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn extract_anthropic_json_payload(
    blocks: &[Value],
    expected_tool_name: &str,
    max_raw_json_bytes: usize,
) -> Result<String, JudgeError> {
    if expected_tool_name.trim().is_empty() {
        return Err(JudgeError::malformed("expected_tool_name cannot be empty"));
    }
    let mut tool_use_blocks = blocks
        .iter()
        .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"));
    let Some(block) = tool_use_blocks.next() else {
        return Err(JudgeError::malformed(
            "no tool_use block in Anthropic response",
        ));
    };
    if tool_use_blocks.next().is_some() {
        return Err(JudgeError::malformed(
            "multiple tool_use blocks rejected in Anthropic response",
        ));
    }
    let name = block
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| JudgeError::malformed("missing tool_use name in Anthropic response"))?;
    if name != expected_tool_name {
        return Err(JudgeError::malformed("Anthropic tool_use name mismatch"));
    }
    let input = block
        .get("input")
        .filter(|v| v.is_object())
        .ok_or_else(|| JudgeError::malformed("Anthropic tool_use input must be an object"))?;
    let mut writer = BoundedWriter {
        buf: Vec::new(),
        limit: max_raw_json_bytes,
    };
    serde_json::to_writer(&mut writer, input).map_err(|_| {
        JudgeError::malformed(
            "failed to serialise tool_use input within server.judge.max_raw_json_bytes",
        )
    })?;
    String::from_utf8(writer.buf)
        .map_err(|_| JudgeError::malformed("serialized tool_use input is not valid UTF-8"))
}

fn parse_optional_usage_u64(usage_obj: Option<&Value>, field: &str) -> Result<u64, JudgeError> {
    let Some(val) = usage_obj.and_then(|u| u.get(field)) else {
        return Ok(0);
    };
    if val.is_null() {
        return Ok(0);
    }
    let Some(n) = val.as_u64() else {
        return Err(JudgeError::malformed(format!(
            "judge response usage `{field}` must be a non-negative integer"
        )));
    };
    if n > i64::MAX as u64 {
        return Err(JudgeError::malformed(format!(
            "judge response usage `{field}` exceeds i64::MAX"
        )));
    }
    Ok(n)
}

fn decode_bounded_wire_field(
    val: Option<&Value>,
    max_bytes: usize,
    trim: bool,
    required: bool,
    field_name: &str,
) -> Result<String, JudgeError> {
    let Some(v) = val else {
        if required {
            return Err(JudgeError::malformed(format!(
                "judge response is missing required field `{field_name}`"
            )));
        }
        return Ok(String::new());
    };
    if v.is_null() {
        if required {
            return Err(JudgeError::malformed(format!(
                "judge response required field `{field_name}` must not be null"
            )));
        }
        return Ok(String::new());
    }
    let Some(raw) = v.as_str() else {
        return Err(JudgeError::malformed(format!(
            "judge response `{field_name}` must be a string"
        )));
    };
    if raw.len() > max_bytes || raw.chars().any(is_disallowed_wire_char) {
        return Err(JudgeError::malformed(format!(
            "judge response `{field_name}` contains disallowed chars or exceeds {max_bytes} bytes"
        )));
    }
    let out = if trim {
        raw.trim().to_owned()
    } else {
        raw.to_owned()
    };
    if required && out.is_empty() {
        return Err(JudgeError::malformed(format!(
            "judge response required field `{field_name}` must not be empty"
        )));
    }
    Ok(out)
}

pub(crate) fn is_disallowed_wire_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{070F}'
                | '\u{08E2}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E01EF}'
        )
}
