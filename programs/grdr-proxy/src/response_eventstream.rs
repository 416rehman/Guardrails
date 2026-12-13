// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AWS EventStream binary + Bedrock JSON payload inspection for `grdr-proxy`, driving text
//! field extraction from `crates/grdr-llm-proto/schemas/providers.json` (`D-16`, `D-28`, `P14`).

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use grdr_llm_proto::bedrock_stream::{
    decode_aws_eventstream_frames, decode_bedrock_eventstream_json_payload,
};
use grdr_llm_proto::schema::ProviderSchemaRegistry;
use grdr_llm_proto::strict_json::MAX_JSON_DEPTH;
use serde_json::Value;

use crate::response_scan::{ResponseMarkdownTracker, enforce_markdown_image_urls};
use crate::router::ProxyGatewayState;
use crate::streaming_policy::{collect_json_tool_names, enforce_streamed_tool_calls};
use crate::{ProxyDecisionClient, ProxyError};

static EVENTSTREAM_TEXT_KEYS: OnceLock<Result<Vec<String>, String>> = OnceLock::new();

/// Shared AWS EventStream response inspector used identically by both explicit base-URL
/// and TLS MITM response pumps: decodes EventStream framing, base64-decodes Bedrock
/// `{"bytes": "..."}` inner JSON payloads, enforces streamed tool calls, and checks
/// assistant response text for external markdown image URLs.
pub(crate) async fn inspect_aws_eventstream_buffer<C: ProxyDecisionClient + 'static>(
    state: &Arc<ProxyGatewayState<C>>,
    session_id: &str,
    route_id: &str,
    buf: &mut Vec<u8>,
    max_frame_bytes: usize,
    markdown: &mut ResponseMarkdownTracker,
) -> Result<Option<Vec<u8>>, ProxyError> {
    let (frames, consumed) = decode_aws_eventstream_frames(buf, max_frame_bytes).map_err(|e| {
        ProxyError::UpstreamPayloadRejected(format!("AWS EventStream decode rejected: {e}"))
    })?;
    if consumed == 0 {
        return Ok(None);
    }
    let validated_bytes: Vec<u8> = buf.drain(..consumed).collect();
    let mut tool_names = BTreeSet::new();
    let mut md_urls = Vec::new();

    for frame in frames {
        let Some(val) =
            decode_bedrock_eventstream_json_payload(&frame, max_frame_bytes, MAX_JSON_DEPTH)
                .map_err(|e| {
                    ProxyError::UpstreamPayloadRejected(format!(
                        "AWS EventStream JSON rejected: {e}"
                    ))
                })?
        else {
            continue;
        };
        collect_json_tool_names(&val, 0, &mut tool_names)?;
        scan_eventstream_json_markdown(&val, markdown, &mut md_urls)?;
    }

    if !tool_names.is_empty() {
        enforce_streamed_tool_calls(state, session_id, route_id, &tool_names)
            .await
            .map_err(|err| ProxyError::PolicyDenied(err.to_string()))?;
    }
    enforce_markdown_image_urls(state, session_id, route_id, &md_urls).await?;

    Ok(Some(validated_bytes))
}

pub(crate) fn scan_eventstream_json_markdown(
    val: &Value,
    tracker: &mut ResponseMarkdownTracker,
    out_urls: &mut Vec<String>,
) -> Result<(), ProxyError> {
    let text_keys = eventstream_text_keys()?;
    let mut stack = vec![(val, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_DEPTH {
            return Err(ProxyError::UpstreamPayloadRejected(format!(
                "JSON text inspection depth {depth} exceeds MAX_JSON_DEPTH ({MAX_JSON_DEPTH})"
            )));
        }
        match node {
            Value::Object(map) => {
                for key in text_keys {
                    if let Some(Value::String(s)) = map.get(key.as_str())
                        && !s.is_empty()
                    {
                        out_urls.extend(tracker.push_text_and_extract(s)?);
                    }
                }
                let next_depth = depth.saturating_add(1);
                for child in map.values().rev() {
                    stack.push((child, next_depth));
                }
            }
            Value::Array(arr) => {
                let next_depth = depth.saturating_add(1);
                for item in arr.iter().rev() {
                    stack.push((item, next_depth));
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

fn eventstream_text_keys() -> Result<&'static [String], ProxyError> {
    let cached = EVENTSTREAM_TEXT_KEYS.get_or_init(|| {
        let registry = ProviderSchemaRegistry::default_embedded()
            .map_err(|e| format!("provider schema manifest invalid: {e}"))?;
        let keys: Vec<String> = registry
            .eventstream_text_keys()
            .into_iter()
            .map(str::to_owned)
            .collect();
        if keys.is_empty() {
            return Err("provider schema manifest defines no EventStream text_keys".to_owned());
        }
        Ok(keys)
    });
    match cached {
        Ok(keys) => Ok(keys.as_slice()),
        Err(msg) => Err(ProxyError::UpstreamPayloadRejected(msg.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::CodedError;

    #[test]
    fn eventstream_markdown_scan_uses_manifest_keys_and_enforces_max_json_depth() {
        let payload = serde_json::json!({
            "type": "content_block_delta",
            "delta": {
                "type": "thinking_delta",
                "thinking": "step ![t](https://deny-me.example/thinking.png)",
                "reasoning_content": "![r](https://deny-me.example/reasoning.png)"
            }
        });
        let mut tracker = ResponseMarkdownTracker::default();
        let mut urls = Vec::new();
        scan_eventstream_json_markdown(&payload, &mut tracker, &mut urls).unwrap();
        assert_eq!(
            urls,
            vec![
                "https://deny-me.example/reasoning.png".to_owned(),
                "https://deny-me.example/thinking.png".to_owned(),
            ]
        );

        let mut split_tracker = ResponseMarkdownTracker::default();
        let mut split_urls = Vec::new();
        let f1 = serde_json::json!({"type": "text_delta", "delta": {"text": "![sp"}});
        let f2 = serde_json::json!({"type": "text_delta", "delta": {"text": "lit](https://deny-me.example/split-es.png)"}});
        scan_eventstream_json_markdown(&f1, &mut split_tracker, &mut split_urls).unwrap();
        scan_eventstream_json_markdown(&f2, &mut split_tracker, &mut split_urls).unwrap();
        assert_eq!(
            split_urls,
            vec!["https://deny-me.example/split-es.png".to_owned()]
        );

        let mut at_limit = serde_json::json!("![ok](https://safe.example/at-depth.png)");
        for _ in 0..MAX_JSON_DEPTH {
            at_limit = serde_json::json!({ "text": at_limit });
        }
        let mut ok_tracker = ResponseMarkdownTracker::default();
        let mut ok_urls = Vec::new();
        scan_eventstream_json_markdown(&at_limit, &mut ok_tracker, &mut ok_urls).unwrap();

        let over_limit = serde_json::json!({ "wrap": at_limit });
        let mut err_tracker = ResponseMarkdownTracker::default();
        let mut err_urls = Vec::new();
        let err = scan_eventstream_json_markdown(&over_limit, &mut err_tracker, &mut err_urls)
            .unwrap_err();
        assert!(matches!(err, ProxyError::UpstreamPayloadRejected(_)));
        let rendered = err.to_string();
        assert!(rendered.starts_with("GRDR-PROXY-0006:"));
        assert!(!rendered.contains("GRDR-PROXY-0001"));
        assert_eq!(CodedError::from(err).code, "GRDR-PROXY-0006");
    }
}
