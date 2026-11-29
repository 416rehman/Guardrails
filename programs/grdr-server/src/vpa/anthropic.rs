// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use grdr_integrations::{AnthropicHookRequest, handle_anthropic_inference_hook};
use grdr_model::Verdict;
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Context, VpaVendor, callout, internal, rejection};
use crate::store::AppState;
use crate::store::outbox::tuning::tuning;

const DENY_REASON: &str = "Blocked by an outside guardrail service";
const COMMAND_KEYS: [&str; 4] = ["command", "file_path", "path", "url"];

#[derive(Deserialize)]
struct Frame {
    #[serde(default)]
    actor: Option<Actor>,
    #[serde(default)]
    tool_call: Option<ToolCall>,
    #[serde(default)]
    messages: Vec<Message>,
}

#[derive(Deserialize)]
struct Actor {
    #[serde(default)]
    email_address: Option<String>,
}

#[derive(Deserialize)]
struct ToolCall {
    name: String,
    #[serde(default)]
    input: Value,
}

#[derive(Deserialize)]
struct Message {
    #[serde(default)]
    content: Value,
}

/// What the check looks at: the tool call if the frame has one, else the newest message.
fn subject(frame: &Frame) -> (Option<String>, String, bool) {
    if let Some(call) = &frame.tool_call {
        let target = COMMAND_KEYS
            .iter()
            .find_map(|key| call.input.get(*key).and_then(Value::as_str))
            .map_or_else(|| call.input.to_string(), ToOwned::to_owned);
        return (Some(call.name.clone()), target, false);
    }
    let prompt = frame
        .messages
        .last()
        .map_or_else(String::new, |m| match &m.content {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        });
    (None, prompt, true)
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

pub(super) async fn inference_hook(
    State(state): State<AppState>,
    Path(instance_id): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let ctx = match Context::open(&state, &instance_id) {
        Ok(ctx) => ctx,
        Err(refusal) => return refusal.into_response(),
    };
    let VpaVendor::AnthropicInferenceHooks { signing_secret } = &ctx.instance.spec.vendor else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (Some(webhook_id), Some(timestamp), Some(signature)) = (
        header(&headers, "webhook-id"),
        header(&headers, "webhook-timestamp").and_then(|v| v.parse::<i64>().ok()),
        header(&headers, "webhook-signature"),
    ) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(frame) = serde_json::from_str::<Frame>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let spec = &ctx.instance.spec;
    let secrets = match ctx
        .worker
        .resolve_secret_refs_cached(&ctx.org, &[signing_secret, &spec.pseudonym_key])
        .await
    {
        Ok(secrets) => secrets,
        Err(err) => return internal(err).into_response(),
    };
    let (Some(hmac_secret), Some(pseudonym_key)) = (
        secrets.get(&signing_secret.key),
        secrets.get(&spec.pseudonym_key.key),
    ) else {
        tracing::error!(instance = %instance_id, "vendor hook secrets are not provisioned");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let (tool_name, target, is_prompt) = subject(&frame);
    let request = AnthropicHookRequest {
        instance_id: instance_id.clone(),
        webhook_id: webhook_id.to_owned(),
        webhook_timestamp_secs: timestamp,
        webhook_signature: signature.to_owned(),
        actor_email: frame.actor.and_then(|a| a.email_address),
        tool_name,
        target_or_prompt: target.clone(),
        is_prompt,
    };
    let (packs, keys) = (state.inner.read().await.packs.clone(), state.trusted_keys());
    let verdict = match handle_anthropic_inference_hook(
        &request,
        &body,
        hmac_secret.as_bytes(),
        pseudonym_key.as_bytes(),
        &packs,
        &keys,
        spec.shadow_mode,
        spec.vendor_on_failure,
        &ctx.instance.tracker,
        Timestamp::now(),
    ) {
        Ok(verdict) => verdict,
        Err(err) => return rejection(&err).into_response(),
    };
    let allowed = verdict.get("action").and_then(Value::as_str) == Some("allow");
    if !allowed || spec.shadow_mode {
        return Json(verdict).into_response();
    }
    let Ok(limits) = tuning().map(|t| &t.integrations) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let deny_reason: String = DENY_REASON
        .chars()
        .take(limits.deny_reason_max_chars)
        .collect();
    match callout::tighten(&ctx, &target, Verdict::Allow).await {
        Ok(Verdict::Allow) => Json(verdict).into_response(),
        Ok(_) => Json(json!({
            "action": "deny",
            "deny_reason": deny_reason,
        }))
        .into_response(),
        Err(err) => internal(err).into_response(),
    }
}
