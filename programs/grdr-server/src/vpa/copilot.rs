// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use grdr_integrations::{
    CopilotEnvPolicy, CopilotStudioRequest, handle_copilot_studio_webhook, jwt_key_id,
};
use grdr_model::Verdict;
use grdr_schema::json_scan::{JsonBounds, parse_json_bytes};
use jiff::Timestamp;
use serde_json::{Value, json};

use super::{Context, Refusal, VpaVendor, callout, internal, rejection};
use crate::store::AppState;

const UNKNOWN_ENVIRONMENT: &str = "unknown";
const MAX_ENVIRONMENT_ID_CHARS: usize = 128;

struct Analysis {
    tool_name: String,
    input_values: Value,
    environment_id: Option<String>,
    user_id: Option<String>,
}

fn parse_analysis(raw: &str, bounds: JsonBounds) -> Option<Analysis> {
    let Value::Object(obj) = parse_json_bytes(raw.as_bytes(), bounds).ok()? else {
        return None;
    };
    let tool_name = match obj.get("toolDefinition") {
        None | Some(Value::Null) => String::new(),
        Some(Value::Object(td)) => match td.get("name") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(name)) => name.clone(),
            _ => return None,
        },
        _ => return None,
    };
    let input_values = obj.get("inputValues").cloned().unwrap_or(Value::Null);
    let (environment_id, user_id) = match obj.get("conversationMetadata") {
        None | Some(Value::Null) => (None, None),
        Some(Value::Object(meta)) => {
            let env_id = match meta.get("environmentId") {
                None | Some(Value::Null) => None,
                Some(Value::String(id)) => Some(id.clone()),
                _ => return None,
            };
            let uid = match meta.get("user") {
                None | Some(Value::Null) => None,
                Some(Value::Object(user)) => match user.get("id") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(id)) => Some(id.clone()),
                    _ => return None,
                },
                _ => return None,
            };
            (env_id, uid)
        }
        _ => return None,
    };
    Some(Analysis {
        tool_name,
        input_values,
        environment_id,
        user_id,
    })
}

/// An environment id is a short run of letters, digits and hyphens; anything else is not one.
fn is_environment_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ENVIRONMENT_ID_CHARS
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
}

/// The policy this instance checks a call against, with the signing keys the provider publishes
/// for the token's `kid`.
async fn policy_for(
    state: &AppState,
    ctx: &Context,
    token: &str,
) -> Result<CopilotEnvPolicy, Refusal> {
    let VpaVendor::CopilotStudio {
        allowed_issuers,
        allowed_audiences,
        allowed_appids,
        ..
    } = &ctx.instance.spec.vendor
    else {
        return Err(Refusal(StatusCode::NOT_FOUND));
    };
    let (Some(kid), Some(cache)) = (jwt_key_id(token), ctx.instance.jwks.as_ref()) else {
        return Err(Refusal(StatusCode::UNAUTHORIZED));
    };
    let transport = ctx
        .worker
        .egress_policy_for_org(&ctx.org, Vec::new())
        .map_err(internal)?;
    let rs256_keys = cache
        .keys_for(&kid, &transport, Timestamp::now().as_second())
        .await
        .map_err(|e| rejection(&e))?;
    let spec = &ctx.instance.spec;
    let mut secrets = ctx
        .worker
        .resolve_secret_refs_cached(&ctx.org, &[&spec.pseudonym_key])
        .await
        .map_err(internal)?;
    let Some(pseudonym_key) = secrets.remove(&spec.pseudonym_key.key) else {
        tracing::error!("vendor hook pseudonym key is not provisioned");
        return Err(Refusal(StatusCode::SERVICE_UNAVAILABLE));
    };
    Ok(CopilotEnvPolicy {
        allowed_issuers: allowed_issuers.clone(),
        allowed_audiences: allowed_audiences.clone(),
        allowed_appids: allowed_appids.clone(),
        trusted_jwt_ed25519_keys: Default::default(),
        trusted_jwt_hs256_keys: Default::default(),
        trusted_jwt_rs256_keys: rs256_keys,
        pseudonym_key: pseudonym_key.into_bytes(),
        trusted_pack_keys: state.trusted_keys(),
        vendor_on_failure: spec.vendor_on_failure,
        shadow_mode: spec.shadow_mode,
    })
}

/// Answers Copilot Studio's endpoint check once the caller's token verifies.
pub(super) async fn validate(
    State(state): State<AppState>,
    Path(instance_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let ctx = match Context::open(&state, &instance_id) {
        Ok(ctx) => ctx,
        Err(refusal) => return refusal.into_response(),
    };
    let Some(token) = bearer(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match policy_for(&state, &ctx, token).await {
        Ok(policy) => {
            match grdr_integrations::verify_copilot_bearer(
                token,
                &policy,
                Timestamp::now().as_second(),
            ) {
                Ok(()) => Json(json!({ "isSuccessful": true, "status": "OK" })).into_response(),
                Err(err) => rejection(&err).into_response(),
            }
        }
        Err(refusal) => refusal.into_response(),
    }
}

pub(super) async fn analyze(
    State(state): State<AppState>,
    Path(instance_id): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let ctx = match Context::open(&state, &instance_id) {
        Ok(ctx) => ctx,
        Err(refusal) => return refusal.into_response(),
    };
    let Some(token) = bearer(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let policy = match policy_for(&state, &ctx, token).await {
        Ok(policy) => policy,
        Err(refusal) => return refusal.into_response(),
    };
    let now = Timestamp::now();
    if let Err(err) = grdr_integrations::verify_copilot_bearer(token, &policy, now.as_second()) {
        return rejection(&err).into_response();
    }
    if !state
        .organisation_directory
        .current(state.org_id())
        .is_ok_and(|org| {
            org.is_some_and(|o| o.state == crate::store::organisation::OrganisationState::Active)
        })
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(call) = parse_analysis(&body, JsonBounds::request(&state.limits.server.rest)) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let environment_id = call
        .environment_id
        .unwrap_or_else(|| UNKNOWN_ENVIRONMENT.to_owned());
    if !is_environment_id(&environment_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let input_values = call.input_values.to_string();
    let request = CopilotStudioRequest {
        instance_id: instance_id.clone(),
        environment_id,
        bearer_jwt: token.to_owned(),
        user_id: call.user_id,
        tool_definition_name: call.tool_name.clone(),
        input_values: input_values.clone(),
    };
    let packs = state.vpa_policy_packs().await;
    let mut answer = match handle_copilot_studio_webhook(&request, &policy, &packs, now) {
        Ok(answer) => answer,
        Err(err) => return rejection(&err).into_response(),
    };
    let allowed = answer.get("blockAction").and_then(Value::as_bool) == Some(false);
    if allowed && !policy.shadow_mode {
        let content = format!("{}: {input_values}", call.tool_name);
        match callout::tighten(&ctx, &content, Verdict::Allow).await {
            Ok(Verdict::Allow) => {}
            Ok(_) => {
                if let Some(fields) = answer.as_object_mut() {
                    fields.insert("blockAction".to_owned(), Value::Bool(true));
                    fields.insert("reasonCode".to_owned(), Value::String("callout".to_owned()));
                    fields.insert(
                        "reason".to_owned(),
                        Value::String("Blocked by an outside guardrail service".to_owned()),
                    );
                }
            }
            Err(err) => return internal(err).into_response(),
        }
    }
    Json(answer).into_response()
}
