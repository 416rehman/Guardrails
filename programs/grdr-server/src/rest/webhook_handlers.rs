// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::auth::AuthContext;
use crate::store::AppState;

use super::super::gitops::api_error_json_response;
use super::authz::{AssuranceRule, RestPolicy, authorize_rest};
use super::etag::{expected_version, with_etag};
use super::webhook_feed::ChangeFeedQuery;
use super::webhook_ssrf::deliver_webhook_ssrf_safe;
use super::webhooks::{
    CreateWebhookEndpointRequest, PublicWebhookEndpoint, UpdateWebhookEndpointRequest, WebhookStore,
};

fn endpoint_response(
    endpoint: PublicWebhookEndpoint,
    secret: Option<String>,
    include_secret: bool,
) -> Response {
    let version = endpoint.version;
    let body = if include_secret {
        json!({ "endpoint": endpoint, "secret": secret })
    } else {
        json!({ "endpoint": endpoint })
    };
    with_etag((StatusCode::OK, Json(body)).into_response(), version)
}

pub async fn list_endpoints(
    Extension(webhooks): Extension<WebhookStore>,
    Extension(auth): Extension<AuthContext>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, RestPolicy::read("webhooks:read")) {
        return api_error_json_response(&err);
    }
    match webhooks.list_endpoints(&auth.tenant_id).await {
        Ok(endpoints) => (StatusCode::OK, Json(json!({ "endpoints": endpoints }))).into_response(),
        Err(err) => api_error_json_response(&err),
    }
}

pub async fn create_endpoint(
    Extension(webhooks): Extension<WebhookStore>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<CreateWebhookEndpointRequest>,
) -> Response {
    if let Err(err) = authorize_rest(
        &auth,
        RestPolicy::human_write("webhooks:write", AssuranceRule::None),
    ) {
        return api_error_json_response(&err);
    }
    let (endpoint, secret) = match webhooks.create_endpoint(&auth.tenant_id, req).await {
        Ok(created) => created,
        Err(err) => return api_error_json_response(&err),
    };
    if let Err(err) = webhooks
        .append_change_event(
            &auth.tenant_id,
            "webhook.endpoint.created",
            json!({ "endpointId": endpoint.id }),
        )
        .await
    {
        return api_error_json_response(&err);
    }
    endpoint_response(endpoint, secret, true)
}

pub async fn get_endpoint(
    Extension(webhooks): Extension<WebhookStore>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, RestPolicy::read("webhooks:read")) {
        return api_error_json_response(&err);
    }
    match webhooks.get_endpoint(&auth.tenant_id, &id).await {
        Ok(ep) => endpoint_response(ep, None, false),
        Err(err) => api_error_json_response(&err),
    }
}

pub async fn update_endpoint(
    Extension(webhooks): Extension<WebhookStore>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UpdateWebhookEndpointRequest>,
) -> Response {
    if let Err(err) = authorize_rest(
        &auth,
        RestPolicy::human_write("webhooks:write", AssuranceRule::Confirmed),
    ) {
        return api_error_json_response(&err);
    }
    let expected = match expected_version(&headers) {
        Ok(expected) => expected,
        Err(err) => return api_error_json_response(&err),
    };
    let endpoint = match webhooks
        .update_endpoint(&auth.tenant_id, &id, req, expected)
        .await
    {
        Ok(updated) => updated,
        Err(err) => return api_error_json_response(&err),
    };
    if let Err(err) = webhooks
        .append_change_event(
            &auth.tenant_id,
            "webhook.endpoint.updated",
            json!({ "endpointId": endpoint.id }),
        )
        .await
    {
        return api_error_json_response(&err);
    }
    endpoint_response(endpoint, None, false)
}

pub async fn delete_endpoint(
    Extension(webhooks): Extension<WebhookStore>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = authorize_rest(
        &auth,
        RestPolicy::human_write("webhooks:write", AssuranceRule::Confirmed),
    ) {
        return api_error_json_response(&err);
    }
    let expected = match expected_version(&headers) {
        Ok(expected) => expected,
        Err(err) => return api_error_json_response(&err),
    };
    if let Err(err) = webhooks
        .delete_endpoint(&auth.tenant_id, &id, expected)
        .await
    {
        return api_error_json_response(&err);
    }
    if let Err(err) = webhooks
        .append_change_event(
            &auth.tenant_id,
            "webhook.endpoint.deleted",
            json!({ "endpointId": id }),
        )
        .await
    {
        return api_error_json_response(&err);
    }
    (StatusCode::OK, Json(json!({ "deleted": true, "id": id }))).into_response()
}

pub async fn dispatch_endpoint_action(
    State(state): State<AppState>,
    Extension(webhooks): Extension<WebhookStore>,
    Extension(auth): Extension<AuthContext>,
    Path(action_path): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some((id, action)) = action_path.split_once(':') else {
        return (StatusCode::NOT_FOUND, Json(json!({ "code": "not_found" }))).into_response();
    };
    match action {
        "rotate-key" => rotate_key(&webhooks, &auth, id, &headers).await,
        "send-test" => {
            send_test(
                &webhooks,
                &auth,
                id,
                state.limits.server.rest.webhook_timeout_ms,
            )
            .await
        }
        _ => (StatusCode::NOT_FOUND, Json(json!({ "code": "not_found" }))).into_response(),
    }
}

async fn rotate_key(
    webhooks: &WebhookStore,
    auth: &AuthContext,
    id: &str,
    headers: &HeaderMap,
) -> Response {
    if let Err(err) = authorize_rest(
        auth,
        RestPolicy::human_write("webhooks:write", AssuranceRule::Confirmed),
    ) {
        return api_error_json_response(&err);
    }
    let expected = match expected_version(headers) {
        Ok(expected) => expected,
        Err(err) => return api_error_json_response(&err),
    };
    let (ep, secret) = match webhooks.rotate_key(&auth.tenant_id, id, expected).await {
        Ok(rotated) => rotated,
        Err(err) => return api_error_json_response(&err),
    };
    if let Err(err) = webhooks
        .append_change_event(
            &auth.tenant_id,
            "webhook.endpoint.key_rotated",
            json!({ "endpointId": ep.id }),
        )
        .await
    {
        return api_error_json_response(&err);
    }
    endpoint_response(ep, secret, true)
}

async fn send_test(
    webhooks: &WebhookStore,
    auth: &AuthContext,
    id: &str,
    timeout_ms: u64,
) -> Response {
    if let Err(err) = authorize_rest(
        auth,
        RestPolicy::human_write("webhooks:write", AssuranceRule::None),
    ) {
        return api_error_json_response(&err);
    }
    let (url, signed) = match webhooks
        .prepare_signed_test_delivery(&auth.tenant_id, id)
        .await
    {
        Ok(v) => v,
        Err(err) => return api_error_json_response(&err),
    };
    let delivery = deliver_webhook_ssrf_safe(&url, &signed, timeout_ms).await;
    let (delivered, status_opt) = match &delivery {
        Ok(code) => ((200..300).contains(code), Some(*code)),
        Err(_) => (false, None),
    };
    let next_state = match webhooks
        .record_delivery_status(&auth.tenant_id, id, status_opt)
        .await
    {
        Ok(state) => state,
        Err(err) => return api_error_json_response(&err),
    };
    (
        StatusCode::OK,
        Json(json!({
            "delivered": delivered,
            "httpStatus": status_opt,
            "endpointState": next_state,
            "webhookId": signed.webhook_id,
        })),
    )
        .into_response()
}

pub async fn get_change_feed(
    Extension(webhooks): Extension<WebhookStore>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ChangeFeedQuery>,
) -> Response {
    if let Err(err) = authorize_rest(&auth, RestPolicy::read("webhooks:read")) {
        return api_error_json_response(&err);
    }
    let after = query
        .cursor
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    match webhooks
        .read_change_feed(&auth.tenant_id, after, query.limit)
        .await
    {
        Ok((events, next_cursor)) => (
            StatusCode::OK,
            Json(json!({
                "events": events,
                "nextCursor": next_cursor,
            })),
        )
            .into_response(),
        Err(err) => api_error_json_response(&err),
    }
}
