// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Declarative sensitive-read auditing and request-id attribution for `/v1` REST routes.

use std::collections::BTreeMap;

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use grdr_proto::common::{AuditClass, ErrorClass, MethodDescriptor};
use serde_json::{Map, Value};

use crate::auth::AuthContext;
use crate::connect_codec::extract_request_id;
use crate::connect_error::{
    ApiError, ApiErrorInner, CODE_API_INTERNAL, ConnectCode, REQUEST_ID_HEADER, WireEncoding,
    encode_connect_error,
};
use crate::rpc::access::record_sensitive_read;
use crate::store::AppState;
use crate::store::access_audit::AccessChannel;

use super::endpoints::{EndpointSpec, find_endpoint};

#[derive(Clone, Debug)]
pub(super) struct RestRequestId(pub String);

pub(super) async fn request_id_middleware(mut request: Request<Body>, next: Next) -> Response {
    let request_id = extract_request_id(request.headers());
    request
        .extensions_mut()
        .insert(RestRequestId(request_id.clone()));
    let mut response = next.run(request).await;
    if !response.headers().contains_key(REQUEST_ID_HEADER)
        && let Ok(val) = HeaderValue::from_str(&request_id)
    {
        response
            .headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID_HEADER), val);
    }
    response
}

pub(super) async fn sensitive_read_audit_middleware(
    State(app): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Some(endpoint) = find_endpoint(request.method(), request.uri().path()) else {
        return next.run(request).await;
    };
    let Some(desc) = endpoint
        .method_descriptor()
        .filter(|d| d.audit == AuditClass::SensitiveRead)
    else {
        return next.run(request).await;
    };

    let request_id = request
        .extensions()
        .get::<RestRequestId>()
        .map(|id| id.0.clone())
        .unwrap_or_else(|| extract_request_id(request.headers()));
    let Some(auth) = request.extensions().get::<AuthContext>().cloned() else {
        let err = ApiError::unauthenticated(
            "Missing server authentication context.",
            "Authenticate via Bearer token before invoking this endpoint.",
        );
        return encode_connect_error(WireEncoding::Json, &request_id, &err);
    };
    let audit_request = build_audit_request(endpoint, &request);

    let response = next.run(request).await;
    if response.status() != StatusCode::OK {
        return response;
    }

    record_or_abort(&app, desc, &auth, &request_id, &audit_request, response).await
}

async fn record_or_abort(
    app: &AppState,
    desc: &'static MethodDescriptor,
    auth: &AuthContext,
    request_id: &str,
    audit_request: &Value,
    response: Response,
) -> Response {
    let (parts, body) = response.into_parts();
    let Ok(bytes) = to_bytes(body, usize::MAX).await else {
        let err = audit_internal_err("Response payload could not be buffered for access audit.");
        return encode_connect_error(WireEncoding::Json, request_id, &err);
    };
    let Ok(resp_json) = serde_json::from_slice::<Value>(&bytes) else {
        let err = audit_internal_err("Response payload could not be decoded for access audit.");
        return encode_connect_error(WireEncoding::Json, request_id, &err);
    };
    if let Err(err) = record_sensitive_read(
        app,
        desc,
        auth,
        Some(request_id),
        AccessChannel::Api,
        audit_request,
        &resp_json,
    ) {
        return encode_connect_error(WireEncoding::Json, request_id, &err);
    }
    Response::from_parts(parts, Body::from(bytes))
}

fn build_audit_request(endpoint: &EndpointSpec, request: &Request<Body>) -> Value {
    let mut fields: Map<String, Value> = endpoint.path_param_values(request.uri().path());
    if let Some(query) = request.uri().query()
        && !query.is_empty()
    {
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if !key.is_empty() && !value.is_empty() {
                fields.insert(key.into_owned(), Value::String(value.into_owned()));
            }
        }
    }
    Value::Object(fields)
}

fn audit_internal_err(message: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::Internal,
        grdr_code: CODE_API_INTERNAL.into(),
        reason: "ACCESS_AUDIT_FAILED".into(),
        class: ErrorClass::Internal,
        message: message.into(),
        fix: "Inspect server audit store and retry.".into(),
        metadata: BTreeMap::new(),
    })
}
