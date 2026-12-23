// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod access_audit;
pub mod authz;
mod authz_confirm;
pub mod collections;
pub mod collections_ops;
pub mod endpoints;
mod endpoints_match;
pub mod etag;
pub mod guard;
pub mod idempotency;
pub mod json_scan;
pub mod openapi;
pub mod policy_rest;
pub mod rate_limit;
pub mod response_rest;
pub mod route_table;
pub mod webhook_feed;
pub mod webhook_handlers;
pub mod webhook_signing;
pub mod webhook_ssrf;
pub mod webhooks;

#[cfg(test)]
mod concurrency_tests;
#[cfg(test)]
mod durability_tests;
#[cfg(test)]
mod endpoint_parity_tests;
#[cfg(test)]
mod sensitive_read_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod write_realm_tests;

use axum::RequestExt as _;
use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};

use crate::auth::{
    AuthContext, AuthLayerState, AuthPlane, require_console_auth, require_dedicated_operator_auth,
};
use crate::store::AppState;

use endpoints::{
    EndpointPlane, find_endpoint, find_endpoint_on, path_served_on, requires_idempotency_key,
    traffic_class,
};
use etag::source_collection;
use idempotency::{
    IdempotencyCache, IdempotencyLookup, idempotency_error_response, replay_response, set_no_store,
};
use rate_limit::{TenantRateLimiter, attach_rate_limit_headers, rate_limited_response};

pub use openapi::BrandInfo;
pub use webhooks::WebhookStore;

/// Decodes REST JSON request bodies using the shared descriptor-backed proto3 JSON
/// validator (`server_pre_941_compat`), supporting canonical and `(wire_name)` enums while
/// rejecting unknown fields. Invoked after authorization and lock checks.
#[allow(clippy::result_large_err)]
pub fn decode_rest_proto_json<M>(bytes: &[u8], max_json_depth: usize) -> Result<M, Response>
where
    M: grdr_proto::buffa::Message
        + grdr_proto::buffa::MessageName
        + serde::de::DeserializeOwned
        + Default,
{
    grdr_proto::proto3_json::decode_proto3_json_slice::<M>(
        bytes,
        grdr_proto::proto3_json::ProtoJsonOptions::server_pre_941_compat()
            .with_max_depth(max_json_depth),
    )
    .map_err(|err| {
        super::gitops::api_error_json_response(&crate::connect_error::ApiError::invalid_argument(
            crate::connect_error::CODE_API_BAD_REQUEST,
            "INVALID_JSON_PAYLOAD",
            format!("Invalid REST JSON payload: {err}"),
            "Verify request JSON fields against the service schema.",
        ))
    })
}

pub fn public_v1_router() -> Router<AppState> {
    Router::new().nest("/v1", route_table::mount_plane(EndpointPlane::Public))
}

pub fn device_v1_router() -> Router<AppState> {
    Router::new().nest("/v1", route_table::mount_plane(EndpointPlane::Device))
}

pub(crate) fn v1_router_with_guard(
    auth_state: AuthLayerState,
    cell_guard: Option<crate::router::CellGuard>,
) -> Router<AppState> {
    let inner = attach_v1_layers(
        route_table::mount_plane(EndpointPlane::Console).route_layer(
            middleware::from_fn_with_state(auth_state.app.clone(), authz::rest_confirm_middleware),
        ),
        &auth_state,
    );
    let guarded = match cell_guard {
        Some(guard) => guard.wrap_route_layer(inner),
        None => inner,
    };
    let protected = guarded.route_layer(middleware::from_fn_with_state(
        auth_state,
        require_console_auth,
    ));

    Router::new().nest("/v1", protected)
}

pub fn operator_v1_router(auth_state: AuthLayerState) -> Router<AppState> {
    let protected = attach_v1_layers(
        route_table::mount_plane(EndpointPlane::Operator).route_layer(
            middleware::from_fn_with_state(
                auth_state.app.clone(),
                authz::operator_confirm_middleware,
            ),
        ),
        &auth_state,
    )
    .route_layer(middleware::from_fn_with_state(
        auth_state,
        require_dedicated_operator_auth,
    ));

    Router::new().nest("/v1", protected)
}

fn attach_v1_layers(router: Router<AppState>, auth_state: &AuthLayerState) -> Router<AppState> {
    router
        .layer(Extension(auth_state.clone()))
        .layer(middleware::from_fn_with_state(
            auth_state.app.clone(),
            access_audit::sensitive_read_audit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            auth_state.app.clone(),
            if_match_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            auth_state.app.clone(),
            idempotency_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            auth_state.app.clone(),
            rate_limit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            auth_state.app.clone(),
            permission_middleware,
        ))
        .layer(middleware::from_fn(validate_path_encoding_middleware))
        .layer(middleware::from_fn(access_audit::request_id_middleware))
}

async fn validate_path_encoding_middleware(request: Request<Body>, next: Next) -> Response {
    if endpoints::validate_path_encoding(request.uri().path()).is_err() {
        return authz::reject_pre_execution(&endpoints::invalid_path_encoding_err());
    }
    next.run(request).await
}

/// Every operation runs only when the caller may exercise the catalogue permission its manifest
/// entry names; an operation the manifest does not describe for the caller's plane is refused.
async fn permission_middleware(
    State(app): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Some(auth) = request.extensions().get::<AuthContext>() else {
        return idempotency_error_response(
            "UNAUTHENTICATED",
            StatusCode::UNAUTHORIZED,
            "Authentication context required.",
        );
    };
    let own_plane = match auth.plane {
        AuthPlane::Console => EndpointPlane::Console,
        AuthPlane::Operator => EndpointPlane::Operator,
        AuthPlane::Device => EndpointPlane::Device,
    };
    let Some(endpoint) = find_endpoint_on(own_plane, request.method(), request.uri().path()) else {
        if path_served_on(own_plane, request.uri().path()) {
            return idempotency_error_response(
                "METHOD_NOT_ALLOWED",
                StatusCode::METHOD_NOT_ALLOWED,
                "This path does not accept that method.",
            );
        }
        return idempotency_error_response(
            "OPERATION_NOT_FOUND",
            StatusCode::NOT_FOUND,
            "No operation is declared for this method and path.",
        );
    };
    let permissions = endpoint.permissions_for(own_plane);
    if permissions.is_empty() {
        return idempotency_error_response(
            "PERMISSION_UNDECLARED",
            StatusCode::FORBIDDEN,
            "This operation names no permission, so it is refused.",
        );
    }
    if let Err(err) = require_any_endpoint_capability(&app, auth, &permissions) {
        return crate::routes::gitops::api_error_json_response(&err);
    }
    next.run(request).await
}

fn require_any_endpoint_capability(
    app: &AppState,
    auth: &AuthContext,
    permissions: &[&str],
) -> Result<(), crate::connect_error::ApiError> {
    let mut best_err: Option<crate::connect_error::ApiError> = None;
    for permission in permissions {
        match crate::access::require_route_capability(app, auth, permission) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let replace = match &best_err {
                    None => true,
                    Some(prev) => {
                        prev.reason() == "PERMISSION_DENIED" && err.reason() != "PERMISSION_DENIED"
                    }
                };
                if replace {
                    best_err = Some(err);
                }
            }
        }
    }
    Err(best_err.unwrap_or_else(|| {
        crate::connect_error::ApiError::new(crate::connect_error::ApiErrorInner {
            code: crate::connect_error::ConnectCode::PermissionDenied,
            grdr_code: grdr_model::error::CODE_POLICY_DENIED.into(),
            reason: "PERMISSION_DENIED".into(),
            class: grdr_proto::common::ErrorClass::Permission,
            message: "This operation requires a declared catalogue permission.".into(),
            fix: "Assign a role that grants one of the operation's permissions.".into(),
            metadata: std::collections::BTreeMap::new(),
        })
    }))
}
/// AIP-154, as on the Connect API: a mutation of a resource with an etag runs under its
/// collection's write lock, is refused when its `If-Match` names an older write revision, and
/// moves the write revision on when it succeeds.
async fn if_match_middleware(
    State(app): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if request.method() == axum::http::Method::GET
        || crate::confirm::is_preview_request(request.headers())
    {
        return next.run(request).await;
    }
    let source = find_endpoint(request.method(), request.uri().path()).and_then(|e| e.etag);
    let auth = request.extensions().get::<AuthContext>().cloned();
    let (Some(source), Some(auth)) = (source, auth) else {
        return next.run(request).await;
    };
    let (collection, _) = source_collection(source);
    let realm = app.write_realm(auth.plane);
    let _write_lock = realm.lock(&auth.tenant_id, collection).await;
    if let Err(err) =
        crate::rpc::contract::if_match_holds(realm, &auth.tenant_id, collection, request.headers())
    {
        return authz::reject_pre_execution(&err);
    }
    let response = next.run(request).await;
    if response.status().is_success()
        && let Err(err) = realm.advance(&auth.tenant_id, collection)
    {
        tracing::error!(code = %err.code, "write revision not advanced");
    }
    response
}

async fn rate_limit_middleware(
    State(app): State<AppState>,
    Extension(limiter): Extension<TenantRateLimiter>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Some(auth) = request.extensions().get::<AuthContext>().cloned() else {
        return idempotency_error_response(
            "UNAUTHENTICATED",
            StatusCode::UNAUTHORIZED,
            "Authentication context required.",
        );
    };
    let path = request.uri().path();
    let class = traffic_class(request.method(), path);
    let window_secs =
        i64::try_from(app.limits.server.rest.rate_limit_window_secs).unwrap_or(i64::MAX);
    let decision = limiter
        .check(&auth.tenant_id, &auth.principal_id, class)
        .await;
    if !decision.allowed {
        return rate_limited_response(&decision, window_secs);
    }
    let mut response = next.run(request).await;
    attach_rate_limit_headers(response.headers_mut(), &decision, window_secs);
    response
}

fn storage_unavailable() -> Response {
    idempotency_error_response(
        "IDEMPOTENCY_STORE_UNAVAILABLE",
        StatusCode::SERVICE_UNAVAILABLE,
        "The idempotency store could not be read; the request was not processed.",
    )
}

async fn idempotency_middleware(
    State(app): State<AppState>,
    Extension(cache): Extension<IdempotencyCache>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let no_store = find_endpoint(&method, &path).is_some_and(endpoints::EndpointSpec::is_no_store);
    if !requires_idempotency_key(&method, &path)
        || crate::confirm::is_preview_request(request.headers())
    {
        let mut response = next.run(request).await;
        if no_store {
            set_no_store(response.headers_mut());
        }
        return response;
    }

    let Some(idem_key) = request
        .headers()
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
    else {
        return idempotency_error_response(
            "IDEMPOTENCY_KEY_MISSING",
            StatusCode::BAD_REQUEST,
            "Mutating REST requests require an Idempotency-Key header.",
        );
    };

    let Some(auth) = request.extensions().get::<AuthContext>().cloned() else {
        return idempotency_error_response(
            "UNAUTHENTICATED",
            StatusCode::UNAUTHORIZED,
            "Authentication context required.",
        );
    };
    let Ok(canonical_path) = endpoints::canonical_idempotency_path(&path) else {
        return authz::reject_pre_execution(&endpoints::invalid_path_encoding_err());
    };
    let composite = IdempotencyCache::composite_key(
        &auth.tenant_id,
        &auth.principal_id,
        method.as_str(),
        &canonical_path,
        &idem_key,
    );

    let (parts, body) = request.with_limited_body().into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        return idempotency_error_response(
            "BODY_TOO_LARGE",
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request body exceeded max size.",
        );
    };

    match cache.begin(&auth.tenant_id, &composite, &bytes).await {
        IdempotencyLookup::InFlight => {
            return idempotency_error_response(
                "REQUEST_IN_FLIGHT",
                StatusCode::CONFLICT,
                "Another request with the same Idempotency-Key is currently in flight.",
            );
        }
        IdempotencyLookup::PayloadConflict => {
            return idempotency_error_response(
                "IDEMPOTENCY_KEY_REUSED",
                StatusCode::UNPROCESSABLE_ENTITY,
                "Idempotency-Key was reused with a different request payload.",
            );
        }
        IdempotencyLookup::QuotaExceeded => {
            return idempotency_error_response(
                "IDEMPOTENCY_QUOTA_EXCEEDED",
                StatusCode::TOO_MANY_REQUESTS,
                "Too many requests are awaiting completion for this tenant.",
            );
        }
        IdempotencyLookup::Unavailable => return storage_unavailable(),
        IdempotencyLookup::Replay {
            status,
            content_type,
            body,
        } => {
            return replay_response(status, content_type, body);
        }
        IdempotencyLookup::NoStoreReplay { .. } => {
            let mut response = idempotency_error_response(
                "IDEMPOTENCY_REPLAY_REDACTED",
                StatusCode::PRECONDITION_FAILED,
                "This request already succeeded with this Idempotency-Key, and its one-time secret response cannot be shown again.",
            );
            set_no_store(response.headers_mut());
            return response;
        }
        IdempotencyLookup::Miss => {}
    }

    let rebuilt = Request::from_parts(parts, Body::from(bytes.clone()));
    let response = next.run(rebuilt).await;
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let (resp_parts, resp_body) = response.into_parts();
    let Ok(resp_bytes) = axum::body::to_bytes(resp_body, usize::MAX).await else {
        if cache.abort(&auth.tenant_id, &composite).await.is_err() {
            return storage_unavailable();
        }
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let too_large =
        !no_store && resp_bytes.len() > app.limits.server.rpc.idempotency_body_max_bytes;
    let pre_execution_rejected = resp_parts
        .extensions
        .get::<authz::PreExecutionRejection>()
        .is_some();
    let abort = status.is_server_error()
        || pre_execution_rejected
        || too_large
        || (no_store && !status.is_success());
    let recorded = if abort {
        let freed = cache.abort(&auth.tenant_id, &composite).await;
        if too_large {
            Err(())
        } else {
            freed.map_err(|_| ())
        }
    } else if no_store {
        cache
            .finish_no_store(&auth.tenant_id, &composite, &bytes, status.as_u16())
            .await
            .map_err(|_| ())
    } else {
        cache
            .finish(
                &auth.tenant_id,
                &composite,
                &bytes,
                status.as_u16(),
                content_type,
                &resp_bytes,
            )
            .await
            .map_err(|_| ())
    };
    let mut response = Response::from_parts(resp_parts, Body::from(resp_bytes));
    if no_store {
        set_no_store(response.headers_mut());
    }
    if recorded.is_err() {
        response.headers_mut().insert(
            "idempotency-record-failed",
            header::HeaderValue::from_static("true"),
        );
    }
    response
}
