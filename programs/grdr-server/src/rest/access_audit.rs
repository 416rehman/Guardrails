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
use crate::rpc::activity_reads::record_sensitive_read_with_access_audit;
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
    if let Err(err) = record_sensitive_read_with_access_audit(
        app,
        desc,
        auth,
        Some(request_id),
        AccessChannel::Api,
        audit_request,
        &resp_json,
    )
    .await
    {
        return encode_connect_error(WireEncoding::Json, request_id, &err);
    }
    Response::from_parts(parts, Body::from(bytes))
}

// Insert query parameters before path parameters and skip colliding aliases so
// lower_camel lookup in rpc/access.rs cannot shadow the route identifier.
pub(super) fn build_audit_request(endpoint: &EndpointSpec, request: &Request<Body>) -> Value {
    let path_params = endpoint.path_parameters();
    let mut fields = Map::new();
    if let Some(query) = request.uri().query()
        && !query.is_empty()
    {
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if !key.is_empty() && !value.is_empty() && !is_path_param_alias(&path_params, &key) {
                fields.insert(key.into_owned(), Value::String(value.into_owned()));
            }
        }
    }
    fields.extend(endpoint.path_param_values(request.uri().path()));
    Value::Object(fields)
}

fn is_path_param_alias(path_params: &[&str], key: &str) -> bool {
    let key_snake = snake_case_key(key);
    let key_camel = lower_camel_key(key);
    path_params.iter().any(|&param| {
        key == param
            || key_snake == param
            || key_camel == param
            || key_snake == snake_case_key(param)
            || key_camel == lower_camel_key(param)
    })
}

fn snake_case_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_uppercase() {
            if !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn lower_camel_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut upper = false;
    for ch in raw.chars() {
        if ch == '_' {
            upper = !out.is_empty();
        } else if upper {
            out.extend(ch.to_uppercase());
            upper = false;
        } else if out.is_empty() {
            out.extend(ch.to_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Method;
    use serde_json::json;

    use crate::auth::{AuthPlane, ConfirmAssertion};
    use crate::routes::rest::endpoints::parse_manifest;
    use crate::store::StorageBackend;

    #[test]
    fn query_params_cannot_override_declared_path_parameters() {
        let endpoint = find_endpoint(&Method::GET, "/v1/sessions/sess-actual").unwrap();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/sessions/sess-actual?id=sess-other&page_size=25")
            .body(Body::empty())
            .unwrap();
        let built = build_audit_request(endpoint, &req);
        assert_eq!(built["id"], "sess-actual");
        assert_eq!(built["page_size"], "25");

        let encoded = Request::builder()
            .method(Method::GET)
            .uri("/sessions/sess%2042?%69%64=sess-other&page_size=10")
            .body(Body::empty())
            .unwrap();
        let built_encoded = build_audit_request(endpoint, &encoded);
        assert_eq!(built_encoded["id"], "sess 42");
        assert_eq!(built_encoded["page_size"], "10");
    }

    #[test]
    fn camel_and_snake_aliases_of_declared_path_params_are_skipped() {
        let snake_manifest = parse_manifest(
            r#"{"schema_version":1,"endpoints":[{"operation_id":"switch_org","method":"post","path":"/orgs/{org_id}","summary":"Switch org","permission":"delegation.use","rpc_method":"/grdr.api.surfaces.v1alpha1.SurfaceService/SwitchProviderOrg"}]}"#,
        )
        .unwrap();
        let snake_ep = &snake_manifest[0];
        let req = Request::builder()
            .method(Method::POST)
            .uri("/orgs/org-actual?orgId=org-other&org_id=org-other2&OrgId=org-other3&reason=support&page_size=15")
            .body(Body::empty())
            .unwrap();
        let audit_req = build_audit_request(snake_ep, &req);
        assert_eq!(audit_req["org_id"], "org-actual");
        assert_eq!(audit_req["reason"], "support");
        assert_eq!(audit_req["page_size"], "15");
        assert!(audit_req.get("orgId").is_none());
        assert!(audit_req.get("OrgId").is_none());

        let state = AppState::init(StorageBackend::Memory, false).unwrap();
        let auth = AuthContext {
            principal_id: "admin@alpha.example".into(),
            tenant_id: "org-alpha".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["owner".into()],
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::ConfirmedIntent,
        };
        let desc = snake_ep.method_descriptor().unwrap();
        crate::rpc::access::record_sensitive_read(
            &state,
            desc,
            &auth,
            Some("req_org_snake"),
            AccessChannel::Api,
            &audit_req,
            &json!({ "ok": true }),
        )
        .unwrap();
        let records = state.access_records("org-alpha").unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].target, "org-actual");

        let camel_manifest = parse_manifest(
            r#"{"schema_version":1,"endpoints":[{"operation_id":"switch_org_camel","method":"post","path":"/orgs/{orgId}","summary":"Switch org","permission":"delegation.use","rpc_method":"/grdr.api.surfaces.v1alpha1.SurfaceService/SwitchProviderOrg"}]}"#,
        )
        .unwrap();
        let camel_ep = &camel_manifest[0];
        let camel_req = Request::builder()
            .method(Method::POST)
            .uri("/orgs/org-camel-actual?org_id=org-other&orgId=org-other2&OrgId=org-other3&page_size=20")
            .body(Body::empty())
            .unwrap();
        let camel_audit = build_audit_request(camel_ep, &camel_req);
        assert_eq!(camel_audit["orgId"], "org-camel-actual");
        assert_eq!(camel_audit["page_size"], "20");
        assert!(camel_audit.get("org_id").is_none());
        assert!(camel_audit.get("OrgId").is_none());
    }

    #[test]
    fn collection_query_params_are_preserved_when_no_path_params_collide() {
        let endpoint = find_endpoint(&Method::GET, "/v1/users").unwrap();
        let req = Request::builder()
            .method(Method::GET)
            .uri("/users?page_size=10&filter=state%3D%22ACTIVE%22&empty=")
            .body(Body::empty())
            .unwrap();
        let built = build_audit_request(endpoint, &req);
        assert_eq!(built["page_size"], "10");
        assert_eq!(built["filter"], "state=\"ACTIVE\"");
        assert!(built.get("empty").is_none());
    }
}
