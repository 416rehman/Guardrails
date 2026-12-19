// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use grdr_proto::common::{AuditClass, served_methods};
use tower::ServiceExt as _;

use super::endpoints::{EndpointMethod, EndpointPlane, find_endpoint, rest_endpoints};
use super::openapi::build_openapi_document;
use super::tests::{operator_app, server_app};
use crate::aip::pagination::PageBounds;

const OPENAPI_ARTIFACT: &str = "../../sdk/openapi/grdr-v1.openapi.json";
const WRITE_ARTIFACT_ENV: &str = "GRDR_WRITE_OPENAPI";

fn artifact_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(OPENAPI_ARTIFACT)
}

fn sample_path(template: &str) -> String {
    let mut out = String::from("/v1");
    for (i, segment) in template.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        match segment.split_once('{') {
            Some((prefix, rest)) => {
                let suffix = rest.split_once('}').map_or("", |(_, s)| s);
                out.push_str(prefix);
                out.push_str("sample");
                out.push_str(suffix);
            }
            None => out.push_str(segment),
        }
    }
    out
}

fn request_for(method: EndpointMethod, uri: &str, token: &str) -> Request<Body> {
    let builder = Request::builder()
        .method(method.as_str().to_ascii_uppercase().as_str())
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("idempotency-key", "parity-probe");
    match method {
        EndpointMethod::Get | EndpointMethod::Delete => builder.body(Body::empty()).unwrap(),
        _ => builder
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap(),
    }
}

#[tokio::test]
async fn every_manifest_endpoint_is_mounted_on_the_router() {
    let console = server_app();
    let operator = operator_app();
    let endpoints = rest_endpoints().unwrap();
    let mut unmounted = Vec::new();
    for endpoint in endpoints {
        let uri = sample_path(&endpoint.path);
        for &plane in &endpoint.planes {
            let (app, token) = match plane {
                EndpointPlane::Operator => (&operator, "op-tok"),
                EndpointPlane::Public | EndpointPlane::Console | EndpointPlane::Device => {
                    (&console, "rest-tok")
                }
            };
            let resp = app
                .clone()
                .oneshot(request_for(endpoint.method, &uri, token))
                .await
                .unwrap();
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let route_missing = status == StatusCode::NOT_FOUND && body.is_empty();
            if route_missing || status == StatusCode::METHOD_NOT_ALLOWED {
                unmounted.push(format!(
                    "{:?} {} {} -> {status}",
                    plane,
                    endpoint.method.as_str(),
                    endpoint.path
                ));
            }
        }
    }
    assert!(
        unmounted.is_empty(),
        "manifest endpoints without a mounted route: {unmounted:?}"
    );
}

#[test]
fn openapi_artifact_matches_the_server_document() {
    let limits = grdr_schema::limits::load_embedded_limits().unwrap();
    let doc = build_openapi_document(PageBounds::from_limits(&limits.server.rest)).unwrap();
    let mut expected = serde_json::to_string_pretty(&doc).unwrap();
    expected.push('\n');
    let path = artifact_path();
    if std::env::var_os(WRITE_ARTIFACT_ENV).is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &expected).unwrap();
    }
    let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        on_disk == expected,
        "sdk/openapi/grdr-v1.openapi.json is stale; run `{WRITE_ARTIFACT_ENV}=1 cargo test -p grdr-server openapi_artifact` then `node sdk/tools/generate.mjs`"
    );
}

fn snake_case_name(pascal: &str) -> String {
    let mut out = String::with_capacity(pascal.len());
    for (idx, ch) in pascal.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn sensitive_read_rest_routes_match_proto_descriptors() {
    let endpoints = rest_endpoints().unwrap();
    for desc in served_methods().filter(|m| m.audit == AuditClass::SensitiveRead) {
        let snake = snake_case_name(desc.method);
        if let Some(ep) = endpoints.iter().find(|e| e.operation_id == snake) {
            assert_eq!(
                ep.rpc_method.as_deref(),
                Some(desc.path),
                "REST operation `{}` must link to SensitiveRead descriptor `{}`",
                ep.operation_id,
                desc.path
            );
            assert!(!ep.idempotent, "SensitiveRead REST route must not replay");
        }
    }

    for (method, path, expected_rpc) in [
        (
            Method::GET,
            "/v1/users",
            "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
        ),
        (
            Method::GET,
            "/v1/sessions",
            "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
        ),
        (
            Method::GET,
            "/v1/sessions/sess-1",
            "/grdr.api.activity.v1alpha1.SessionService/GetSession",
        ),
    ] {
        let ep = find_endpoint(&method, path).expect("endpoint exists");
        let desc = ep.method_descriptor().expect("descriptor linked");
        assert_eq!(desc.path, expected_rpc);
        assert_eq!(desc.audit, AuditClass::SensitiveRead);
    }
}

#[test]
fn manifest_confirm_classes_match_rest_routes_and_proto_descriptors() {
    use grdr_proto::common::ConfirmClass;

    let endpoints = rest_endpoints().unwrap();
    for ep in endpoints {
        if !matches!(ep.method, super::endpoints::EndpointMethod::Get) {
            assert!(
                ep.confirm.is_some(),
                "mutating endpoint `{}` must declare an explicit `confirm` rule",
                ep.operation_id
            );
        }
    }

    for op_id in [
        "guard",
        "ingest",
        "update_finding",
        "replay_rule",
        "check_policy_change",
        "simulate_policy_change",
        "create_webhook_endpoint",
        "send_test_webhook",
        "issue_step_up_challenge",
    ] {
        let ep = endpoints
            .iter()
            .find(|e| e.operation_id == op_id)
            .unwrap_or_else(|| panic!("missing endpoint `{op_id}`"));
        assert_eq!(ep.confirm_class(), ConfirmClass::None, "op `{op_id}`");
    }

    for op_id in [
        "create_containment",
        "release_containment",
        "delete_rule",
        "delete_deployment_key",
    ] {
        let ep = endpoints
            .iter()
            .find(|e| e.operation_id == op_id)
            .unwrap_or_else(|| panic!("missing endpoint `{op_id}`"));
        assert_eq!(ep.confirm_class(), ConfirmClass::Typed, "op `{op_id}`");
    }

    for ep in endpoints {
        if let Some(desc) = ep.method_descriptor()
            && !matches!(desc.confirm, ConfirmClass::Unspecified | ConfirmClass::None)
        {
            assert_eq!(
                ep.confirm_class(),
                desc.confirm,
                "REST operation `{}` must match RPC `{}` ConfirmClass",
                ep.operation_id,
                desc.path
            );
        }
    }
}
