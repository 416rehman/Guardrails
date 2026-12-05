// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt as _;

use super::endpoints::{EndpointMethod, EndpointPlane, rest_endpoints};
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
        for plane in endpoint.all_planes() {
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
