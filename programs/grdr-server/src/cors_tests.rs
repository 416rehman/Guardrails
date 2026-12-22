// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::SocketAddr;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use axum::routing::post;
use grdr_server_config::parse_allowed_origins;
use tower::ServiceExt as _;

use super::*;
use crate::auth::{AuthPlane, ServerSecurityConfig};
use crate::console_launch::{ConsoleLaunch, LaunchCode};
use crate::routes::{self, CONSOLE_OVERVIEW_PATH};
use crate::store::{AppState, StorageBackend};
use crate::wire_headers::{CONNECT, GRPC_WEB};

const HOST: &str = "127.0.0.1:18921";
const OWN_ORIGIN: &str = "http://127.0.0.1:18921";
const LISTED: &str = "http://localhost:3000";
const OPERATOR_LISTED: &str = "http://localhost:3001";
const UNLISTED: &str = "http://localhost:3002";
const HEALTH: &str = "/grdr.api.overview.v1alpha1.OverviewService/GetHealth?encoding=json";
const OPERATOR_HEALTH: &str =
    "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth?encoding=json";
const CONSOLE_TOKEN: &str = "console-cors-test";
const OPERATOR_TOKEN: &str = "operator-cors-test";
const LAUNCH_PATH: &str = "/_grdr/console/launch";
const FETCH_SITE: &str = "sec-fetch-site";

fn origins(entries: &[&str]) -> Vec<grdr_server_config::AllowedOrigin> {
    let entries: Vec<String> = entries.iter().map(|entry| (*entry).to_owned()).collect();
    parse_allowed_origins("test", &entries).unwrap()
}

fn security(api: &[&str], operator: &[&str]) -> ServerSecurityConfig {
    ServerSecurityConfig {
        api_token: Some(CONSOLE_TOKEN.into()),
        operator_token: Some(OPERATOR_TOKEN.into()),
        allowed_origins: origins(api),
        operator_cors_origins: origins(operator),
        ..Default::default()
    }
}

async fn send(app: &Router, request: axum::http::request::Builder) -> Response {
    app.clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

fn call(uri: &str, origin: &str) -> axum::http::request::Builder {
    Request::builder()
        .uri(uri)
        .header(header::ORIGIN, origin)
        .header(header::AUTHORIZATION, format!("Bearer {CONSOLE_TOKEN}"))
}

fn preflight(uri: &str, origin: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(Method::OPTIONS)
        .uri(uri)
        .header(header::ORIGIN, origin)
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
        .header(
            header::ACCESS_CONTROL_REQUEST_HEADERS,
            "content-type,connect-protocol-version,authorization",
        )
}

fn cross_origin_headers(response: &Response) -> Vec<String> {
    response
        .headers()
        .keys()
        .map(|name| name.as_str().to_owned())
        .filter(|name| name.starts_with("access-control-"))
        .collect()
}

fn header_text<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    response.headers().get(name).and_then(|v| v.to_str().ok())
}

async fn body_text(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 65_536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

fn console(api: &[&str]) -> (Router, AppState) {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let app = routes::build_console_router_with_security(state.clone(), None, security(api, &[]));
    (app, state)
}

async fn assert_refused(response: Response, sent_origin: &str) {
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(cross_origin_headers(&response).is_empty());
    let body = body_text(response).await;
    assert!(body.contains(CODE_API_ORIGIN_REFUSED), "{body}");
    assert!(body.contains("permission_denied"), "{body}");
    assert!(!body.contains(sent_origin), "origin echoed: {body}");
}

#[tokio::test]
async fn an_empty_list_gives_no_origin_any_cross_origin_header() {
    let (app, _) = console(&[]);
    for origin in [LISTED, UNLISTED] {
        assert_refused(send(&app, call(HEALTH, origin)).await, origin).await;
        assert_refused(send(&app, preflight(HEALTH, origin)).await, origin).await;
    }
}

#[tokio::test]
async fn a_listed_origin_gets_a_preflight_without_credentials() {
    let (app, state) = console(&[LISTED]);
    let response = send(&app, preflight(HEALTH, LISTED)).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        header_text(&response, "access-control-allow-origin"),
        Some(LISTED)
    );
    assert!(header_text(&response, "vary").is_some_and(|v| v.contains("origin")));
    let max_age = state
        .limits
        .server
        .rest
        .cors_preflight_max_age_secs
        .to_string();
    assert_eq!(
        header_text(&response, "access-control-max-age"),
        Some(max_age.as_str())
    );
    let allowed = header_text(&response, "access-control-allow-headers").unwrap();
    for name in [
        "content-type",
        "connect-protocol-version",
        "authorization",
        "idempotency-key",
    ] {
        assert!(allowed.contains(name), "{name}");
    }
    for name in [
        grdr_wire::enrolment_file::ENROLMENT_CREDENTIAL_HEADER,
        grdr_wire::device_request::ENROL_TOKEN_HEADER,
    ] {
        assert!(!allowed.contains(name), "{name}");
    }
    assert_eq!(
        header_text(&response, "access-control-allow-methods"),
        Some("GET, POST, OPTIONS")
    );
    assert!(
        !response
            .headers()
            .contains_key("access-control-allow-credentials")
    );

    let shouting = send(&app, preflight(HEALTH, "HTTP://LOCALHOST:3000")).await;
    assert_eq!(
        header_text(&shouting, "access-control-allow-origin"),
        Some(LISTED)
    );
}

#[tokio::test]
async fn a_listed_origin_calls_with_a_bearer_token_and_reads_the_error_headers() {
    let (app, _) = console(&[LISTED]);
    let uri = format!("{CONSOLE_OVERVIEW_PATH}?encoding=json");
    let response = send(&app, call(&uri, LISTED)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_text(&response, "access-control-allow-origin"),
        Some(LISTED)
    );
    assert!(
        header_text(&response, "access-control-expose-headers")
            .is_some_and(|v| v.contains("grdr-request-id"))
    );
    assert!(header_text(&response, "vary").is_some_and(|v| v.contains("origin")));
    assert!(
        !response
            .headers()
            .contains_key("access-control-allow-credentials")
    );
}

#[tokio::test]
async fn an_unlisted_origin_is_refused_before_authentication() {
    let (app, _) = console(&[LISTED]);
    assert_refused(send(&app, preflight(HEALTH, UNLISTED)).await, UNLISTED).await;
    let uri = format!("{CONSOLE_OVERVIEW_PATH}?encoding=json");
    assert_refused(send(&app, call(&uri, UNLISTED)).await, UNLISTED).await;
    let unauthenticated = send(
        &app,
        Request::builder()
            .uri(&uri)
            .header(header::ORIGIN, UNLISTED),
    )
    .await;
    assert_refused(unauthenticated, UNLISTED).await;
}

#[tokio::test]
async fn a_request_without_an_origin_header_is_unaffected() {
    let (app, _) = console(&[LISTED]);
    let uri = format!("{CONSOLE_OVERVIEW_PATH}?encoding=json");
    let response = send(
        &app,
        Request::builder()
            .uri(&uri)
            .header(header::AUTHORIZATION, format!("Bearer {CONSOLE_TOKEN}")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(cross_origin_headers(&response).is_empty());
}

#[tokio::test]
async fn null_and_repeated_origin_headers_are_refused() {
    let (app, _) = console(&[LISTED]);
    assert_refused(send(&app, call(HEALTH, "null")).await, "null").await;
    let repeated = call(HEALTH, LISTED).header(header::ORIGIN, LISTED);
    assert_refused(send(&app, repeated).await, LISTED).await;
}

struct SessionRig {
    app: Router,
    cookie: String,
}

async fn session_rig(listed: &[&str]) -> SessionRig {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let bff = Arc::new(
        Bff::new(
            state.clone(),
            AuthPlane::Console,
            OWN_ORIGIN.parse().unwrap(),
        )
        .unwrap(),
    );
    let code = LaunchCode::new(&state.limits.server.rest).unwrap();
    let (launch, code) = ConsoleLaunch::new(
        HOST.parse().unwrap(),
        state.org_id().clone(),
        code,
        None,
        bff.clone(),
    )
    .unwrap();
    let security = ServerSecurityConfig {
        bff: Some(bff),
        console_launch: Some(Arc::new(launch)),
        ..security(listed, &[])
    };
    let app = routes::build_console_router_with_security(state, None, security);
    let exchange = Request::builder()
        .method(Method::POST)
        .uri(LAUNCH_PATH)
        .extension(ConnectInfo(
            "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
        ))
        .header(header::HOST, HOST)
        .header(FETCH_SITE, "same-origin")
        .header(header::ORIGIN, OWN_ORIGIN)
        .body(Body::from(code.to_string()))
        .unwrap();
    let opened = app.clone().oneshot(exchange).await.unwrap();
    assert_eq!(opened.status(), StatusCode::OK);
    let cookie = header_text(&opened, "set-cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    SessionRig { app, cookie }
}

fn browser_call(cookie: &str, site: &str, origin: &str) -> axum::http::request::Builder {
    Request::builder()
        .uri(format!("{CONSOLE_OVERVIEW_PATH}?encoding=json"))
        .header(header::HOST, HOST)
        .header(header::ORIGIN, origin)
        .header(FETCH_SITE, site)
        .header(header::COOKIE, cookie)
}

#[tokio::test]
async fn a_listed_page_cannot_use_the_console_session_cookie() {
    let rig = session_rig(&[LISTED]).await;
    let same_origin_page = send(
        &rig.app,
        browser_call(&rig.cookie, "same-origin", OWN_ORIGIN),
    )
    .await;
    assert_eq!(
        same_origin_page.status(),
        StatusCode::OK,
        "control: the console itself works"
    );

    for site in ["cross-site", "same-site"] {
        let response = send(&rig.app, browser_call(&rig.cookie, site, LISTED)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{site}");
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-credentials")
        );
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        let body = body_text(response).await;
        let value = rig.cookie.split_once('=').map_or("", |(_, value)| value);
        assert!(!body.contains(value) && !body.contains("csrf"), "{body}");
    }
}

#[tokio::test]
async fn a_listed_page_cannot_mix_the_cookie_with_a_bearer_token() {
    let rig = session_rig(&[LISTED]).await;
    for site in ["cross-site", "same-origin"] {
        let request = browser_call(&rig.cookie, site, LISTED)
            .header(header::AUTHORIZATION, format!("Bearer {CONSOLE_TOKEN}"));
        let response = send(&rig.app, request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{site}");
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-credentials")
        );
    }
}

#[tokio::test]
async fn the_operator_listener_reads_only_its_own_origin_list() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let config = security(&[LISTED], &[OPERATOR_LISTED]);
    let operator = routes::build_operator_router_with_security(state.clone(), None, config.clone());
    let console = routes::build_console_router_with_security(state, None, config);
    let operator_call = |origin: &str| {
        Request::builder()
            .uri(OPERATOR_HEALTH)
            .header(header::ORIGIN, origin)
            .header(header::AUTHORIZATION, format!("Bearer {OPERATOR_TOKEN}"))
    };
    for (origin, granted) in [(LISTED, false), (OPERATOR_LISTED, true), (UNLISTED, false)] {
        let response = send(&operator, operator_call(origin)).await;
        assert_eq!(response.status(), StatusCode::OK, "{origin}");
        assert_eq!(
            header_text(&response, "access-control-allow-origin"),
            granted.then_some(origin),
            "{origin}"
        );
    }
    let operator_preflight = send(&operator, preflight(OPERATOR_HEALTH, LISTED)).await;
    assert!(
        !operator_preflight
            .headers()
            .contains_key("access-control-allow-origin")
    );
    assert_refused(
        send(&console, call(HEALTH, OPERATOR_LISTED)).await,
        OPERATOR_LISTED,
    )
    .await;
}

#[tokio::test]
async fn the_server_s_own_origin_passes_the_gate_without_cross_origin_headers() {
    let rig = session_rig(&[]).await;
    let response = send(
        &rig.app,
        browser_call(&rig.cookie, "same-origin", OWN_ORIGIN),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(cross_origin_headers(&response).is_empty());
}

#[tokio::test]
async fn grpc_web_headers_join_the_preflight_when_that_protocol_is_served() {
    let both = [CONNECT, GRPC_WEB.switched_on()];
    let policy = BrowserOrigins::for_protocols(&origins(&[LISTED]), &both, 60).unwrap();
    let app = Router::new()
        .route("/call", post(|| async { StatusCode::OK }))
        .layer(axum::middleware::from_fn_with_state(policy, apply_cors));
    let response = send(&app, preflight("/call", LISTED)).await;
    let allowed = header_text(&response, "access-control-allow-headers").unwrap();
    for name in [
        "x-grpc-web",
        "grpc-timeout",
        "x-user-agent",
        "connect-protocol-version",
    ] {
        assert!(allowed.contains(name), "{name}");
    }
    let call = send(
        &app,
        Request::builder()
            .method(Method::POST)
            .uri("/call")
            .header(header::ORIGIN, LISTED),
    )
    .await;
    let exposed = header_text(&call, "access-control-expose-headers").unwrap();
    for name in ["grpc-status", "grpc-message", "grpc-status-details-bin"] {
        assert!(exposed.contains(name), "{name}");
    }
    assert_eq!(
        header_text(&call, "access-control-allow-origin"),
        Some(LISTED)
    );
}
