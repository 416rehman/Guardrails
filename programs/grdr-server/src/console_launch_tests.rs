// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::Body;
use axum::response::Response;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::*;
use crate::auth::{AuthPlane, ServerSecurityConfig};
use crate::routes::{self, CONSOLE_OVERVIEW_PATH};
use crate::store::{AppState, StorageBackend};

const LAUNCH_PATH: &str = "/_grdr/console/launch";
const HOST: &str = "127.0.0.1:18920";
const ORIGIN: &str = "http://127.0.0.1:18920";
const PRIVACY: &str = "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig";
const OPERATOR_STATE: &str = "/grdr.operator.v1alpha1.OperatorService/GetOperatorState";

fn local_request(method: Method, path: &str) -> axum::http::request::Builder {
    let mut request = Request::builder()
        .method(method.clone())
        .uri(path)
        .extension(ConnectInfo(
            "127.0.0.1:50000".parse::<SocketAddr>().unwrap(),
        ))
        .header(header::HOST, HOST)
        .header(FETCH_SITE, "same-origin");
    if method == Method::POST {
        request = request.header(header::ORIGIN, ORIGIN);
    }
    request
}

async fn send(
    app: &Router,
    request: axum::http::request::Builder,
    body: impl Into<Body>,
) -> Response {
    app.clone()
        .oneshot(request.body(body.into()).unwrap())
        .await
        .unwrap()
}

fn launch_code(state: &AppState) -> LaunchCode {
    LaunchCode::new(&state.limits.server.rest).unwrap()
}

async fn error_detail(response: Response) -> Value {
    let body = to_bytes(response.into_body(), 32_768).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    json["details"][1]["debug"].clone()
}

#[tokio::test]
async fn only_the_console_origin_can_exchange_and_use_the_link() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let bff =
        Arc::new(Bff::new(state.clone(), AuthPlane::Console, ORIGIN.parse().unwrap()).unwrap());
    let (launch, code) = ConsoleLaunch::new(
        HOST.parse().unwrap(),
        state.org_id().clone(),
        launch_code(&state),
        None,
        bff.clone(),
    )
    .unwrap();
    let link = launch.link(&code);
    assert_eq!(
        link.split_once('#').map(|(url, _)| url),
        Some(format!("{ORIGIN}{LAUNCH_PATH}").as_str())
    );
    let security = ServerSecurityConfig {
        api_token: Some("console-token".into()),
        operator_token: Some("operator-token".into()),
        bff: Some(bff),
        console_launch: Some(Arc::new(launch)),
        ..Default::default()
    };
    let app = routes::build_console_router_with_security(state.clone(), None, security.clone());
    let operator = routes::build_operator_router_with_security(
        state,
        None,
        ServerSecurityConfig {
            bff: None,
            ..security
        },
    );
    let overview = format!("{CONSOLE_OVERVIEW_PATH}?encoding=json");
    let html = send(&app, local_request(Method::GET, LAUNCH_PATH), Body::empty()).await;
    assert_eq!(html.status(), StatusCode::OK);
    assert_eq!(html.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        !to_bytes(html.into_body(), 32_768)
            .await
            .unwrap()
            .windows(TOKEN_LENGTH)
            .any(|window| window == code.as_bytes())
    );

    let unredeemed = send(
        &app,
        local_request(Method::GET, &overview)
            .header(header::AUTHORIZATION, format!("Bearer {}", code.as_str())),
        Body::empty(),
    )
    .await;
    assert_eq!(unredeemed.status(), StatusCode::UNAUTHORIZED);

    for (header, value) in [
        (header::ORIGIN.as_str(), "http://localhost:5173"),
        ("host", "alias.invalid"),
        (FETCH_SITE, "same-site"),
    ] {
        let mut request = local_request(Method::POST, LAUNCH_PATH);
        request.headers_mut().unwrap().insert(
            axum::http::HeaderName::from_static(header),
            HeaderValue::from_static(value),
        );
        let response = send(&app, request, code.to_string()).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }
    let nonlocal = send(
        &app,
        local_request(Method::POST, LAUNCH_PATH).extension(ConnectInfo(
            "192.0.2.9:50000".parse::<SocketAddr>().unwrap(),
        )),
        code.to_string(),
    )
    .await;
    assert_eq!(nonlocal.status(), StatusCode::FORBIDDEN);
    let no_listener = send(
        &operator,
        local_request(Method::POST, LAUNCH_PATH),
        code.to_string(),
    )
    .await;
    assert_eq!(no_listener.status(), StatusCode::NOT_FOUND);

    let (first, second) = tokio::join!(
        send(
            &app,
            local_request(Method::POST, LAUNCH_PATH),
            code.to_string()
        ),
        send(
            &app,
            local_request(Method::POST, LAUNCH_PATH),
            code.to_string()
        ),
    );
    let (success, replay) = if first.status() == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(success.status(), StatusCode::OK);
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(success.headers()[header::CACHE_CONTROL], "no-store");
    let set_cookie = success.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(set_cookie.starts_with("__Host-grdr_console_session="));
    assert!(set_cookie.contains("; Secure; HttpOnly; SameSite=Lax"));
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let session = send(
        &app,
        local_request(Method::GET, "/bff/session").header(header::COOKIE, &cookie),
        Body::empty(),
    )
    .await;
    let info: Value =
        serde_json::from_slice(&to_bytes(session.into_body(), 4096).await.unwrap()).unwrap();
    let csrf = info["csrf_token"].as_str().unwrap();
    let data = send(
        &app,
        local_request(Method::GET, &overview).header(header::COOKIE, &cookie),
        Body::empty(),
    )
    .await;
    assert_eq!(data.status(), StatusCode::OK);
    assert_eq!(data.headers()[header::CACHE_CONTROL], "no-store");
    let mut wrong_origin = local_request(Method::GET, &overview).header(header::COOKIE, &cookie);
    wrong_origin
        .headers_mut()
        .unwrap()
        .insert(FETCH_SITE, HeaderValue::from_static("same-site"));
    assert_eq!(
        send(&app, wrong_origin, Body::empty()).await.status(),
        StatusCode::FORBIDDEN
    );
    let duplicate = send(
        &app,
        local_request(Method::GET, &overview)
            .header(header::COOKIE, &cookie)
            .header(header::COOKIE, &cookie),
        Body::empty(),
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::UNAUTHORIZED);
    let denied = send(
        &operator,
        local_request(Method::GET, OPERATOR_STATE).header(header::COOKIE, &cookie),
        Body::empty(),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    let wrong_realm = send(
        &app,
        local_request(Method::GET, &overview)
            .header(header::AUTHORIZATION, "Bearer operator-token"),
        Body::empty(),
    )
    .await;
    assert_eq!(wrong_realm.status(), StatusCode::UNAUTHORIZED);
    let switch_src = crate::confirm::test_support::pair_headers(&[
        ("content-type", "application/json"),
        ("cookie", &cookie),
        ("x-grdr-csrf", csrf),
        ("host", HOST),
        ("origin", ORIGIN),
        (FETCH_SITE, "same-origin"),
    ]);
    let switch_body = json!({"orgId":"org_other"}).to_string();
    let switch_confirm = crate::confirm::test_support::preview_confirm_headers(
        &app,
        Method::POST,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/SwitchProviderOrg",
        &switch_src,
        switch_body.as_bytes(),
    )
    .await;
    let mut switch_req = local_request(
        Method::POST,
        "/grdr.api.surfaces.v1alpha1.SurfaceService/SwitchProviderOrg",
    )
    .header(header::CONTENT_TYPE, "application/json")
    .header(header::COOKIE, &cookie)
    .header("x-grdr-csrf", csrf);
    for (k, v) in switch_confirm {
        switch_req = switch_req.header(k, v);
    }
    let cross_tenant = send(&app, switch_req, switch_body).await;
    assert_eq!(cross_tenant.status(), StatusCode::FORBIDDEN);
    assert!(
        error_detail(cross_tenant).await["message"]
            .as_str()
            .unwrap()
            .contains("delegation.use")
    );

    let prop_body = json!({
        "title": "Propose credential store policy",
        "operations": [{"kind": "update_rule_mode", "rule_id": "essentials.credential-stores", "mode": "off"}]
    })
    .to_string();
    let prop_confirm = crate::confirm::test_support::preview_confirm_headers(
        &app,
        Method::POST,
        "/v1/policy-changes",
        &switch_src,
        prop_body.as_bytes(),
    )
    .await;
    let mut prop_req = local_request(Method::POST, "/v1/policy-changes")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .header("x-grdr-csrf", csrf)
        .header("idempotency-key", "launch-proposal");
    for (k, v) in prop_confirm {
        prop_req = prop_req.header(k, v);
    }
    let proposal = send(&app, prop_req, prop_body).await;
    assert_eq!(proposal.status(), StatusCode::OK);
    let change: Value =
        serde_json::from_slice(&to_bytes(proposal.into_body(), 32_768).await.unwrap()).unwrap();
    let change_id = change["change"]["id"].as_str().unwrap();
    let apply_path = format!("/v1/policy-changes/{change_id}:apply");
    let apply_confirm = crate::confirm::test_support::preview_confirm_headers(
        &app,
        Method::POST,
        &apply_path,
        &switch_src,
        b"{}",
    )
    .await;
    let mut apply_req = local_request(Method::POST, &apply_path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .header("x-grdr-csrf", csrf)
        .header("idempotency-key", "launch-apply");
    for (k, v) in apply_confirm {
        apply_req = apply_req.header(k, v);
    }
    let submitted = send(&app, apply_req, "{}").await;
    assert_eq!(submitted.status(), StatusCode::OK);
    let submitted: Value =
        serde_json::from_slice(&to_bytes(submitted.into_body(), 32_768).await.unwrap()).unwrap();
    assert_eq!(
        submitted["change"]["state"], "AWAITING_APPROVAL",
        "the local Console only proposes, so its widening change waits for an approver"
    );

    for suffix in ["check", "simulate"] {
        let denied = send(
            &app,
            local_request(
                Method::POST,
                &format!("/v1/policy-changes/{change_id}:{suffix}"),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &cookie)
            .header("x-grdr-csrf", csrf),
            "{}",
        )
        .await;
        assert_eq!(
            denied.status(),
            StatusCode::FORBIDDEN,
            "local Console must not run :{suffix}"
        );
    }

    let tok_src = crate::confirm::test_support::pair_headers(&[
        ("content-type", "application/json"),
        ("authorization", "Bearer console-token"),
    ]);
    let other_body = json!({
        "title": "Admin proposal",
        "operations": [{"kind": "update_rule_mode", "rule_id": "essentials.credential-stores", "mode": "watch"}]
    })
    .to_string();
    let other_confirm = crate::confirm::test_support::preview_confirm_headers(
        &app,
        Method::POST,
        "/v1/policy-changes",
        &tok_src,
        other_body.as_bytes(),
    )
    .await;
    let mut other_req = local_request(Method::POST, "/v1/policy-changes")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer console-token")
        .header("idempotency-key", "admin-proposal");
    for (k, v) in other_confirm {
        other_req = other_req.header(k, v);
    }
    let other_created = send(&app, other_req, other_body).await;
    assert_eq!(other_created.status(), StatusCode::OK);
    let other_json: Value =
        serde_json::from_slice(&to_bytes(other_created.into_body(), 32_768).await.unwrap())
            .unwrap();
    let other_id = other_json["change"]["id"].as_str().unwrap();
    let other_cancel_path = format!("/v1/policy-changes/{other_id}:cancel");
    let other_cancel_confirm = crate::confirm::test_support::preview_confirm_headers(
        &app,
        Method::POST,
        &other_cancel_path,
        &switch_src,
        b"{}",
    )
    .await;
    let mut other_cancel_req = local_request(Method::POST, &other_cancel_path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .header("x-grdr-csrf", csrf)
        .header("idempotency-key", "launch-cancel-other");
    for (k, v) in other_cancel_confirm {
        other_cancel_req = other_cancel_req.header(k, v);
    }
    let other_cancel = send(&app, other_cancel_req, "{}").await;
    assert_eq!(other_cancel.status(), StatusCode::FORBIDDEN);
    let own_cancel_path = format!("/v1/policy-changes/{change_id}:cancel");
    let own_cancel_confirm = crate::confirm::test_support::preview_confirm_headers(
        &app,
        Method::POST,
        &own_cancel_path,
        &switch_src,
        b"{}",
    )
    .await;
    let mut own_cancel_req = local_request(Method::POST, &own_cancel_path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &cookie)
        .header("x-grdr-csrf", csrf)
        .header("idempotency-key", "launch-cancel-own");
    for (k, v) in own_cancel_confirm {
        own_cancel_req = own_cancel_req.header(k, v);
    }
    let own_cancel = send(&app, own_cancel_req, "{}").await;
    assert_eq!(own_cancel.status(), StatusCode::OK);
    let prior_mode = state_privacy(&app, &cookie).await;
    let invalid_body = json!({
        "identityMode": "IDENTITY_MODE_PSEUDONYMOUS",
        "userRiskScoring": true
    })
    .to_string();
    let inv_confirm = crate::confirm::test_support::preview_confirm_headers(
        &app,
        Method::POST,
        PRIVACY,
        &tok_src,
        invalid_body.as_bytes(),
    )
    .await;
    let mut inv_req = local_request(Method::POST, PRIVACY)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer console-token");
    for (k, v) in inv_confirm {
        inv_req = inv_req.header(k, v);
    }
    let invalid = send(&app, inv_req, invalid_body).await;
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(state_privacy(&app, &cookie).await, prior_mode);

    let privacy = |mode: &str| {
        let app_ref = &app;
        let tok_ref = &tok_src;
        let payload = json!({"identityMode": mode}).to_string();
        async move {
            let confirm = crate::confirm::test_support::preview_confirm_headers(
                app_ref,
                Method::POST,
                PRIVACY,
                tok_ref,
                payload.as_bytes(),
            )
            .await;
            let mut req = local_request(Method::POST, PRIVACY)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer console-token")
                .header("x-grdr-step-up", "any-legacy-token")
                .header(crate::step_up::PROOF_HEADER, "forged");
            for (k, v) in confirm {
                req = req.header(k, v);
            }
            send(app_ref, req, payload).await
        }
    };
    assert_eq!(
        privacy("IDENTITY_MODE_PSEUDONYMOUS").await.status(),
        StatusCode::OK
    );
    let refusal = privacy("IDENTITY_MODE_NAMED").await;
    assert_eq!(refusal.status(), StatusCode::FORBIDDEN);
    let detail = error_detail(refusal).await;
    assert_eq!(detail["code"], crate::step_up::CODE_STEP_UP_KEY);
    assert!(
        detail["message"]
            .as_str()
            .unwrap()
            .contains("step_up_public_key")
    );
    assert_eq!(
        state_privacy(&app, &cookie).await,
        "IDENTITY_MODE_PSEUDONYMOUS"
    );
}

async fn state_privacy(app: &Router, cookie: &str) -> String {
    let response = send(
        app,
        local_request(
            Method::GET,
            "/grdr.api.tenancy.v1alpha1.UserService/GetPrivacyConfig?encoding=json",
        )
        .header(header::COOKIE, cookie),
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 32_768).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    json["config"]["identityMode"].as_str().unwrap().to_owned()
}

#[test]
fn expired_launch_link_cannot_issue_a_session() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let bff =
        Arc::new(Bff::new(state.clone(), AuthPlane::Console, ORIGIN.parse().unwrap()).unwrap());
    let (launch, token) = ConsoleLaunch::new(
        HOST.parse().unwrap(),
        state.org_id().clone(),
        launch_code(&state),
        None,
        bff,
    )
    .unwrap();
    launch.access.lock().unwrap().as_mut().unwrap().expires_at = Instant::now();
    assert!(launch.exchange(token.as_bytes()).is_none());
    assert!(launch.access.lock().unwrap().is_none());
}

#[test]
fn showing_the_launch_link_restarts_its_full_lifetime() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let bff =
        Arc::new(Bff::new(state.clone(), AuthPlane::Console, ORIGIN.parse().unwrap()).unwrap());
    let (launch, token) = ConsoleLaunch::new(
        HOST.parse().unwrap(),
        state.org_id().clone(),
        launch_code(&state),
        None,
        bff,
    )
    .unwrap();
    // The work after bind used up the lifetime drawn with the token.
    launch.access.lock().unwrap().as_mut().unwrap().expires_at = Instant::now();
    let shown = Instant::now();
    launch.start_expiry();
    let lifetime = Duration::from_secs(state.limits.server.rest.console_launch_secs);
    let expires_at = launch.access.lock().unwrap().as_ref().unwrap().expires_at;
    assert!(expires_at >= shown + lifetime);
    assert!(launch.exchange(token.as_bytes()).is_some());
}

#[tokio::test]
async fn empty_and_configured_cors_are_realm_specific() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let console_health = "/grdr.api.overview.v1alpha1.OverviewService/GetHealth?encoding=json";
    let operator_health =
        "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth?encoding=json";
    let operator_security = ServerSecurityConfig {
        operator_token: Some("operator-cors-test".into()),
        ..Default::default()
    };
    let config = ServerSecurityConfig {
        cors_origins: vec!["*".into(), "http://localhost:5173".into()],
        operator_cors_origins: vec!["http://localhost:5174".into()],
        ..operator_security.clone()
    };
    let console_default = routes::build_console_router_with_security(
        state.clone(),
        None,
        ServerSecurityConfig::default(),
    );
    let operator_default =
        routes::build_operator_router_with_security(state.clone(), None, operator_security);
    let console = routes::build_console_router_with_security(state.clone(), None, config.clone());
    let operator = routes::build_operator_router_with_security(state, None, config);
    for (app, health, origin, allowed) in [
        (
            &console_default,
            console_health,
            "http://localhost:5173",
            false,
        ),
        (
            &operator_default,
            operator_health,
            "http://localhost:5174",
            false,
        ),
        (&console, console_health, "http://localhost:5173", true),
        (&operator, operator_health, "http://localhost:5173", false),
        (&operator, operator_health, "http://localhost:5174", true),
        (&console, console_health, "http://localhost:5174", false),
    ] {
        let response = send(
            app,
            Request::builder()
                .uri(health)
                .header(header::AUTHORIZATION, "Bearer operator-cors-test")
                .header(header::ORIGIN, origin),
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .map(|value| value.to_str().unwrap()),
            allowed.then_some(origin)
        );
    }
}

#[tokio::test]
async fn https_bff_origin_cannot_mint_a_local_launch_link() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let https_origin = format!("https://{HOST}");
    let https_bff = Arc::new(
        Bff::new(
            state.clone(),
            AuthPlane::Console,
            https_origin.parse().unwrap(),
        )
        .unwrap(),
    );
    assert!(
        ConsoleLaunch::new(
            HOST.parse().unwrap(),
            state.org_id().clone(),
            launch_code(&state),
            None,
            https_bff.clone(),
        )
        .is_none()
    );
    assert_eq!(
        https_bff.issue_session(
            Account {
                id: LAUNCH_PRINCIPAL_ID.into(),
                tenant: state.org_id().to_string(),
                roles: vec![],
            },
            SignIn::LocalConsole,
        ),
        Err(crate::bff::Error::Forbidden)
    );

    let http_bff =
        Arc::new(Bff::new(state.clone(), AuthPlane::Console, ORIGIN.parse().unwrap()).unwrap());
    let (launch, code) = ConsoleLaunch::new(
        HOST.parse().unwrap(),
        state.org_id().clone(),
        launch_code(&state),
        None,
        http_bff,
    )
    .unwrap();
    let security = ServerSecurityConfig {
        console_launch: Some(Arc::new(launch)),
        ..Default::default()
    };
    let app = routes::build_console_router_with_security(state, None, security);
    let wrong_scheme = send(
        &app,
        local_request(Method::POST, LAUNCH_PATH).header(header::ORIGIN, https_origin.as_str()),
        Body::from(code.to_string()),
    )
    .await;
    assert_eq!(wrong_scheme.status(), StatusCode::FORBIDDEN);
}

#[test]
fn a_launch_link_reaches_only_plain_http_on_the_listen_address() {
    for (origin, listen, reaches) in [
        ("http://127.0.0.1:8443", "127.0.0.1:8443", true),
        ("http://localhost:8443", "127.0.0.1:8443", true),
        ("http://localhost:8443", "[::1]:8443", true),
        ("http://[::1]:8443", "[::1]:8443", true),
        ("http://127.0.0.1:8443", "[::1]:8443", false),
        ("http://127.0.0.1:0", "127.0.0.1:0", false),
        ("https://127.0.0.1:8443", "127.0.0.1:8443", false),
        ("https://console.example.invalid", "127.0.0.1:8443", false),
        ("http://[::1]:8443", "127.0.0.1:8443", false),
        ("http://127.0.0.1:9443", "127.0.0.1:8443", false),
        ("http://192.0.2.1:8443", "192.0.2.1:8443", false),
    ] {
        assert_eq!(
            launch_reaches(&origin.parse().unwrap(), listen.parse().unwrap()),
            reaches,
            "{origin} on {listen}"
        );
    }
}
