// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::body::{Body, to_bytes};
use axum::http::request::Builder;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::ServerSecurityConfig;
use crate::routes;
use crate::store::StorageBackend;

use super::*;

const SHOP: &str = "console.example.test";
const OPERATOR: &str = "operator.example.test";
const OPERATOR_STATE: &str = "/grdr.operator.v1alpha1.OperatorService/GetOperatorState";
const OPERATOR_APPLY: &str = "/grdr.operator.v1alpha1.OperatorService/ApplyConfigRevision";

fn app() -> AppState {
    AppState::init(StorageBackend::Memory, false).unwrap()
}

fn realm(app: &AppState, plane: AuthPlane, host: &str) -> Arc<Bff> {
    Arc::new(
        Bff::new(
            app.clone(),
            plane,
            format!("https://{host}").parse().unwrap(),
        )
        .unwrap(),
    )
}

fn console_account(id: &str) -> Account {
    Account {
        id: id.into(),
        tenant: crate::store::organisation_tests::FIXTURE_ID.into(),
        roles: vec!["content-reader".into()],
    }
}

fn cookie_value(set_cookie: &HeaderValue) -> &str {
    set_cookie.to_str().unwrap().split(';').next().unwrap()
}

fn request(method: Method, host: &str, path: &str, cookie: &str) -> Builder {
    let mut request = Request::builder()
        .method(method.clone())
        .uri(path)
        .header(header::HOST, host)
        .header(header::COOKIE, cookie)
        .header(FETCH_SITE, "same-origin");
    if method == Method::POST {
        request = request
            .header(header::ORIGIN, format!("https://{host}"))
            .header(header::CONTENT_TYPE, "application/json");
    }
    request
}

async fn send(router: &Router, request: Builder, body: impl Into<Body>) -> Response {
    router
        .clone()
        .oneshot(request.body(body.into()).unwrap())
        .await
        .unwrap()
}

async fn session_json(router: &Router, cookie: &str) -> Value {
    let response = send(
        router,
        request(Method::GET, SHOP, "/bff/session", cookie),
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap()
}

#[tokio::test]
async fn invalid_realm_origin_and_csrf_are_denied_before_the_console_handler() {
    let app = app();
    let console = realm(&app, AuthPlane::Console, SHOP);
    let operator = realm(&app, AuthPlane::Operator, OPERATOR);
    let console_cookie = console.issue(console_account("acc_anna")).unwrap();
    let session_cookie = cookie_value(&console_cookie);
    let operator_cookie = operator
        .issue(Account {
            id: "opr_floor".into(),
            tenant: OPERATOR_TENANT.into(),
            roles: vec!["platform-operator".into()],
        })
        .unwrap();
    let console_routes = routes::build_console_router_with_security(
        app.clone(),
        None,
        ServerSecurityConfig {
            bff: Some(console),
            ..Default::default()
        },
    );
    let operator_routes = routes::build_operator_router_with_security(
        app,
        None,
        ServerSecurityConfig {
            bff: Some(operator),
            ..Default::default()
        },
    );
    let overview = routes::CONSOLE_OVERVIEW_PATH;
    let info = session_json(&console_routes, session_cookie).await;
    let csrf = info["csrf_token"].as_str().unwrap();
    assert_eq!(info["account"]["id"], "acc_anna");
    assert!(info.get("session").is_none());
    for (header, wrong) in [
        (header::HOST.as_str(), "attacker.example.test"),
        (header::ORIGIN.as_str(), "null"),
        (FETCH_SITE, "same-site"),
        (CSRF_HEADER, "wrong"),
    ] {
        let mut invalid =
            request(Method::POST, SHOP, overview, session_cookie).header(CSRF_HEADER, csrf);
        invalid.headers_mut().unwrap().insert(
            axum::http::HeaderName::from_static(header),
            HeaderValue::from_static(wrong),
        );
        assert_eq!(
            send(&console_routes, invalid, "{}").await.status(),
            StatusCode::FORBIDDEN
        );
    }
    for name in [header::ORIGIN.as_str(), FETCH_SITE, CSRF_HEADER] {
        let mut invalid =
            request(Method::POST, SHOP, overview, session_cookie).header(CSRF_HEADER, csrf);
        invalid.headers_mut().unwrap().remove(name);
        assert_eq!(
            send(&console_routes, invalid, "{}").await.status(),
            StatusCode::FORBIDDEN
        );
    }
    let valid = request(Method::POST, SHOP, overview, session_cookie).header(CSRF_HEADER, csrf);
    assert_eq!(
        send(&console_routes, valid, "{}").await.status(),
        StatusCode::OK
    );

    let other_realm = cookie_value(&operator_cookie).replacen(OPERATOR_COOKIE, CONSOLE_COOKIE, 1);
    let wrong = request(Method::GET, SHOP, "/bff/session", &other_realm);
    assert_eq!(
        send(&console_routes, wrong, Body::empty()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let other_realm = session_cookie.replacen(CONSOLE_COOKIE, OPERATOR_COOKIE, 1);
    let wrong = request(Method::GET, OPERATOR, "/bff/session", &other_realm);
    assert_eq!(
        send(&operator_routes, wrong, Body::empty()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let wrong = request(Method::GET, OPERATOR, OPERATOR_STATE, &other_realm);
    assert_eq!(
        send(&operator_routes, wrong, Body::empty()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let operator_cookie = cookie_value(&operator_cookie);
    let read = request(Method::GET, OPERATOR, OPERATOR_STATE, operator_cookie);
    let state = send(&operator_routes, read, Body::empty()).await;
    assert_eq!(state.status(), StatusCode::OK);
    let state: grdr_proto::api::operator::GetOperatorStateResponse =
        serde_json::from_slice(&to_bytes(state.into_body(), 8192).await.unwrap()).unwrap();
    assert!(state.runtime_config.is_some());
    assert!(
        state.preflight_matrix.is_empty() && state.targets.is_empty() && state.drills.is_empty()
    );
    for path in [
        "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth",
        "/grdr.operator.v1alpha1.OperatorService/ListDeploymentKeys",
    ] {
        let read = request(Method::GET, OPERATOR, path, operator_cookie);
        assert_eq!(
            send(&operator_routes, read, Body::empty()).await.status(),
            StatusCode::OK
        );
        let wrong_plane = request(Method::GET, SHOP, path, session_cookie);
        assert_eq!(
            send(&console_routes, wrong_plane, Body::empty())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
    let health = request(
        Method::GET,
        OPERATOR,
        "/grdr.operator.v1alpha1.OperatorService/GetDeploymentHealth",
        operator_cookie,
    );
    let health = send(&operator_routes, health, Body::empty()).await;
    let health: grdr_proto::api::operator::GetDeploymentHealthResponse =
        serde_json::from_slice(&to_bytes(health.into_body(), 4096).await.unwrap()).unwrap();
    assert!(health.health.unwrap().storage_mode.is_none());
    for path in [
        "/grdr.api.overview.v1alpha1.OverviewService/GetHealth",
        "/grdr.api.overview.v1alpha1.OverviewService/ListKeys",
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
    ] {
        let denied = request(Method::GET, OPERATOR, path, operator_cookie);
        assert_eq!(
            send(&operator_routes, denied, Body::empty()).await.status(),
            StatusCode::NOT_FOUND
        );
    }
    let info = send(
        &operator_routes,
        request(Method::GET, OPERATOR, "/bff/session", operator_cookie),
        Body::empty(),
    )
    .await;
    let info: Value =
        serde_json::from_slice(&to_bytes(info.into_body(), 4096).await.unwrap()).unwrap();
    let asserted = request(Method::POST, OPERATOR, OPERATOR_APPLY, operator_cookie)
        .header(CSRF_HEADER, info["csrf_token"].as_str().unwrap())
        .header("x-grdr-confirm", "confirmed");
    assert_eq!(
        send(&operator_routes, asserted, "{}").await.status(),
        StatusCode::FORBIDDEN
    );
    for path in [
        "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
        "/grdr.operator.v1alpha1.OperatorService/RunUpgradePreflight",
        "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
    ] {
        let unavailable = request(Method::POST, OPERATOR, path, operator_cookie)
            .header(CSRF_HEADER, info["csrf_token"].as_str().unwrap())
            .header("x-grdr-confirm", "confirmed");
        assert_eq!(
            send(&operator_routes, unavailable, "{}").await.status(),
            StatusCode::FORBIDDEN
        );
    }
    let denied = request(Method::GET, OPERATOR, overview, operator_cookie);
    assert_eq!(
        send(&operator_routes, denied, Body::empty()).await.status(),
        StatusCode::NOT_FOUND
    );
    let denied = request(Method::GET, OPERATOR, "/bff/live", operator_cookie);
    assert_eq!(
        send(&operator_routes, denied, Body::empty()).await.status(),
        StatusCode::NOT_FOUND
    );
    let mut denied = console_account("acc_foreign");
    denied.tenant = "org_other".into();
    let other_console = realm(&self::app(), AuthPlane::Console, SHOP);
    assert_eq!(other_console.issue(denied), Err(Error::Forbidden));
}

#[test]
fn the_operator_hostname_cannot_be_the_console_public_hostname() {
    let boot_with = |url: Option<&str>, operator_host: Option<&str>| {
        let mut settings = grdr_server_config::BootSettings::load(
            None,
            &|_| None,
            &crate::boot_config::verify_boot_file_trust,
        )
        .unwrap();
        if let Some(url) = url {
            settings.set("server.public_url", url).unwrap();
        }
        if let Some(host) = operator_host {
            settings.set("server.operator.host", host).unwrap();
        }
        settings.resolve().unwrap()
    };
    let app = app();
    let console = realm(&app, AuthPlane::Console, SHOP);
    let operator = realm(&app, AuthPlane::Operator, OPERATOR);
    let addr: std::net::SocketAddr = "127.0.0.1:8787".parse().unwrap();
    let op_addr: std::net::SocketAddr = "127.0.0.1:44444".parse().unwrap();
    let configured = format!("https://{OPERATOR}:8443");
    let trailing_dot = format!("https://{OPERATOR}.:8443");
    let mut listeners = super::config::Listeners {
        console: None,
        operator: Some(operator),
    };
    assert!(
        super::config::console_public_url(&listeners, &boot_with(Some(&configured), None), addr)
            .is_err()
    );
    assert!(
        super::config::console_public_url(&listeners, &boot_with(Some(&trailing_dot), None), addr)
            .is_err()
    );
    listeners.console = Some(console);
    assert_eq!(
        super::config::console_public_url(&listeners, &boot_with(None, None), addr).unwrap(),
        format!("https://{SHOP}")
    );
    assert!(
        super::config::console_public_url(
            &listeners,
            &boot_with(Some("https://different.example.test"), None),
            addr
        )
        .is_err()
    );
    let local_listeners = super::config::load(
        &app,
        None,
        grdr_ports::ProfileKind::Embedded,
        addr,
        op_addr,
        true,
    )
    .unwrap();
    assert_eq!(
        super::config::console_public_url(
            &local_listeners,
            &boot_with(Some("https://console.example.invalid"), None),
            addr
        )
        .unwrap(),
        "https://console.example.invalid"
    );
    assert_eq!(
        super::config::console_public_url(&local_listeners, &boot_with(None, None), addr).unwrap(),
        "http://127.0.0.1:8787"
    );
    assert!(
        super::config::console_public_url(
            &local_listeners,
            &boot_with(None, Some("localhost")),
            addr
        )
        .is_err()
    );

    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-bff-distinct-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let auth_path = dir.join("browser-auth.json");
    for (body, local_launch) in [
        (
            r#"{"console":{"origin":"https://Example.test."},"operator":{"origin":"https://example.test"}}"#,
            false,
        ),
        (r#"{"operator":{"origin":"https://localhost"}}"#, true),
        (
            r#"{"console":{"origin":"https://[::ffff:127.0.0.1]:8443"},"operator":{"origin":"https://localhost"}}"#,
            false,
        ),
    ] {
        std::fs::write(&auth_path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            super::config::load(
                &app,
                Some(&auth_path),
                grdr_ports::ProfileKind::Embedded,
                addr,
                op_addr,
                local_launch,
            ),
            Err(Error::Invalid)
        ));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_port_zero_listen_takes_no_configured_origin_and_moves_its_launch_realm_once_bound() {
    let app = app();
    let planned: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    let bound: std::net::SocketAddr = "127.0.0.1:41234".parse().unwrap();
    let op_addr: std::net::SocketAddr = "127.0.0.1:44444".parse().unwrap();
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-bff-port-zero-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let auth_path = dir.join("browser-auth.json");
    std::fs::write(&auth_path, r#"{"console":{"origin":"http://127.0.0.1:0"}}"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        super::config::load(
            &app,
            Some(&auth_path),
            grdr_ports::ProfileKind::Embedded,
            planned,
            op_addr,
            true,
        ),
        Err(Error::Invalid)
    ));
    std::fs::remove_dir_all(&dir).unwrap();

    let mut local = super::config::load(
        &app,
        None,
        grdr_ports::ProfileKind::Embedded,
        planned,
        op_addr,
        true,
    )
    .unwrap();
    assert!(local.console_takes_launch(planned));
    local.move_local_console(bound).unwrap();
    let console = local.console.as_deref().unwrap();
    assert_eq!(console.origin().as_str(), "http://127.0.0.1:41234/");
    assert_eq!(console.authority, "127.0.0.1:41234");
    assert!(crate::console_launch::launch_reaches(
        console.origin(),
        bound
    ));

    let fallback: std::net::SocketAddr = "[::1]:41234".parse().unwrap();
    local.move_local_console(fallback).unwrap();
    let console = local.console.as_deref().unwrap();
    assert_eq!(console.origin().as_str(), "http://[::1]:41234/");
    assert_eq!(console.authority, "[::1]:41234");
    assert!(crate::console_launch::launch_reaches(
        console.origin(),
        fallback
    ));

    // A move never lands the Console realm on the Operator realm's host.
    local.operator = Some(Arc::new(
        Bff::new(
            app.clone(),
            AuthPlane::Operator,
            "https://127.0.0.1:44444".parse().unwrap(),
        )
        .unwrap(),
    ));
    assert_eq!(local.move_local_console(bound), Err(Error::Invalid));
    assert_eq!(
        local.console.as_deref().unwrap().origin().as_str(),
        "http://[::1]:41234/"
    );
}

#[test]
fn a_listen_name_gives_one_realm_verdict_for_every_address_it_resolves_to() {
    let app = app();
    let op_addr: std::net::SocketAddr = "127.0.0.1:44444".parse().unwrap();
    let listen = |addrs: &[&str]| {
        crate::listeners::ListenAddress::new(
            "console.test:8787",
            addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
        )
        .unwrap()
    };
    let dir = crate::boot_config::private_test_base_dir().join(format!(
        "grdr-bff-listen-name-{}",
        uuid::Uuid::now_v7().simple()
    ));
    crate::boot_config::create_private_scratch_dir(&dir);
    let auth_path = dir.join("browser-auth.json");
    std::fs::write(
        &auth_path,
        r#"{"console":{"origin":"http://localhost:8787"}}"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let verdicts = |listen: &crate::listeners::ListenAddress| -> Vec<bool> {
        listen
            .all()
            .map(|addr| {
                super::config::load(
                    &app,
                    Some(&auth_path),
                    grdr_ports::ProfileKind::Embedded,
                    addr,
                    op_addr,
                    true,
                )
                .is_ok_and(|realms| realms.console_takes_launch(addr))
            })
            .collect()
    };
    assert_eq!(
        verdicts(&listen(&["[::1]:8787", "127.0.0.1:8787"])),
        [true, true]
    );
    assert_eq!(
        verdicts(&listen(&["192.0.2.1:8787", "192.0.2.2:8787"])),
        [false, false]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_session_and_its_revocation_survive_reopening_the_embedded_store() {
    let dir = std::env::temp_dir().join(format!("grdr-bff-{}", uuid::Uuid::now_v7()));
    let open = || AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    let cookie = realm(&open(), AuthPlane::Console, SHOP)
        .issue(console_account("acc_durable"))
        .unwrap();
    let cookie = cookie_value(&cookie);
    let router = realm(&open(), AuthPlane::Console, SHOP).router(AuthPlane::Console);
    let info = session_json(&router, cookie).await;
    let logout = request(Method::POST, SHOP, "/auth/logout", cookie)
        .header(CSRF_HEADER, info["csrf_token"].as_str().unwrap());
    assert_eq!(
        send(&router, logout, "{}").await.status(),
        StatusCode::NO_CONTENT
    );
    drop(router);
    let router = realm(&open(), AuthPlane::Console, SHOP).router(AuthPlane::Console);
    let info = request(Method::GET, SHOP, "/bff/session", cookie);
    assert_eq!(
        send(&router, info, Body::empty()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    drop(router);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn browser_auth_and_saml_metadata_files_enforce_trust_and_size_limits() {
    let dir = crate::boot_config::private_test_base_dir()
        .join(format!("grdr-bff-trust-{}", uuid::Uuid::now_v7().simple()));
    crate::boot_config::create_private_scratch_dir(&dir);
    let auth_path = dir.join("browser-auth.json");
    std::fs::write(&auth_path, "{}").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(super::config::read(Some(&auth_path)).is_ok());

    let limits = grdr_schema::limits::load_embedded_limits().unwrap().server;
    let oversized_auth = dir.join("oversized-auth.json");
    std::fs::write(
        &oversized_auth,
        " ".repeat(usize::try_from(limits.operator.boot_file_max_bytes).unwrap() + 1),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&oversized_auth, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        super::config::read(Some(&oversized_auth)),
        Err(Error::Invalid)
    ));

    let app = app();
    let console = Bff::new(
        app,
        AuthPlane::Console,
        format!("https://{SHOP}").parse().unwrap(),
    )
    .unwrap();
    let oversized_saml = dir.join("oversized-idp.xml");
    std::fs::write(
        &oversized_saml,
        " ".repeat(limits.preflight.max_cert_pem_bytes + 1),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&oversized_saml, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        super::saml::Service::new(
            &console,
            super::saml::Config {
                idp_entity_id: "https://idp.example.test/metadata".into(),
                idp_metadata_file: oversized_saml,
                accounts: std::collections::BTreeMap::new(),
            },
        ),
        Err(Error::Invalid)
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            super::config::read(Some(&auth_path)),
            Err(Error::Invalid)
        ));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn logout_all_invalidates_the_principals_other_sessions_only() {
    let app = app();
    let console = realm(&app, AuthPlane::Console, SHOP);
    let first = console.issue(console_account("acc_anna")).unwrap();
    let second = console.issue(console_account("acc_anna")).unwrap();
    let foreign = console.issue(console_account("acc_jay")).unwrap();
    let first = cookie_value(&first);
    let second = cookie_value(&second);
    let foreign = cookie_value(&foreign);
    let router = console.clone().router(AuthPlane::Console);
    let reopened = realm(&app, AuthPlane::Console, SHOP).router(AuthPlane::Console);
    let info = session_json(&reopened, first).await;
    let csrf = info["csrf_token"].as_str().unwrap();
    let logout = send(
        &router,
        request(Method::POST, SHOP, "/auth/logout", first).header(CSRF_HEADER, csrf),
        json!({"all_sessions": true}).to_string(),
    )
    .await;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
    assert!(
        logout.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    for cookie in [first, second] {
        let request = request(Method::GET, SHOP, "/bff/session", cookie);
        assert_eq!(
            send(&reopened, request, Body::empty()).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let _ = session_json(&reopened, foreign).await;
    let fresh = console.issue(console_account("acc_anna")).unwrap();
    let _ = session_json(&reopened, cookie_value(&fresh)).await;
}

/// Sends `method path` with the session's CSRF token and returns the status and body text.
async fn send_signed_in(
    router: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    csrf: &str,
) -> (StatusCode, String) {
    let response = send(
        router,
        request(method, SHOP, path, cookie).header(CSRF_HEADER, csrf),
        "{}",
    )
    .await;
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn sign_in_and_passkey_routes_follow_the_organisation_lifecycle() {
    use crate::store::organisation::{DeletionQuorum, LifecycleChange};

    let app = app();
    let org = app.org_id().clone();
    let console = realm(&app, AuthPlane::Console, SHOP);
    let cookie = console.issue(console_account("acc_anna")).unwrap();
    let cookie = cookie_value(&cookie).to_owned();
    let router = console.clone().router(AuthPlane::Console);
    let info = session_json(&router, &cookie).await;
    let csrf = info["csrf_token"].as_str().unwrap().to_owned();
    let refused = "unavailable for the organisation's current state";
    let changes = [
        (Method::POST, "/auth/webauthn/register/start"),
        (Method::POST, "/auth/webauthn/register/finish"),
        (Method::DELETE, "/auth/webauthn/credentials/cred-1"),
    ];

    let (_, body) =
        send_signed_in(&router, changes[0].0.clone(), changes[0].1, &cookie, &csrf).await;
    assert!(
        !body.contains(refused),
        "an active organisation registers passkeys: {body}"
    );

    app.organisation_directory
        .change(&org, LifecycleChange::Suspend, "opr")
        .unwrap();
    let _ = session_json(&router, &cookie).await;
    for (method, path) in changes.clone() {
        let (status, body) = send_signed_in(&router, method, path, &cookie, &csrf).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "suspended {path}: {body}");
        assert!(body.contains(refused), "{body}");
    }

    let past = jiff::Timestamp::now()
        .checked_sub(jiff::SignedDuration::from_secs(60))
        .unwrap();
    app.organisation_directory
        .change(
            &org,
            LifecycleChange::RequestDeletion {
                shred_after: past,
                quorum: DeletionQuorum::One,
            },
            "opr",
        )
        .unwrap();
    for (method, path) in [
        (Method::GET, "/bff/session"),
        (Method::GET, "/bff/auth-methods"),
        (Method::POST, "/auth/logout"),
        (Method::POST, "/auth/webauthn/step-up/start"),
    ]
    .into_iter()
    .chain(changes)
    {
        let (status, body) = send_signed_in(&router, method, path, &cookie, &csrf).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "fenced {path}: {body}");
        assert!(body.contains(refused), "{body}");
    }
}

#[test]
fn pending_ceremonies_are_consumed_once_across_reopened_listeners() {
    let app = app();
    let a = realm(&app, AuthPlane::Console, SHOP);
    let b = realm(&app, AuthPlane::Console, SHOP);
    a.save_pending("pending/one", &"challenge", 30).unwrap();
    let results = std::thread::scope(|thread| {
        let first = thread.spawn(|| a.take_pending::<String>("pending/one"));
        let second = thread.spawn(|| b.take_pending::<String>("pending/one"));
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert!(results.contains(&Err(Error::Invalid)));

    a.save_pending("pending/expired", &"expired", 0).unwrap();
    assert_eq!(
        b.take_pending::<String>("pending/expired"),
        Err(Error::Invalid)
    );
}

#[tokio::test]
async fn live_events_apply_tenant_and_scope_before_serializing() {
    use futures_util::StreamExt as _;

    let app = app();
    let console = realm(&app, AuthPlane::Console, SHOP);
    let cookie = console.issue(console_account("acc_anna")).unwrap();
    let response = send(
        &console.router(AuthPlane::Console),
        request(Method::GET, SHOP, "/bff/live", cookie_value(&cookie)),
        Body::empty(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();
    app.emit_live(
        "org_other",
        "session.metadata.read",
        "activity",
        "other-tenant".into(),
        None,
    );
    app.emit_live(
        crate::store::organisation_tests::FIXTURE_ID,
        "audit.read",
        "audit",
        "outside-scope".into(),
        None,
    );
    app.emit_live(
        crate::store::organisation_tests::FIXTURE_ID,
        "session.metadata.read",
        "activity",
        "allowed-event".into(),
        None,
    );
    let frame = tokio::time::timeout(std::time::Duration::from_secs(3), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let frame = std::str::from_utf8(&frame).unwrap();
    assert!(frame.contains("allowed-event"));
    assert!(!frame.contains("other-tenant") && !frame.contains("outside-scope"));
}

#[tokio::test]
async fn the_operator_bootstrap_credential_can_only_begin_first_passkey_enrollment() {
    let app = app();
    let mut operator = Bff::new(
        app.clone(),
        AuthPlane::Operator,
        format!("https://{OPERATOR}").parse().unwrap(),
    )
    .unwrap();
    operator.bootstrap = Some(bootstrap::Delivery::Terminal);
    let Some(bootstrap::Notice::Terminal { token, .. }) = operator.bootstrap_notice().unwrap()
    else {
        panic!("a loopback listener without a state directory prints the token");
    };
    assert!(operator.bootstrap_notice().unwrap().is_none());
    let router = routes::build_operator_router_with_security(
        app,
        None,
        ServerSecurityConfig {
            bff: Some(Arc::new(operator)),
            ..Default::default()
        },
    );
    let session_request = Request::builder()
        .uri("/bff/session")
        .header(header::HOST, OPERATOR)
        .header(FETCH_SITE, "same-origin")
        .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()));
    assert_eq!(
        send(&router, session_request, Body::empty()).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let start = Request::builder()
        .method(Method::POST)
        .uri("/auth/operator/bootstrap/start")
        .header(header::HOST, OPERATOR)
        .header(header::ORIGIN, format!("https://{OPERATOR}"))
        .header(FETCH_SITE, "same-origin")
        .header(header::CONTENT_TYPE, "application/json");
    let response = send(&router, start, json!({"token": token.as_str()}).to_string()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookies = response.headers().get_all(header::SET_COOKIE);
    let mut cookies = cookies.iter();
    let enrollment = cookies.next().unwrap();
    assert!(cookies.next().is_none());
    assert!(
        enrollment
            .to_str()
            .unwrap()
            .starts_with("__Host-grdr_operator_bootstrap=")
    );
    let session_request = request(
        Method::GET,
        OPERATOR,
        "/bff/session",
        cookie_value(enrollment),
    );
    assert_eq!(
        send(&router, session_request, Body::empty()).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[cfg(test)]
pub(super) mod security_audit_e2e {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};

    use axum::body::{Body, to_bytes};
    use axum::extract::ConnectInfo;
    use axum::http::{Method, Request, StatusCode, header};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use grdr_crypto::approver_test_keys::generate_rsa_test_x509_pem;
    use grdr_crypto::{SigningKeypair, sha256_digest, sha256_hex};
    use grdr_identity::jwt_keys::TokenKeyRing;
    use grdr_proto::api::operator::{ApplyConfigRevisionRequest, StageConfigRevisionRequest};
    use jiff::Timestamp;
    use saml_rs::binding::{base64_decode, base64_encode};
    use saml_rs::constants::signature_algorithm::{RSA_SHA1, RSA_SHA256};
    use saml_rs::crypto::{construct_saml_signature, keys::load_private_key};
    use saml_rs::{
        AssertionId, AuthnRequest, BrowserInput, CertificatePem, Credentials, EntityId, IdpConfig,
        IdpValidationPolicy, MetadataTrustPolicy, NameId, PrivateKeyPem, ReplayCache as _,
        ReplayKey, ReplayPolicy, RespondSso, Saml, SamlValidationContext, SpDescriptor,
        SsoEndpoint, Subject,
    };
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    use super::*;
    use crate::auth::{
        AuthContext, AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig,
    };
    use crate::bff::passkey_proof::Action;
    use crate::bff::soft_passkey_tests::SoftPasskey;
    use crate::bff::{Bff, CSRF_HEADER, Error, FETCH_SITE, oidc, saml};
    use crate::routes;
    use crate::step_up::{
        CHALLENGE_HEADER, PROOF_HEADER, ProofScope, STEP_UP_DOMAIN, issue_challenge, proof_payload,
    };
    use crate::store::kv::Expect;

    struct TempMetadataFile(PathBuf, PathBuf);

    impl TempMetadataFile {
        fn write(name: &str, contents: &str) -> Self {
            let dir = crate::boot_config::private_test_base_dir()
                .join(format!("grdr-bff-{name}-{}", uuid::Uuid::now_v7().simple()));
            crate::boot_config::create_private_scratch_dir(&dir);
            let path = dir.join(format!("{name}.xml"));
            std::fs::write(&path, contents).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            Self(path, dir)
        }
    }

    impl Drop for TempMetadataFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    fn strip_saml_signatures(xml: &str) -> String {
        let mut out = String::new();
        let mut rest = xml;
        while let Some((before, after)) = rest.split_once("<ds:Signature") {
            out.push_str(before);
            let (_, tail) = after.split_once("</ds:Signature>").unwrap();
            rest = tail;
        }
        out.push_str(rest);
        out
    }

    fn first_cookie(headers: &axum::http::HeaderMap, name_prefix: &str) -> String {
        headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|v| v.split(';').next())
            .find(|v| v.starts_with(name_prefix))
            .unwrap()
            .to_owned()
    }

    async fn register_soft_passkey(
        router: &Router,
        cookie: &str,
        csrf: &str,
        label: &str,
        proof: Option<&str>,
        cred: &SoftPasskey,
    ) -> StatusCode {
        let mut req = request(Method::POST, SHOP, "/auth/webauthn/register/start", cookie)
            .header(CSRF_HEADER, csrf);
        if let Some(p) = proof {
            req = req.header("x-grdr-passkey-proof", p);
        }
        let start = send(router, req, json!({ "label": label }).to_string()).await;
        if start.status() != StatusCode::OK {
            return start.status();
        }
        let start_json: Value =
            serde_json::from_slice(&to_bytes(start.into_body(), 8192).await.unwrap()).unwrap();
        let chal_id = start_json["id"].as_str().unwrap();
        let challenge = start_json["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap();
        let att = cred.registration_json(challenge, SHOP, &format!("https://{SHOP}"));
        let finish = send(
            router,
            request(Method::POST, SHOP, "/auth/webauthn/register/finish", cookie)
                .header(CSRF_HEADER, csrf),
            json!({ "id": chal_id, "credential": att }).to_string(),
        )
        .await;
        finish.status()
    }

    async fn obtain_soft_proof(
        router: &Router,
        cookie: &str,
        csrf: &str,
        target: (&str, &str, &str, &[u8]),
        signer: &mut SoftPasskey,
    ) -> String {
        let (method, path, content_type, body_bytes) = target;
        let action = json!({
            "method": method,
            "path": path,
            "if_match": "",
            "content_type": content_type,
            "body_sha256": sha256_hex(body_bytes),
        });
        let st = send(
            router,
            request(Method::POST, SHOP, "/auth/webauthn/step-up/start", cookie)
                .header(CSRF_HEADER, csrf),
            action.to_string(),
        )
        .await;
        assert_eq!(st.status(), StatusCode::OK);
        let st_json: Value =
            serde_json::from_slice(&to_bytes(st.into_body(), 8192).await.unwrap()).unwrap();
        let id = st_json["id"].as_str().unwrap();
        let challenge = st_json["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap();
        let assertion = signer.assertion_json(challenge, SHOP, &format!("https://{SHOP}"));
        let fin = send(
            router,
            request(Method::POST, SHOP, "/auth/webauthn/step-up/finish", cookie)
                .header(CSRF_HEADER, csrf),
            json!({ "id": id, "credential": assertion }).to_string(),
        )
        .await;
        assert_eq!(fin.status(), StatusCode::OK);
        let fin_json: Value =
            serde_json::from_slice(&to_bytes(fin.into_body(), 4096).await.unwrap()).unwrap();
        fin_json["proof"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn saml_sp_flow_accepts_sha256_and_rejects_replay_wrong_audience_sha1_and_certless_metadata()
     {
        let app = app();
        let mut console = Bff::new(
            app.clone(),
            AuthPlane::Console,
            format!("https://{SHOP}").parse().unwrap(),
        )
        .unwrap();

        let certless_xml = r#"<EntityDescriptor entityID="https://idp.example.test/metadata" xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso/redirect"/></IDPSSODescriptor></EntityDescriptor>"#;
        let certless_file = TempMetadataFile::write("certless", certless_xml);
        let certless_cfg = saml::Config {
            idp_entity_id: "https://idp.example.test/metadata".into(),
            idp_metadata_file: certless_file.0.clone(),
            accounts: BTreeMap::from([("saml-alice".into(), console_account("acc_saml"))]),
        };
        assert!(matches!(
            saml::Service::new(&console, certless_cfg),
            Err(Error::Invalid)
        ));

        let (idp_key_pem, idp_cert_pem) = generate_rsa_test_x509_pem("idp.example.test").unwrap();
        let idp = Saml::idp(
            IdpConfig::builder(EntityId::try_new("https://idp.example.test/metadata").unwrap())
                .sso_endpoint(
                    SsoEndpoint::redirect("https://idp.example.test/sso/redirect").unwrap(),
                )
                .credentials(Credentials {
                    signing_key: Some(PrivateKeyPem::new(&idp_key_pem)),
                    signing_certificate: Some(CertificatePem::new(&idp_cert_pem)),
                    ..Credentials::default()
                })
                .validation(IdpValidationPolicy::recommended())
                .build()
                .unwrap(),
        )
        .unwrap();
        let md_file = TempMetadataFile::write("idp", idp.metadata_xml());
        let sp_svc = Arc::new(
            saml::Service::new(
                &console,
                saml::Config {
                    idp_entity_id: "https://idp.example.test/metadata".into(),
                    idp_metadata_file: md_file.0.clone(),
                    accounts: BTreeMap::from([("saml-alice".into(), console_account("acc_saml"))]),
                },
            )
            .unwrap(),
        );
        console.saml = Some(sp_svc);
        let console = Arc::new(console);
        let router = routes::build_console_router_with_security(
            app,
            None,
            ServerSecurityConfig {
                bff: Some(console.clone()),
                ..Default::default()
            },
        );

        let sp_md = send(
            &router,
            request(Method::GET, SHOP, "/auth/saml/metadata", ""),
            Body::empty(),
        )
        .await;
        assert_eq!(sp_md.status(), StatusCode::OK);
        let sp_xml =
            String::from_utf8(to_bytes(sp_md.into_body(), 65536).await.unwrap().to_vec()).unwrap();
        let sp_desc =
            SpDescriptor::from_metadata_xml(&sp_xml, MetadataTrustPolicy::UnsignedForCompatibility)
                .unwrap();

        let start_login = || async {
            let resp = send(
                &router,
                Request::builder()
                    .uri("/auth/saml/login")
                    .header(header::HOST, SHOP)
                    .header(FETCH_SITE, "same-origin"),
                Body::empty(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::SEE_OTHER);
            let cookie = first_cookie(resp.headers(), "__Host-grdr_console_saml=");
            let loc: url::Url = resp.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            let req = idp
                .receive_sso(
                    &sp_desc,
                    BrowserInput::<AuthnRequest>::redirect(loc.query().unwrap()),
                    SamlValidationContext::new(
                        SystemTime::now(),
                        ReplayPolicy::DisabledForCompatibility,
                    ),
                )
                .unwrap();
            let sso_resp = idp
                .respond_sso(
                    &sp_desc,
                    &req,
                    Subject::new(NameId::persistent("saml-alice").unwrap(), Vec::new()),
                    RespondSso::post(),
                )
                .unwrap();
            let fields = sso_resp.post_form().unwrap().fields().to_vec();
            let saml_response = fields
                .iter()
                .find(|f| f.name() == "SAMLResponse")
                .unwrap()
                .value()
                .to_owned();
            let relay_state = fields
                .iter()
                .find(|f| f.name() == "RelayState")
                .unwrap()
                .value()
                .to_owned();
            (cookie, saml_response, relay_state)
        };

        let post_acs = |cookie: Option<&str>, saml_response: &str, relay_state: &str| {
            let encoded = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("SAMLResponse", saml_response)
                .append_pair("RelayState", relay_state)
                .finish();
            let mut b = Request::builder()
                .method(Method::POST)
                .uri("/auth/saml/acs")
                .header(header::HOST, SHOP)
                .header(header::ORIGIN, format!("https://{SHOP}"))
                .header(FETCH_SITE, "cross-site")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some(c) = cookie {
                b = b.header(header::COOKIE, c);
            }
            send(&router, b, encoded)
        };

        // 1. Valid SHA-256 response creates session and missing flow cookie is rejected.
        let (flow_cookie, saml_response, relay_state) = start_login().await;
        assert_eq!(
            post_acs(None, &saml_response, &relay_state).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let acs_ok = post_acs(Some(&flow_cookie), &saml_response, &relay_state).await;
        assert_eq!(acs_ok.status(), StatusCode::SEE_OTHER);
        let sess_cookie = first_cookie(acs_ok.headers(), "__Host-grdr_console_session=");
        let sess = session_json(&router, &sess_cookie).await;
        assert_eq!(sess["sign_in_method"], "saml");
        assert_eq!(sess["account"]["id"], "acc_saml");

        // 2. Single-use flow & SAML replay cache reject reuse.
        assert_eq!(
            post_acs(Some(&flow_cookie), &saml_response, &relay_state)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let mut replay = saml::Replay(&console);
        let exp = SystemTime::now() + Duration::from_secs(60);
        let rk = ReplayKey::AssertionId(AssertionId::try_new("_assert_replay_1").unwrap());
        assert!(replay.check_and_store(rk.clone(), exp).is_ok());
        assert!(replay.check_and_store(rk, exp).is_err());

        // 3. Wrong audience re-signed with RSA-SHA256 is rejected.
        let (flow2, resp2, relay2) = start_login().await;
        let xml2 = String::from_utf8(base64_decode(&resp2).unwrap()).unwrap();
        let expected_aud = format!("https://{SHOP}/auth/saml/metadata");
        assert!(xml2.contains(&expected_aud));
        let bad_aud_xml = xml2.replace(&expected_aud, "https://evil.example.test/metadata");
        let load_key = load_private_key(&idp_key_pem, None).unwrap();
        let bad_aud_signed = construct_saml_signature(
            &strip_saml_signatures(&bad_aud_xml),
            true,
            &load_key,
            &idp_cert_pem,
            RSA_SHA256,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(
            post_acs(
                Some(&flow2),
                &base64_encode(bad_aud_signed.as_bytes()),
                &relay2
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );

        // 4. RSA-SHA1 signature is rejected by StrictRsaSha2.
        let (flow3, resp3, relay3) = start_login().await;
        let xml3 = String::from_utf8(base64_decode(&resp3).unwrap()).unwrap();
        let sha1_signed = construct_saml_signature(
            &strip_saml_signatures(&xml3),
            true,
            &load_key,
            &idp_cert_pem,
            RSA_SHA1,
            &[],
            None,
        )
        .unwrap();
        assert_eq!(
            post_acs(
                Some(&flow3),
                &base64_encode(sha1_signed.as_bytes()),
                &relay3
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn oidc_flow_caches_jwks_rotates_keys_throttles_unknown_kid_and_rejects_bad_callbacks() {
        #[derive(Clone)]
        struct MockOidc {
            issuer: String,
            rings: Arc<Vec<TokenKeyRing>>,
            active_token_ring: Arc<AtomicUsize>,
            active_jwks_ring: Arc<AtomicUsize>,
            jwks_hits: Arc<AtomicUsize>,
            expected_nonce: Arc<std::sync::Mutex<String>>,
        }

        let rings = Arc::new(vec![
            TokenKeyRing::generate().unwrap(),
            TokenKeyRing::generate().unwrap(),
            TokenKeyRing::generate().unwrap(),
        ]);
        let jwks_hits = Arc::new(AtomicUsize::new(0));
        let active_token_ring = Arc::new(AtomicUsize::new(0));
        let active_jwks_ring = Arc::new(AtomicUsize::new(0));
        let expected_nonce = Arc::new(std::sync::Mutex::new(String::new()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let state = MockOidc {
            issuer: issuer.clone(),
            rings: rings.clone(),
            active_token_ring: active_token_ring.clone(),
            active_jwks_ring: active_jwks_ring.clone(),
            jwks_hits: jwks_hits.clone(),
            expected_nonce: expected_nonce.clone(),
        };
        let idp_app = Router::new()
            .route(
                "/token",
                post({
                    let st = state.clone();
                    move || {
                        let st = st.clone();
                        async move {
                            let now = Timestamp::now().as_second();
                            let nonce = st.expected_nonce.lock().unwrap().clone();
                            let ring = &st.rings[st.active_token_ring.load(Ordering::SeqCst)];
                            let token = ring
                                .sign_jwt(
                                    "JWT",
                                    &json!({
                                        "iss": st.issuer,
                                        "aud": "console-client",
                                        "sub": "oidc-alice",
                                        "iat": now,
                                        "exp": now.saturating_add(60),
                                        "nonce": nonce,
                                    }),
                                )
                                .unwrap();
                            Json(json!({ "id_token": token }))
                        }
                    }
                }),
            )
            .route(
                "/jwks",
                get({
                    let st = state.clone();
                    move || {
                        let st = st.clone();
                        async move {
                            st.jwks_hits.fetch_add(1, Ordering::SeqCst);
                            let idx = st.active_jwks_ring.load(Ordering::SeqCst);
                            Json(st.rings[idx].jwk_set())
                        }
                    }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(listener, idp_app).await;
        });

        let app = app();
        let mut console = Bff::new(
            app.clone(),
            AuthPlane::Console,
            format!("https://{SHOP}").parse().unwrap(),
        )
        .unwrap();
        let rp = Arc::new(
            oidc::Rp::new_for_local_idp_test(
                &console,
                oidc::Config {
                    issuer: issuer.clone(),
                    authorization_endpoint: format!("{issuer}/authorize").parse().unwrap(),
                    token_endpoint: format!("{issuer}/token").parse().unwrap(),
                    jwks_uri: format!("{issuer}/jwks").parse().unwrap(),
                    client_id: "console-client".into(),
                    client_secret_env: None,
                    client_secret_method: oidc::ClientSecretMethod::default(),
                    accounts: BTreeMap::from([("oidc-alice".into(), console_account("acc_oidc"))]),
                },
            )
            .unwrap(),
        );
        console.oidc = Some(rp.clone());
        let console = Arc::new(console);
        let router = routes::build_console_router_with_security(
            app,
            None,
            ServerSecurityConfig {
                bff: Some(console.clone()),
                ..Default::default()
            },
        );

        let begin = || async {
            let resp = send(
                &router,
                Request::builder()
                    .uri("/auth/login")
                    .header(header::HOST, SHOP)
                    .header(FETCH_SITE, "same-origin"),
                Body::empty(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::SEE_OTHER);
            let cookie = first_cookie(resp.headers(), "__Host-grdr_console_oidc=");
            let loc: url::Url = resp.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            let pairs: BTreeMap<String, String> = loc.query_pairs().into_owned().collect();
            let auth_state = pairs["state"].clone();
            let nonce = pairs["nonce"].clone();
            (cookie, auth_state, nonce)
        };

        let finish = |cookie: Option<&str>, auth_state: &str| {
            let mut b = Request::builder()
                .uri(format!("/auth/callback?code=code-1&state={auth_state}"))
                .header(header::HOST, SHOP)
                .header(FETCH_SITE, "same-origin");
            if let Some(c) = cookie {
                b = b.header(header::COOKIE, c);
            }
            send(&router, b, Body::empty())
        };

        // 1. Initial login fetches JWKS once.
        let (c1, st1, n1) = begin().await;
        *expected_nonce.lock().unwrap() = n1;
        let cb1 = finish(Some(&c1), &st1).await;
        assert_eq!(cb1.status(), StatusCode::SEE_OTHER);
        assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);
        let sess1 = first_cookie(cb1.headers(), "__Host-grdr_console_session=");
        assert_eq!(
            session_json(&router, &sess1).await["sign_in_method"],
            "oidc"
        );

        // 2. Second login reuses cached JWKS (hits remains 1).
        let (c2, st2, n2) = begin().await;
        *expected_nonce.lock().unwrap() = n2;
        assert_eq!(
            finish(Some(&c2), &st2).await.status(),
            StatusCode::SEE_OTHER
        );
        assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);

        // 3. Unknown kid within cooldown does not hammer /jwks and rejects.
        active_token_ring.store(2, Ordering::SeqCst);
        let (c3, st3, n3) = begin().await;
        *expected_nonce.lock().unwrap() = n3;
        assert_eq!(
            finish(Some(&c3), &st3).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);

        // 4. After cooldown elapses, key rotation triggers JWKS refresh and succeeds.
        active_token_ring.store(1, Ordering::SeqCst);
        active_jwks_ring.store(1, Ordering::SeqCst);
        rp.age_jwks_cache(301).await;
        let (c4, st4, n4) = begin().await;
        *expected_nonce.lock().unwrap() = n4;
        assert_eq!(
            finish(Some(&c4), &st4).await.status(),
            StatusCode::SEE_OTHER
        );
        assert_eq!(jwks_hits.load(Ordering::SeqCst), 2);

        // 5. Missing flow cookie, mismatched state, and wrong nonce all fail.
        let (c5, st5, _n5) = begin().await;
        *expected_nonce.lock().unwrap() = "wrong-nonce".into();
        assert_eq!(finish(None, &st5).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            finish(Some(&c5), "wrong-state").await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            finish(Some(&c5), &st5).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn cedar_person_proof_age_and_cli_bearer_step_up_work_with_operator_bff() {
        let step_up_ctx = AuthContext {
            principal_id: "op_cli".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Operator,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["platform-operator".into()],
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::StepUpVerified,
        };
        assert!(
            crate::bff::operator_policy::authorize_passkey_action(
                &app(),
                &step_up_ctx,
                OPERATOR_APPLY,
                Some(60),
            )
            .is_ok()
        );
        assert_eq!(
            crate::bff::operator_policy::authorize_passkey_action(
                &app(),
                &step_up_ctx,
                OPERATOR_APPLY,
                Some(301),
            ),
            Err(Error::Forbidden)
        );
        assert_eq!(
            crate::bff::operator_policy::authorize_passkey_action(
                &app(),
                &step_up_ctx,
                OPERATOR_APPLY,
                None,
            ),
            Err(Error::Forbidden)
        );

        let app = app();
        let operator = realm(&app, AuthPlane::Operator, OPERATOR);
        let cli_kp = SigningKeypair::from_seed(sha256_digest(b"operator-cli-step-up"));
        let cli_auth = AuthContext {
            principal_id: "op_cli".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Operator,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["platform-observer".into(), "platform-operator".into()],
            token_scopes: None,
            sponsor: None,
            confirmation: ConfirmAssertion::ConfirmedIntent,
        };
        let challenge = issue_challenge(&app.operator_plane.kv, 60, &cli_auth).unwrap();
        let mut principals = BTreeMap::new();
        principals.insert(
            "cli-op-token".into(),
            PrincipalIdentity {
                principal_id: "op_cli".into(),
                tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
                plane: AuthPlane::Operator,
                kind: crate::auth::PrincipalKind::ServiceAccount,
                roles: vec!["platform-observer".into(), "platform-operator".into()],
                assurance: ConfirmAssertion::ConfirmedIntent,
            },
        );
        let sec = ServerSecurityConfig {
            operator_token: Some("static-op-token".into()),
            principal_tokens: principals,
            step_up_public_keys: BTreeMap::from([("op_cli".into(), cli_kp.public_key_b64())]),
            bff: Some(operator),
            ..Default::default()
        };
        let router = routes::build_operator_router_with_security(app, None, sec);

        let state_resp = send(
            &router,
            Request::builder()
                .method(Method::POST)
                .uri(OPERATOR_STATE)
                .header(header::HOST, OPERATOR)
                .header(header::AUTHORIZATION, "Bearer cli-op-token")
                .header("connect-protocol-version", "1")
                .header(header::CONTENT_TYPE, "application/json"),
            "{}",
        )
        .await;
        assert_eq!(state_resp.status(), StatusCode::OK);
        let state_json: Value =
            serde_json::from_slice(&to_bytes(state_resp.into_body(), 16384).await.unwrap())
                .unwrap();
        let active = &state_json["runtime_config"];

        let stage_req = StageConfigRevisionRequest {
            capture_level: "metadata-and-signals".into(),
            privacy_profile: active["privacy_profile"]
                .as_str()
                .unwrap_or("standard")
                .into(),
            retention_preset: active["retention_preset"]
                .as_str()
                .unwrap_or("default")
                .into(),
            otlp_enabled: active["otlp_enabled"].as_bool().unwrap_or(false),
            release_channel: active["release_channel"]
                .as_str()
                .unwrap_or("stable")
                .into(),
            summary: "CLI step-up widening".into(),
        };
        let stage_body = serde_json::to_string(&stage_req).unwrap();
        let cli_src = crate::confirm::test_support::pair_headers(&[
            ("host", OPERATOR),
            ("authorization", "Bearer cli-op-token"),
            ("connect-protocol-version", "1"),
            ("content-type", "application/json"),
        ]);
        let stage_confirm = crate::confirm::test_support::preview_confirm_headers(
            &router,
            Method::POST,
            "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision",
            &cli_src,
            stage_body.as_bytes(),
        )
        .await;
        let mut stage_builder = Request::builder()
            .method(Method::POST)
            .uri("/grdr.operator.v1alpha1.OperatorService/StageConfigRevision")
            .header(header::HOST, OPERATOR)
            .header(header::AUTHORIZATION, "Bearer cli-op-token")
            .header("connect-protocol-version", "1")
            .header(header::CONTENT_TYPE, "application/json");
        for (k, v) in stage_confirm {
            stage_builder = stage_builder.header(k, v);
        }
        let stage_resp = send(&router, stage_builder, stage_body).await;
        assert_eq!(stage_resp.status(), StatusCode::OK);
        let stage_json: Value =
            serde_json::from_slice(&to_bytes(stage_resp.into_body(), 8192).await.unwrap()).unwrap();
        let rev_id = stage_json["revision"]["revisionId"]
            .as_str()
            .or_else(|| stage_json["revision"]["revision_id"].as_str())
            .unwrap()
            .to_owned();

        let apply_body = serde_json::to_string(&ApplyConfigRevisionRequest {
            revision_id: rev_id,
        })
        .unwrap();
        let body_sha = sha256_hex(apply_body.as_bytes());
        let sig = cli_kp.sign_bytes(
            STEP_UP_DOMAIN,
            &proof_payload(
                "op_cli",
                &challenge.challenge,
                ProofScope {
                    method: "POST",
                    path: OPERATOR_APPLY,
                    if_match: "",
                    body_sha256: &body_sha,
                },
            ),
        );
        let apply_confirm = crate::confirm::test_support::preview_confirm_headers(
            &router,
            Method::POST,
            OPERATOR_APPLY,
            &cli_src,
            apply_body.as_bytes(),
        )
        .await;
        let mut apply_builder = Request::builder()
            .method(Method::POST)
            .uri(OPERATOR_APPLY)
            .header(header::HOST, OPERATOR)
            .header(header::AUTHORIZATION, "Bearer cli-op-token")
            .header("connect-protocol-version", "1")
            .header(CHALLENGE_HEADER, &challenge.challenge)
            .header(PROOF_HEADER, sig)
            .header(header::CONTENT_TYPE, "application/json");
        for (k, v) in apply_confirm {
            apply_builder = apply_builder.header(k, v);
        }
        let apply_resp = send(&router, apply_builder, apply_body).await;
        assert_eq!(apply_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn ceremony_rate_limiter_isolates_client_ips_and_purge_reclaims_tombstones() {
        let app = app();
        let cap = usize::try_from(
            app.limits
                .server
                .rest
                .rate_limit_default_per_min
                .saturating_add(app.limits.server.rest.rate_limit_burst),
        )
        .unwrap_or(512)
        .saturating_add(10);
        let mut bff = Bff::new(
            app.clone(),
            AuthPlane::Operator,
            format!("https://{OPERATOR}").parse().unwrap(),
        )
        .unwrap();
        bff.bootstrap = Some(crate::bff::bootstrap::Delivery::Terminal);
        let _tok = bff.bootstrap_notice().unwrap();
        bff.kv
            .put(bff.realm, "pending/tombstone", Expect::Absent, &Value::Null)
            .unwrap();
        bff.kv
            .put(bff.realm, "session/tombstone", Expect::Absent, &Value::Null)
            .unwrap();
        bff.kv
            .put(
                bff.realm,
                "replay/saml/tombstone",
                Expect::Absent,
                &Value::Null,
            )
            .unwrap();
        bff.kv
            .put(bff.realm, "epoch/keep", Expect::Absent, &7_u64)
            .unwrap();
        bff.purge_expired().unwrap();
        assert!(
            bff.kv
                .get::<Value>(bff.realm, "pending/tombstone")
                .unwrap()
                .is_none()
        );
        assert!(
            bff.kv
                .get::<Value>(bff.realm, "session/tombstone")
                .unwrap()
                .is_none()
        );
        assert!(
            bff.kv
                .get::<Value>(bff.realm, "replay/saml/tombstone")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            bff.kv
                .get::<u64>(bff.realm, "epoch/keep")
                .unwrap()
                .unwrap()
                .value,
            7
        );

        let router = routes::build_operator_router_with_security(
            app,
            None,
            ServerSecurityConfig {
                bff: Some(Arc::new(bff)),
                ..Default::default()
            },
        );

        let hit_ip = |ip: Ipv4Addr| {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/auth/webauthn/login/start")
                .header(header::HOST, OPERATOR)
                .header(header::ORIGIN, format!("https://{OPERATOR}"))
                .header(FETCH_SITE, "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .extension(ConnectInfo(SocketAddr::new(IpAddr::V4(ip), 4444)))
                .body(Body::from("{}"))
                .unwrap();
            let r = router.clone();
            async move { r.oneshot(req).await.unwrap().status() }
        };

        let mut saw_429 = false;
        for _ in 0..cap {
            if hit_ip(Ipv4Addr::new(127, 0, 0, 1)).await == StatusCode::TOO_MANY_REQUESTS {
                saw_429 = true;
                break;
            }
        }
        assert!(
            saw_429,
            "repeated ceremony hits from one IP must rate limit"
        );
        let other_status = hit_ip(Ipv4Addr::new(127, 0, 0, 2)).await;
        assert_ne!(other_status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn passkey_proof_routes_auth_methods_and_multi_passkey_lifecycle() {
        let valid_sha = "0".repeat(64);
        assert!(
            serde_json::from_value::<Action>(json!({
                "method": "POST", "path": "/auth/webauthn/register/start",
                "if_match": "", "content_type": "application/json", "body_sha256": valid_sha
            }))
            .unwrap()
            .validate()
            .is_ok()
        );
        assert!(
            serde_json::from_value::<Action>(json!({
                "method": "DELETE", "path": "/auth/webauthn/credentials/cred-1",
                "if_match": "", "content_type": "", "body_sha256": valid_sha
            }))
            .unwrap()
            .validate()
            .is_ok()
        );
        for denied in [
            "/auth/logout",
            "/auth/login",
            "/bff/session",
            "/auth/webauthn/credentials/",
            "/auth/webauthn/credentials/a/b",
        ] {
            assert_eq!(
                serde_json::from_value::<Action>(json!({
                    "method": "POST", "path": denied,
                    "if_match": "", "content_type": "", "body_sha256": valid_sha
                }))
                .unwrap()
                .validate(),
                Err(Error::Forbidden)
            );
        }

        // Auth-methods check on operator BFF before enrollment.
        let op_app = app();
        let mut operator = Bff::new(
            op_app.clone(),
            AuthPlane::Operator,
            format!("https://{OPERATOR}").parse().unwrap(),
        )
        .unwrap();
        operator.bootstrap = Some(crate::bff::bootstrap::Delivery::Terminal);
        let _boot_tok = operator.bootstrap_notice().unwrap();
        let op_router = routes::build_operator_router_with_security(
            op_app,
            None,
            ServerSecurityConfig {
                bff: Some(Arc::new(operator)),
                ..Default::default()
            },
        );
        let am_resp = send(
            &op_router,
            Request::builder()
                .uri("/bff/auth-methods")
                .header(header::HOST, OPERATOR)
                .header(FETCH_SITE, "same-origin"),
            Body::empty(),
        )
        .await;
        assert_eq!(am_resp.status(), StatusCode::OK);
        let am_json: Value =
            serde_json::from_slice(&to_bytes(am_resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(
            am_json,
            json!({
                "oidc": false,
                "saml": false,
                "bootstrap_available": true,
                "passkey_login": false,
            })
        );

        // Multi-passkey CRUD & recent re-auth enforcement on Console BFF.
        let c_app = app();
        let console = realm(&c_app, AuthPlane::Console, SHOP);
        let c_router = routes::build_console_router_with_security(
            c_app,
            None,
            ServerSecurityConfig {
                bff: Some(console.clone()),
                ..Default::default()
            },
        );
        let cookie1 = cookie_value(&console.issue(console_account("acc_pk")).unwrap()).to_owned();
        let csrf1 = session_json(&c_router, &cookie1).await["csrf_token"]
            .as_str()
            .unwrap()
            .to_owned();

        let mut pk1 = SoftPasskey::generate();
        assert_eq!(
            register_soft_passkey(&c_router, &cookie1, &csrf1, "Primary laptop", None, &pk1).await,
            StatusCode::NO_CONTENT
        );

        // Second passkey requires step-up proof.
        let pk2 = SoftPasskey::generate();
        assert_eq!(
            register_soft_passkey(&c_router, &cookie1, &csrf1, "Backup key", None, &pk2).await,
            StatusCode::FORBIDDEN
        );

        let reg2_body = json!({ "label": "Backup key" }).to_string();
        let reg2_proof = obtain_soft_proof(
            &c_router,
            &cookie1,
            &csrf1,
            (
                "POST",
                "/auth/webauthn/register/start",
                "application/json",
                reg2_body.as_bytes(),
            ),
            &mut pk1,
        )
        .await;
        assert_eq!(
            register_soft_passkey(
                &c_router,
                &cookie1,
                &csrf1,
                "Backup key",
                Some(&reg2_proof),
                &pk2
            )
            .await,
            StatusCode::NO_CONTENT
        );

        let list_resp = send(
            &c_router,
            request(Method::GET, SHOP, "/auth/webauthn/credentials", &cookie1),
            Body::empty(),
        )
        .await;
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: Value =
            serde_json::from_slice(&to_bytes(list_resp.into_body(), 4096).await.unwrap()).unwrap();
        let creds = list_json.as_array().unwrap();
        assert_eq!(creds.len(), 2);
        let second_id = creds[1]["id"].as_str().unwrap().to_owned();
        let del_path = format!("/auth/webauthn/credentials/{second_id}");

        assert_eq!(
            send(
                &c_router,
                Request::builder()
                    .method(Method::DELETE)
                    .uri(&del_path)
                    .header(header::HOST, SHOP)
                    .header(header::ORIGIN, format!("https://{SHOP}"))
                    .header(FETCH_SITE, "same-origin")
                    .header(header::COOKIE, &cookie1)
                    .header(CSRF_HEADER, &csrf1),
                Body::empty(),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        let del_proof = obtain_soft_proof(
            &c_router,
            &cookie1,
            &csrf1,
            ("DELETE", &del_path, "", b""),
            &mut pk1,
        )
        .await;
        assert_eq!(
            send(
                &c_router,
                Request::builder()
                    .method(Method::DELETE)
                    .uri(&del_path)
                    .header(header::HOST, SHOP)
                    .header(header::ORIGIN, format!("https://{SHOP}"))
                    .header(FETCH_SITE, "same-origin")
                    .header(header::COOKIE, &cookie1)
                    .header(CSRF_HEADER, &csrf1)
                    .header("x-grdr-passkey-proof", del_proof),
                Body::empty(),
            )
            .await
            .status(),
            StatusCode::NO_CONTENT
        );

        // First-passkey registration rejects stale authenticated_at.
        let stale_cookie =
            cookie_value(&console.issue(console_account("acc_stale")).unwrap()).to_owned();
        let stale_csrf = session_json(&c_router, &stale_cookie).await["csrf_token"]
            .as_str()
            .unwrap()
            .to_owned();
        console.backdate_session(&stale_cookie, 10_000).unwrap();
        let stale_resp = send(
            &c_router,
            request(
                Method::POST,
                SHOP,
                "/auth/webauthn/register/start",
                &stale_cookie,
            )
            .header(CSRF_HEADER, &stale_csrf),
            json!({ "label": "Stale attempt" }).to_string(),
        )
        .await;
        assert_eq!(stale_resp.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn validate_accounts_and_bootstrap_match_principals_plane_scope_and_id_rules() {
        let state = app();
        let console = realm(&state, AuthPlane::Console, SHOP);
        let operator = realm(&state, AuthPlane::Operator, OPERATOR);

        let empty_scopes = BTreeMap::from([(
            "sub-empty".into(),
            Account {
                id: "acc_alice".into(),
                tenant: state.org_id().to_string(),
                roles: vec![],
            },
        )]);
        assert!(config::validate_accounts(&console, &empty_scopes).is_ok());

        for bad_console in [
            Account {
                id: "acc_alice".into(),
                tenant: state.org_id().to_string(),
                roles: vec!["".into()],
            },
            Account {
                id: "acc_alice".into(),
                tenant: state.org_id().to_string(),
                roles: vec!["policy:*".into()],
            },
            Account {
                id: "acc_alice".into(),
                tenant: state.org_id().to_string(),
                roles: vec!["policy: read".into()],
            },
            Account {
                id: "acc_alice".into(),
                tenant: state.org_id().to_string(),
                roles: vec!["platform-operator".into()],
            },
        ] {
            let accounts = BTreeMap::from([("sub-bad".into(), bad_console)]);
            assert!(config::validate_accounts(&console, &accounts).is_err());
        }
        let reserved_console = BTreeMap::from([(
            "sub-admin".into(),
            Account {
                id: crate::auth::CONSOLE_ADMIN_ID.to_ascii_uppercase(),
                tenant: state.org_id().to_string(),
                roles: vec!["auditor".into()],
            },
        )]);
        assert!(config::validate_accounts(&console, &reserved_console).is_err());

        for bad_operator in [
            Account {
                id: "opr_alice".into(),
                tenant: OPERATOR_TENANT.into(),
                roles: vec!["".into()],
            },
            Account {
                id: "opr_alice".into(),
                tenant: OPERATOR_TENANT.into(),
                roles: vec!["operator:bogus".into()],
            },
            Account {
                id: "opr_alice".into(),
                tenant: OPERATOR_TENANT.into(),
                roles: vec!["policy:*".into()],
            },
            Account {
                id: "opr_alice".into(),
                tenant: OPERATOR_TENANT.into(),
                roles: vec!["auditor".into()],
            },
            Account {
                id: "opr_BOOTSTRAP_OWNER".into(),
                tenant: OPERATOR_TENANT.into(),
                roles: vec!["platform-observer".into()],
            },
        ] {
            let accounts = BTreeMap::from([("sub-bad-op".into(), bad_operator)]);
            assert!(config::validate_accounts(&operator, &accounts).is_err());
        }

        assert!(bootstrap::is_bootstrap_account(&Account {
            id: "opr_BOOTSTRAP_OWNER".into(),
            tenant: "OPERATOR-REALM".into(),
            roles: vec!["platform-operator".into()],
        }));
        assert!(!bootstrap::is_bootstrap_account(&Account {
            id: "opr_alice".into(),
            tenant: OPERATOR_TENANT.into(),
            roles: vec!["platform-observer".into()],
        }));
    }

    #[tokio::test]
    async fn device_plane_is_rejected_by_bff() {
        let state = app();
        let origin: Url = format!("https://{SHOP}").parse().unwrap();
        assert!(matches!(
            Bff::new(state.clone(), AuthPlane::Device, origin),
            Err(Error::Invalid)
        ));
        let console = realm(&state, AuthPlane::Console, SHOP);
        let session = console.issue(console_account("acc_dev_test")).unwrap();
        let cookie = cookie_value(&session);
        assert_eq!(
            send(
                &console.clone().router(AuthPlane::Device),
                request(Method::GET, SHOP, "/bff/session", cookie),
                Body::empty(),
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
        let mut req = request(Method::GET, SHOP, "/bff/session", cookie)
            .body(Body::empty())
            .unwrap();
        assert!(matches!(
            console.auth(&mut req, AuthPlane::Device).await,
            Err(Error::Forbidden)
        ));
    }

    #[tokio::test]
    async fn operator_browser_session_proxies_organisation_service() {
        use grdr_proto::api::operator_organisation::{
            CANCEL_DELETION, CREATE, DELETE, GET, LIST, RESUME, SUSPEND,
        };
        use grdr_server_config::state_layout;

        let dir = std::env::temp_dir().join(format!("grdr-bff-org-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let initial = crate::store::organisation::Organisation::new(
            "Seed Org",
            crate::store::organisation::OwnerOfRecord::Customer,
            "opr_seed".into(),
        )
        .unwrap();
        let initial_id = initial.id.clone();
        crate::store::organisation::OrganisationDirectory::open_embedded(Some(&dir))
            .unwrap()
            .insert_initial(&initial)
            .unwrap();
        let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
        let console = realm(&state, AuthPlane::Console, SHOP);
        let operator = realm(&state, AuthPlane::Operator, OPERATOR);

        let console_cookie = console
            .issue(Account {
                id: "acc_alice".into(),
                tenant: initial_id.as_str().into(),
                roles: vec!["auditor".into()],
            })
            .unwrap();
        let reader_cookie = operator
            .issue(Account {
                id: "opr_reader".into(),
                tenant: OPERATOR_TENANT.into(),
                roles: vec!["platform-observer".into()],
            })
            .unwrap();
        let writer_one_cookie = operator
            .issue(Account {
                id: "opr_alice".into(),
                tenant: OPERATOR_TENANT.into(),
                roles: vec!["platform-operator".into()],
            })
            .unwrap();
        let writer_two_cookie = operator
            .issue(Account {
                id: "opr_bob".into(),
                tenant: OPERATOR_TENANT.into(),
                roles: vec!["platform-operator".into()],
            })
            .unwrap();

        let router = routes::build_operator_router_with_security(
            state.clone(),
            None,
            ServerSecurityConfig {
                bff: Some(operator.clone()),
                ..Default::default()
            },
        );
        let op_session_csrf = |cookie: &HeaderValue| {
            let router = router.clone();
            let raw = cookie_value(cookie).to_owned();
            async move {
                let res = send(
                    &router,
                    request(Method::GET, OPERATOR, "/bff/session", &raw),
                    Body::empty(),
                )
                .await;
                assert_eq!(res.status(), StatusCode::OK);
                let json: Value =
                    serde_json::from_slice(&to_bytes(res.into_body(), 8192).await.unwrap())
                        .unwrap();
                json["csrf_token"].as_str().unwrap().to_owned()
            }
        };
        let reader_csrf = op_session_csrf(&reader_cookie).await;
        let writer_one_csrf = op_session_csrf(&writer_one_cookie).await;
        let writer_two_csrf = op_session_csrf(&writer_two_cookie).await;

        assert_eq!(
            send(
                &router,
                request(Method::POST, OPERATOR, LIST, cookie_value(&console_cookie))
                    .header(CSRF_HEADER, &writer_one_csrf),
                "{}",
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );

        for stale in ["Create", "Get", "List", "Suspend", "Delete"] {
            let path = format!("/grdr.operator.v1alpha1.OrganisationService/{stale}");
            let mut req = request(
                Method::POST,
                OPERATOR,
                &path,
                cookie_value(&writer_one_cookie),
            )
            .header(CSRF_HEADER, &writer_one_csrf)
            .header("x-grdr-confirm", "confirmed")
            .body(Body::from("{}"))
            .unwrap();
            assert!(
                matches!(
                    operator.auth(&mut req, AuthPlane::Operator).await,
                    Err(Error::Forbidden)
                ),
                "stale route {path} must stay blocked by operator BFF"
            );
        }
        assert_eq!(
            send(
                &router,
                request(
                    Method::POST,
                    OPERATOR,
                    "/grdr.operator.v1alpha1.OperatorService/RunBackupDrill",
                    cookie_value(&writer_one_cookie),
                )
                .header(CSRF_HEADER, &writer_one_csrf)
                .header("x-grdr-confirm", "confirmed"),
                "{}",
            )
            .await
            .status(),
            StatusCode::FORBIDDEN,
            "mounted non-browser OperatorService RPC must return 403 for browser sessions"
        );

        for method in [Method::GET, Method::POST] {
            let mut list_req =
                request(method.clone(), OPERATOR, LIST, cookie_value(&reader_cookie));
            if method == Method::POST {
                list_req = list_req.header(CSRF_HEADER, &reader_csrf);
            }
            let list_res = send(
                &router,
                list_req,
                if method == Method::POST {
                    Body::from("{}")
                } else {
                    Body::empty()
                },
            )
            .await;
            assert_eq!(list_res.status(), StatusCode::OK, "list {method}");
            let get_path = if method == Method::GET {
                format!("{GET}?organisationId={initial_id}")
            } else {
                GET.to_owned()
            };
            let mut get_req = request(
                method.clone(),
                OPERATOR,
                &get_path,
                cookie_value(&reader_cookie),
            );
            if method == Method::POST {
                get_req = get_req.header(CSRF_HEADER, &reader_csrf);
            }
            let get_res = send(
                &router,
                get_req,
                if method == Method::POST {
                    Body::from(json!({"organisationId": initial_id.as_str()}).to_string())
                } else {
                    Body::empty()
                },
            )
            .await;
            if method == Method::POST {
                assert_eq!(get_res.status(), StatusCode::OK, "get {method}");
            }
        }
        assert_eq!(
            send(
                &router,
                request(Method::POST, OPERATOR, GET, cookie_value(&reader_cookie))
                    .header(CSRF_HEADER, &reader_csrf),
                json!({"organisationId": initial_id.as_str()}).to_string(),
            )
            .await
            .status(),
            StatusCode::OK
        );

        // Read-only operator session fails on scope check (not route allowlist).
        let read_only_suspend = send(
            &router,
            request(
                Method::POST,
                OPERATOR,
                SUSPEND,
                cookie_value(&reader_cookie),
            )
            .header(CSRF_HEADER, &reader_csrf)
            .header("x-grdr-confirm", "confirmed"),
            json!({"organisationId": initial_id.as_str()}).to_string(),
        )
        .await;
        assert_eq!(read_only_suspend.status(), StatusCode::FORBIDDEN);
        let denied_body: Value =
            serde_json::from_slice(&to_bytes(read_only_suspend.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(denied_body["code"], "permission_denied");

        // Mutating lifecycle RPCs enforce X-Grdr-Confirm via Connect confirmation check.
        for (path, payload) in [
            (
                CREATE,
                json!({"name": "New Co", "requestId": "bff-unconfirmed"}),
            ),
            (SUSPEND, json!({"organisationId": initial_id.as_str()})),
            (RESUME, json!({"organisationId": initial_id.as_str()})),
            (
                DELETE,
                json!({"organisationId": initial_id.as_str(), "confirmation": initial_id.as_str()}),
            ),
            (
                CANCEL_DELETION,
                json!({"organisationId": initial_id.as_str()}),
            ),
        ] {
            let unconfirmed = send(
                &router,
                request(
                    Method::POST,
                    OPERATOR,
                    path,
                    cookie_value(&writer_one_cookie),
                )
                .header(CSRF_HEADER, &writer_one_csrf),
                payload.to_string(),
            )
            .await;
            assert_eq!(
                unconfirmed.status(),
                StatusCode::PRECONDITION_FAILED,
                "{path} without X-Grdr-Confirm"
            );
        }

        // Suspend -> Resume -> 2-operator Delete proposal -> CancelDeletion -> Delete & shred -> Create.
        let send_confirmed =
            |cookie: &HeaderValue, csrf: &str, path: &'static str, body: String| {
                let router = router.clone();
                let raw_cookie = cookie_value(cookie).to_owned();
                let csrf = csrf.to_owned();
                let origin = format!("https://{OPERATOR}");
                async move {
                    let raw_bytes = body.into_bytes();
                    let src = crate::confirm::test_support::pair_headers(&[
                        ("host", OPERATOR),
                        ("origin", &origin),
                        ("cookie", &raw_cookie),
                        ("sec-fetch-site", "same-origin"),
                        ("x-grdr-csrf", &csrf),
                        ("content-type", "application/json"),
                    ]);
                    let confirm = crate::confirm::test_support::preview_confirm_headers(
                        &router,
                        Method::POST,
                        path,
                        &src,
                        &raw_bytes,
                    )
                    .await;
                    let mut builder = request(Method::POST, OPERATOR, path, &raw_cookie)
                        .header(CSRF_HEADER, &csrf);
                    for (k, v) in confirm {
                        builder = builder.header(k, v);
                    }
                    send(&router, builder, Body::from(raw_bytes)).await
                }
            };

        let suspend_res = send_confirmed(
            &writer_one_cookie,
            &writer_one_csrf,
            SUSPEND,
            json!({"organisationId": initial_id.as_str()}).to_string(),
        )
        .await;
        assert_eq!(suspend_res.status(), StatusCode::OK);

        let resume_res = send_confirmed(
            &writer_one_cookie,
            &writer_one_csrf,
            RESUME,
            json!({"organisationId": initial_id.as_str()}).to_string(),
        )
        .await;
        assert_eq!(resume_res.status(), StatusCode::OK);

        let delete_req = json!({
            "organisationId": initial_id.as_str(),
            "confirmation": initial_id.as_str(),
        })
        .to_string();
        assert_eq!(
            send_confirmed(
                &writer_one_cookie,
                &writer_one_csrf,
                DELETE,
                delete_req.clone()
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_confirmed(
                &writer_two_cookie,
                &writer_two_csrf,
                DELETE,
                delete_req.clone()
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_confirmed(
                &writer_one_cookie,
                &writer_one_csrf,
                CANCEL_DELETION,
                json!({"organisationId": initial_id.as_str()}).to_string(),
            )
            .await
            .status(),
            StatusCode::OK
        );

        assert_eq!(
            send_confirmed(
                &writer_one_cookie,
                &writer_one_csrf,
                DELETE,
                delete_req.clone()
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            send_confirmed(&writer_two_cookie, &writer_two_csrf, DELETE, delete_req)
                .await
                .status(),
            StatusCode::OK
        );
        let future = jiff::Timestamp::now()
            .checked_add(jiff::SignedDuration::from_secs(
                (i64::from(state.limits.server.tenancy.deletion_cancel_window_days) + 1) * 86_400,
            ))
            .unwrap();
        state.operator_plane.sweep_deletions(future).await.unwrap();
        assert!(dir.join(state_layout::ORGANISATION_DELETED_FILE).is_file());

        let create_res = send_confirmed(
            &writer_one_cookie,
            &writer_one_csrf,
            CREATE,
            json!({"name": "Browser Created Co", "requestId": "bff-org-create-1"}).to_string(),
        )
        .await;
        assert_eq!(create_res.status(), StatusCode::OK);
        let created_json: Value =
            serde_json::from_slice(&to_bytes(create_res.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(created_json["organisation"]["name"], "Browser Created Co");

        drop(router);
        drop(console);
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
