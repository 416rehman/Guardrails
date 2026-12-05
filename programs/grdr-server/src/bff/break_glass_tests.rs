// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Break-glass through the Operator Plane browser route with a real passkey proof, and the end
//! of the shared operator token once the first operator account is enrolled.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use grdr_crypto::sha256_hex;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::tests::security_audit_e2e::SoftPasskey;
use super::{Account, Bff, CSRF_HEADER, FETCH_SITE, OPERATOR_TENANT};
use crate::auth::{
    AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalIdentity, ServerSecurityConfig,
};
use crate::routes;
use crate::store::{AppState, StorageBackend};

const HOST: &str = "operator.example.test";
const SERVICE: &str = "/grdr.operator.v1alpha1.OperatorService/";
const SHARED: &str = "shared-operator-token";

struct Operator {
    app: AppState,
    bff: Arc<Bff>,
    router: Router,
}

struct Person {
    cookie: String,
    csrf: String,
    passkey: SoftPasskey,
}

fn operator(bootstrap: bool) -> (Operator, String) {
    let app = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut bff = Bff::new(
        app.clone(),
        AuthPlane::Operator,
        format!("https://{HOST}").parse().unwrap(),
    )
    .unwrap();
    bff.bootstrap_enabled = bootstrap;
    let token = bff
        .bootstrap_token()
        .unwrap()
        .map(|t| t.to_string())
        .unwrap_or_default();
    let bff = Arc::new(bff);
    let principal = |id: &str, scopes: &[&str]| PrincipalIdentity {
        principal_id: id.into(),
        tenant_id: OPERATOR_TENANT.into(),
        plane: AuthPlane::Operator,
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        assurance: ConfirmAssertion::None,
    };
    let security = ServerSecurityConfig {
        operator_token: Some(SHARED.into()),
        principal_tokens: BTreeMap::from([
            (
                "alice-token".into(),
                principal("opr_alice", &["operator:support"]),
            ),
            (
                "oncall-token".into(),
                principal("opr_dave", &["operator:break_glass"]),
            ),
        ]),
        bff: Some(bff.clone()),
        ..Default::default()
    };
    let router = routes::build_operator_router_with_security(app.clone(), None, security);
    (Operator { app, bff, router }, token)
}

fn browser(method: Method, path: &str, cookie: &str) -> axum::http::request::Builder {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(path)
        .header(header::HOST, HOST)
        .header(header::COOKIE, cookie)
        .header(FETCH_SITE, "same-origin");
    if method == Method::POST {
        builder = builder
            .header(header::ORIGIN, format!("https://{HOST}"))
            .header(header::CONTENT_TYPE, "application/json");
    }
    builder
}

async fn send(
    router: &Router,
    request: axum::http::request::Builder,
    body: String,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let response = router
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        headers,
    )
}

async fn bearer(op: &Operator, method: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("{SERVICE}{method}"))
        .header(header::HOST, HOST)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-grdr-confirm", "confirmed");
    let (status, body, _) = send(&op.router, request, body.to_string()).await;
    (status, body)
}

async fn sign_in(op: &Operator, id: &str, scopes: &[&str]) -> Person {
    let account = Account {
        id: id.into(),
        tenant: OPERATOR_TENANT.into(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
    };
    let set_cookie = op.bff.issue(account).unwrap();
    let cookie = set_cookie
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let (status, session, _) = send(
        &op.router,
        browser(Method::GET, "/bff/session", &cookie),
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{session}");
    let csrf = session["csrf_token"].as_str().unwrap().to_owned();
    let passkey = SoftPasskey::generate();
    let (status, start, _) = send(
        &op.router,
        browser(Method::POST, "/auth/webauthn/register/start", &cookie).header(CSRF_HEADER, &csrf),
        json!({"label": "laptop"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let challenge = start["options"]["publicKey"]["challenge"].as_str().unwrap();
    let credential = passkey.registration_json(challenge, HOST, &format!("https://{HOST}"));
    let (status, _, _) = send(
        &op.router,
        browser(Method::POST, "/auth/webauthn/register/finish", &cookie).header(CSRF_HEADER, &csrf),
        json!({"id": start["id"], "credential": credential}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    Person {
        cookie,
        csrf,
        passkey,
    }
}

/// Enrols the first operator passkey with the bootstrap token and returns that signed-in person.
async fn enrol_bootstrap(op: &Operator, token: &str) -> Person {
    let start = Request::builder()
        .method(Method::POST)
        .uri("/auth/operator/bootstrap/start")
        .header(header::HOST, HOST)
        .header(header::ORIGIN, format!("https://{HOST}"))
        .header(FETCH_SITE, "same-origin")
        .header(header::CONTENT_TYPE, "application/json");
    let (status, challenge, headers) =
        send(&op.router, start, json!({"token": token}).to_string()).await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let flow = headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let passkey = SoftPasskey::generate();
    let credential = passkey.registration_json(
        challenge["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap(),
        HOST,
        &format!("https://{HOST}"),
    );
    let (status, _, headers) = send(
        &op.router,
        browser(Method::POST, "/auth/operator/bootstrap/finish", &flow),
        json!({"id": challenge["id"], "credential": credential}).to_string(),
    )
    .await;
    assert!(status.is_redirection(), "{status}");
    let cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok()?.split(';').next())
        .find(|v| v.starts_with("__Host-grdr_operator_session="))
        .unwrap()
        .to_owned();
    let (status, session, _) = send(
        &op.router,
        browser(Method::GET, "/bff/session", &cookie),
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{session}");
    let csrf = session["csrf_token"].as_str().unwrap().to_owned();
    Person {
        cookie,
        csrf,
        passkey,
    }
}

/// Proves the passkey for exactly this request and returns the one-use proof.
async fn prove(op: &Operator, person: &mut Person, path: &str, body: &str) -> String {
    let action = json!({
        "method": "POST",
        "path": path,
        "if_match": "",
        "content_type": "application/json",
        "body_sha256": sha256_hex(body.as_bytes()),
    });
    let (status, start, _) = send(
        &op.router,
        browser(Method::POST, "/auth/webauthn/step-up/start", &person.cookie)
            .header(CSRF_HEADER, &person.csrf),
        action.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let challenge = start["options"]["publicKey"]["challenge"].as_str().unwrap();
    let assertion = person
        .passkey
        .assertion_json(challenge, HOST, &format!("https://{HOST}"));
    let (status, finish, _) = send(
        &op.router,
        browser(
            Method::POST,
            "/auth/webauthn/step-up/finish",
            &person.cookie,
        )
        .header(CSRF_HEADER, &person.csrf),
        json!({"id": start["id"], "credential": assertion}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{finish}");
    finish["proof"].as_str().unwrap().to_owned()
}

async fn approve(
    op: &Operator,
    person: &mut Person,
    grant: &str,
    with_proof: bool,
) -> (StatusCode, Value) {
    let path = format!("{SERVICE}ApproveBreakGlass");
    let body = json!({"grantId": grant}).to_string();
    let mut request = browser(Method::POST, &path, &person.cookie)
        .header(CSRF_HEADER, &person.csrf)
        .header("x-grdr-confirm", "confirmed");
    if with_proof {
        let proof = prove(op, person, &path, &body).await;
        request = request.header("x-grdr-passkey-proof", proof);
    }
    let (status, body, _) = send(&op.router, request, body).await;
    (status, body)
}

async fn break_glass_request(op: &Operator) -> String {
    let (status, body) = bearer(
        op,
        "RequestSupportAccess",
        "alice-token",
        json!({"orgId": DEFAULT_TENANT, "kind": "break_glass", "ticketRef": "INC-7", "reason": "Owner locked out"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["grant"]["grantId"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn a_second_person_opens_break_glass_only_with_a_fresh_passkey_proof() {
    let (op, token) = operator(true);
    let mut boot = enrol_bootstrap(&op, &token).await;
    let grant = break_glass_request(&op).await;
    let mut bob = sign_in(&op, "opr_bob", &["operator:break_glass"]).await;

    let (status, _) = approve(&op, &mut bob, &grant, false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no passkey proof");
    let (status, _) = bearer(
        &op,
        "GetOrganisationOverview",
        "alice-token",
        json!({"grantId": grant}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = approve(&op, &mut boot, &grant, true).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the bootstrap account never approves"
    );

    let (status, opened) = approve(&op, &mut bob, &grant, true).await;
    assert_eq!(status, StatusCode::OK, "{opened}");
    assert_eq!(opened["grant"]["state"], "active");
    assert_eq!(opened["grant"]["approvedBy"], "opr_bob");
    assert_eq!(opened["grant"]["durationHours"], 4);
    let (status, _) = bearer(
        &op,
        "GetOrganisationOverview",
        "alice-token",
        json!({"grantId": grant}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let log = op.app.audit_snapshot(&*op.app.inner.read().await).unwrap();
    let opened = log
        .iter()
        .find(|e| e.kind == "support.break_glass.opened")
        .unwrap();
    assert_eq!(opened.actor, "opr_bob");
    assert!(opened.summary.contains("opr_alice"));
    let findings = op.app.inner.read().await.findings.clone();
    assert!(
        findings
            .iter()
            .any(|f| f.target == grant && f.title.contains("opened"))
    );

    let (status, ended) = bearer(
        &op,
        "RevokeBreakGlass",
        "oncall-token",
        json!({"grantId": grant}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "security on-call ends break-glass: {ended}"
    );
    assert_eq!(ended["grant"]["state"], "revoked");
    let (status, _) = bearer(
        &op,
        "GetOrganisationOverview",
        "alice-token",
        json!({"grantId": grant}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_requester_cannot_approve_their_own_break_glass_in_the_browser() {
    let (op, _) = operator(false);
    let mut alice = sign_in(
        &op,
        "opr_alice",
        &["operator:break_glass", "operator:support"],
    )
    .await;
    let path = format!("{SERVICE}RequestSupportAccess");
    let (status, body, _) = send(
        &op.router,
        browser(Method::POST, &path, &alice.cookie)
            .header(CSRF_HEADER, &alice.csrf)
            .header("x-grdr-confirm", "confirmed"),
        json!({"orgId": DEFAULT_TENANT, "kind": "break_glass", "ticketRef": "INC-8", "reason": "Owner locked out"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let grant = body["grant"]["grantId"].as_str().unwrap().to_owned();
    let (status, _) = approve(&op, &mut alice, &grant, true).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_shared_operator_token_stops_working_once_the_first_account_is_enrolled() {
    let (op, token) = operator(true);
    assert_eq!(
        bearer(&op, "GetOperatorState", SHARED, json!({})).await.0,
        StatusCode::OK
    );
    enrol_bootstrap(&op, &token).await;

    let (status, body) = bearer(&op, "GetOperatorState", SHARED, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(
        bearer(&op, "ListSupportGrants", "alice-token", json!({}))
            .await
            .0,
        StatusCode::OK
    );
}
