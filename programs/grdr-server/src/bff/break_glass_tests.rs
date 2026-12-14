// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Break-glass through the Operator Plane browser route with a real passkey proof, and the end
//! of the shared operator token once any named operator account exists.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::http::{Method, Request, StatusCode, header};
use serde_json::{Value, json};

use super::browser_support_tests::{BrowserPerson, browser, send};
use super::soft_passkey_tests::SoftPasskey;
use super::{Account, Bff, FETCH_SITE, OPERATOR_TENANT};
use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
use crate::routes;
use crate::store::organisation_tests::FIXTURE_ID as DEFAULT_TENANT;
use crate::store::{AppState, StorageBackend};

const HOST: &str = "operator.example.test";
const SERVICE: &str = "/grdr.operator.v1alpha1.OperatorService/";
const SHARED: &str = "shared-operator-token";

struct Operator {
    app: AppState,
    bff: Arc<Bff>,
    router: Router,
}

fn principal(id: &str, scopes: &[&str]) -> PrincipalIdentity {
    PrincipalIdentity {
        principal_id: id.into(),
        tenant_id: OPERATOR_TENANT.into(),
        plane: AuthPlane::Operator,
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        assurance: ConfirmAssertion::None,
    }
}

/// An Operator Plane with the shared token, a browser realm and, when `named`, staff tokens.
fn operator_with(bootstrap: bool, named: bool) -> (Operator, String) {
    let app = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut bff = Bff::new(
        app.clone(),
        AuthPlane::Operator,
        format!("https://{HOST}").parse().unwrap(),
    )
    .unwrap();
    if bootstrap {
        bff.bootstrap = Some(super::bootstrap_delivery::Delivery::Terminal);
    }
    let token = match bff.bootstrap_notice().unwrap() {
        Some(super::Notice::Terminal { token, .. }) => token.as_str().to_owned(),
        _ => String::new(),
    };
    let bff = Arc::new(bff);
    let principal_tokens = if named {
        BTreeMap::from([
            (
                "alice-token".into(),
                principal("opr_alice", &["operator:support"]),
            ),
            (
                "oncall-token".into(),
                principal("opr_dave", &["operator:break_glass"]),
            ),
        ])
    } else {
        BTreeMap::new()
    };
    let security = ServerSecurityConfig {
        operator_token: Some(SHARED.into()),
        principal_tokens,
        bff: Some(bff.clone()),
        ..Default::default()
    };
    let router = routes::build_operator_router_with_security(app.clone(), None, security);
    (Operator { app, bff, router }, token)
}

fn operator(bootstrap: bool) -> (Operator, String) {
    operator_with(bootstrap, true)
}

async fn bearer(op: &Operator, method: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let path = format!("{SERVICE}{method}");
    let auth_header = format!("Bearer {token}");
    let body_str = body.to_string();
    let src = crate::confirm::test_support::pair_headers(&[
        ("host", HOST),
        ("authorization", &auth_header),
        ("content-type", "application/json"),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        &op.router,
        Method::POST,
        &path,
        &src,
        body_str.as_bytes(),
    )
    .await;
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header(header::HOST, HOST)
        .header(header::AUTHORIZATION, auth_header)
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in confirm {
        request = request.header(k, v);
    }
    let (status, body, _) = send(&op.router, request, body_str).await;
    (status, body)
}

async fn sign_in(op: &Operator, id: &str, scopes: &[&str]) -> BrowserPerson {
    let account = Account {
        id: id.into(),
        tenant: OPERATOR_TENANT.into(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
    };
    BrowserPerson::sign_in(&op.router, &op.bff, HOST, account).await
}

/// Enrols the first operator passkey with the bootstrap token and returns that signed-in person.
async fn enrol_bootstrap(op: &Operator, token: &str) -> BrowserPerson {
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
        browser(HOST, Method::POST, "/auth/operator/bootstrap/finish", &flow),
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
        browser(HOST, Method::GET, "/bff/session", &cookie),
        String::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{session}");
    let csrf = session["csrf_token"].as_str().unwrap().to_owned();
    BrowserPerson {
        cookie,
        csrf,
        passkey: std::sync::Mutex::new(passkey),
        host: HOST.to_owned(),
    }
}

async fn approve(
    op: &Operator,
    person: &BrowserPerson,
    grant: &str,
    with_proof: bool,
) -> (StatusCode, Value) {
    let path = format!("{SERVICE}ApproveBreakGlass");
    person
        .post(&op.router, &path, &json!({"grantId": grant}), with_proof)
        .await
}

fn break_glass_body() -> Value {
    json!({"orgId": DEFAULT_TENANT, "kind": "break_glass", "ticketRef": "INC-7", "reason": "Owner locked out"})
}

/// Alice signs in to the Operator Plane and asks for break-glass; returns the grant and Alice.
async fn break_glass_request(op: &Operator) -> (String, BrowserPerson) {
    let alice = sign_in(op, "opr_alice", &["operator:support"]).await;
    let path = format!("{SERVICE}RequestSupportAccess");
    let (status, body) = alice
        .post(&op.router, &path, &break_glass_body(), false)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (body["grant"]["grantId"].as_str().unwrap().to_owned(), alice)
}

async fn read(op: &Operator, person: &BrowserPerson, grant: &str) -> StatusCode {
    let path = format!("{SERVICE}GetOrganisationOverview");
    person
        .post(&op.router, &path, &json!({"grantId": grant}), false)
        .await
        .0
}

#[tokio::test]
async fn a_service_token_never_asks_for_break_glass() {
    let (op, _) = operator(false);
    let (status, body) = bearer(
        &op,
        "RequestSupportAccess",
        "alice-token",
        break_glass_body(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (grant, _) = break_glass_request(&op).await;
    let bob = sign_in(&op, "opr_bob", &["operator:break_glass"]).await;
    assert_eq!(approve(&op, &bob, &grant, true).await.0, StatusCode::OK);
    let (status, _) = bearer(
        &op,
        "GetOrganisationOverview",
        "alice-token",
        json!({"grantId": grant}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the holder reads only as herself"
    );
}

#[tokio::test]
async fn a_second_person_opens_break_glass_only_with_a_fresh_passkey_proof() {
    let (op, token) = operator(true);
    let boot = enrol_bootstrap(&op, &token).await;
    let (grant, alice) = break_glass_request(&op).await;
    let bob = sign_in(&op, "opr_bob", &["operator:break_glass"]).await;

    let (status, _) = approve(&op, &bob, &grant, false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no passkey proof");
    let status = read(&op, &alice, &grant).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = approve(&op, &boot, &grant, true).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the bootstrap account never approves"
    );

    let (status, opened) = approve(&op, &bob, &grant, true).await;
    assert_eq!(status, StatusCode::OK, "{opened}");
    assert_eq!(opened["grant"]["state"], "active");
    assert_eq!(opened["grant"]["approvedBy"], "opr_bob");
    assert_eq!(opened["grant"]["durationHours"], 4);
    let status = read(&op, &alice, &grant).await;
    assert_eq!(status, StatusCode::OK);

    let log = op.app.audit_snapshot(&*op.app.inner.read().await).unwrap();
    let opened = log
        .iter()
        .find(|e| e.kind == "support.break_glass.opened")
        .unwrap();
    assert_eq!(opened.actor, "opr_bob");
    assert!(opened.summary.contains("opr_alice"));
    assert!(
        !opened.summary.contains("INC-7"),
        "the organisation's copy carries no ticket text"
    );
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
    let status = read(&op, &alice, &grant).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn break_glass_does_not_open_when_its_notice_cannot_be_stored() {
    let (op, _) = operator(false);
    let (grant, alice) = break_glass_request(&op).await;
    let bob = sign_in(&op, "opr_bob", &["operator:break_glass"]).await;
    op.app
        .fail_persist
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, _) = approve(&op, &bob, &grant, true).await;
    op.app
        .fail_persist
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{status}");
    let status = read(&op, &alice, &grant).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the grant stayed closed");
    let log = op.app.audit_snapshot(&*op.app.inner.read().await).unwrap();
    assert!(!log.iter().any(|e| e.kind == "support.break_glass.opened"));
    let findings = op.app.inner.read().await.findings.clone();
    assert!(
        !findings
            .iter()
            .any(|f| f.target == grant && f.title.contains("opened"))
    );

    let (status, opened) = approve(&op, &bob, &grant, true).await;
    assert_eq!(status, StatusCode::OK, "a retry opens it: {opened}");
}

#[tokio::test]
async fn the_requester_cannot_approve_their_own_break_glass_in_the_browser() {
    let (op, _) = operator(false);
    let alice = sign_in(
        &op,
        "opr_alice",
        &["operator:break_glass", "operator:support"],
    )
    .await;
    let path = format!("{SERVICE}RequestSupportAccess");
    let (status, body) = alice
        .post(
            &op.router,
            &path,
            &json!({"orgId": DEFAULT_TENANT, "kind": "break_glass", "ticketRef": "INC-8", "reason": "Owner locked out"}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let grant = body["grant"]["grantId"].as_str().unwrap().to_owned();
    let (status, _) = approve(&op, &alice, &grant, true).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_shared_operator_token_stops_working_once_the_first_account_is_enrolled() {
    let (op, token) = operator_with(true, false);
    assert_eq!(
        bearer(&op, "GetOperatorState", SHARED, json!({})).await.0,
        StatusCode::OK
    );
    enrol_bootstrap(&op, &token).await;

    let (status, body) = bearer(&op, "GetOperatorState", SHARED, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn the_shared_operator_token_stops_working_once_an_operator_signs_in_without_bootstrap() {
    let (op, _) = operator_with(false, false);
    assert_eq!(
        bearer(&op, "GetOperatorState", SHARED, json!({})).await.0,
        StatusCode::OK
    );
    let account = Account {
        id: "opr_erin".into(),
        tenant: OPERATOR_TENANT.into(),
        scopes: vec!["operator:read".into()],
    };
    op.bff.issue(account).unwrap();
    let (status, body) = bearer(&op, "GetOperatorState", SHARED, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn break_glass_only_operator_lists_approves_and_revokes_without_support_or_read_scopes() {
    let (op, _) = operator(false);
    let (grant, _) = break_glass_request(&op).await;
    let dave = sign_in(&op, "opr_dave", &["operator:break_glass"]).await;

    let (status, grants) = dave
        .post(
            &op.router,
            &format!("{SERVICE}ListSupportGrants"),
            &json!({}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{grants}");
    assert!(
        grants["grants"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["grantId"] == grant)),
        "break_glass operator must see pending break-glass grants: {grants}"
    );

    assert_eq!(
        dave.post(
            &op.router,
            &format!("{SERVICE}GetDeploymentHealth"),
            &json!({}),
            false
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        dave.post(
            &op.router,
            &format!("{SERVICE}RequestSupportAccess"),
            &json!({"orgId": DEFAULT_TENANT, "kind": "support", "ticketRef": "INC-9", "reason": "No support scope"}),
            true,
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    let (status, opened) = approve(&op, &dave, &grant, true).await;
    assert_eq!(status, StatusCode::OK, "{opened}");
    assert_eq!(opened["grant"]["state"], "active");

    let (status, revoked) = dave
        .post(
            &op.router,
            &format!("{SERVICE}RevokeBreakGlass"),
            &json!({"grantId": grant}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["grant"]["state"], "revoked");
}
