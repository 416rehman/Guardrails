// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use jiff::Timestamp;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::{
    AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalIdentity, ServerSecurityConfig,
};
use crate::routes;
use crate::store::support_access::GrantLifecycle;
use crate::store::{AppState, StorageBackend};

const OPERATOR: &str = "/grdr.operator.v1alpha1.OperatorService/";
const CONSOLE: &str = "/grdr.api.tenancy.v1alpha1.SupportAccessService/";
const SHARED_OPERATOR_TOKEN: &str = "shared-operator-token";

struct Planes {
    state: AppState,
    console: Router,
    operator: Router,
}

fn principal(
    id: &str,
    tenant: &str,
    plane: AuthPlane,
    scopes: &[&str],
    assurance: ConfirmAssertion,
) -> PrincipalIdentity {
    PrincipalIdentity {
        principal_id: id.into(),
        tenant_id: tenant.into(),
        plane,
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        assurance,
    }
}

fn planes() -> Planes {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let operator_realm = crate::bff::OPERATOR_TENANT;
    let mut security = ServerSecurityConfig {
        api_token: Some("console-admin-token".into()),
        operator_token: Some(SHARED_OPERATOR_TOKEN.into()),
        ..Default::default()
    };
    for (token, identity) in [
        (
            "alice-token",
            principal(
                "opr_alice",
                operator_realm,
                AuthPlane::Operator,
                &["operator:*"],
                ConfirmAssertion::None,
            ),
        ),
        (
            "bob-token",
            principal(
                "opr_bob",
                operator_realm,
                AuthPlane::Operator,
                &["operator:*"],
                ConfirmAssertion::StepUpVerified,
            ),
        ),
        (
            "carol-token",
            principal(
                "opr_carol",
                operator_realm,
                AuthPlane::Operator,
                &["operator:*"],
                ConfirmAssertion::None,
            ),
        ),
        (
            "owner-token",
            principal(
                "acc_owner",
                DEFAULT_TENANT,
                AuthPlane::Console,
                &["*"],
                ConfirmAssertion::StepUpVerified,
            ),
        ),
        (
            "admin-token",
            principal(
                "acc_admin",
                DEFAULT_TENANT,
                AuthPlane::Console,
                &["*"],
                ConfirmAssertion::ConfirmedIntent,
            ),
        ),
        (
            "other-org-token",
            principal(
                "acc_other",
                "org-other",
                AuthPlane::Console,
                &["*"],
                ConfirmAssertion::StepUpVerified,
            ),
        ),
    ] {
        security.principal_tokens.insert(token.into(), identity);
    }
    Planes {
        console: routes::build_console_router_with_security(state.clone(), None, security.clone()),
        operator: routes::build_operator_router_with_security(state.clone(), None, security),
        state,
    }
}

async fn call(app: &Router, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("x-grdr-confirm", "confirmed")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn request(planes: &Planes, token: &str, kind: &str, hours: u32) -> (StatusCode, Value) {
    call(
        &planes.operator,
        &format!("{OPERATOR}RequestSupportAccess"),
        token,
        json!({"orgId": DEFAULT_TENANT, "kind": kind, "ticketRef": "SUP-1042", "reason": "Device check-ins fail", "durationHours": hours}),
    )
    .await
}

async fn grant_id(planes: &Planes, token: &str, kind: &str) -> String {
    let (status, body) = request(planes, token, kind, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["grant"]["state"], "pending");
    body["grant"]["grantId"].as_str().unwrap().to_owned()
}

async fn read_overview(planes: &Planes, token: &str, grant: &str) -> StatusCode {
    call(
        &planes.operator,
        &format!("{OPERATOR}GetOrganisationOverview"),
        token,
        json!({"grantId": grant}),
    )
    .await
    .0
}

async fn read_audit(planes: &Planes, token: &str, grant: &str) -> StatusCode {
    call(
        &planes.operator,
        &format!("{OPERATOR}ListOrganisationAuditEvents"),
        token,
        json!({"grantId": grant}),
    )
    .await
    .0
}

async fn owner(planes: &Planes, verb: &str, token: &str, grant: &str) -> (StatusCode, Value) {
    call(
        &planes.console,
        &format!("{CONSOLE}{verb}SupportAccess"),
        token,
        json!({"grantId": grant}),
    )
    .await
}

async fn organisation_log(planes: &Planes) -> Vec<Value> {
    let (status, body) = call(
        &planes.console,
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
        "owner-token",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["entries"].as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn organisation_methods_are_not_served_on_the_operator_listener_even_with_a_grant() {
    let planes = planes();
    let grant = grant_id(&planes, "alice-token", "support").await;
    assert_eq!(
        owner(&planes, "Approve", "owner-token", &grant).await.0,
        StatusCode::OK
    );
    for path in [
        "/grdr.api.overview.v1alpha1.OverviewService/GetOverview",
        "/grdr.api.overview.v1alpha1.OverviewService/ListKeys",
        "/grdr.api.overview.v1alpha1.OverviewService/ExportOcsf",
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
    ] {
        for token in ["alice-token", SHARED_OPERATOR_TOKEN] {
            let (status, _) = call(&planes.operator, path, token, json!({})).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path} with {token}");
        }
    }
}

#[tokio::test]
async fn metadata_reads_need_an_approved_grant_held_by_the_caller_until_revoked() {
    let planes = planes();
    let grant = grant_id(&planes, "alice-token", "support").await;
    assert_eq!(
        read_overview(&planes, "alice-token", &grant).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        read_audit(&planes, "alice-token", &grant).await,
        StatusCode::FORBIDDEN
    );

    let (status, _) = owner(&planes, "Approve", "admin-token", &grant).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "approval needs step-up");
    let (status, _) = owner(&planes, "Approve", "other-org-token", &grant).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "another organisation's console"
    );
    let (status, body) = owner(&planes, "Approve", "owner-token", &grant).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["grant"]["state"], "active");
    assert_eq!(body["grant"]["approvedBy"], "acc_owner");
    assert_eq!(body["grant"]["durationHours"], 24);

    assert_eq!(
        read_overview(&planes, "alice-token", &grant).await,
        StatusCode::OK
    );
    assert_eq!(
        read_audit(&planes, "alice-token", &grant).await,
        StatusCode::OK
    );
    assert_eq!(
        read_overview(&planes, "bob-token", &grant).await,
        StatusCode::NOT_FOUND
    );

    let reads: Vec<_> = organisation_log(&planes)
        .await
        .into_iter()
        .filter(|entry| entry["kind"] == "support.access.read")
        .collect();
    assert_eq!(reads.len(), 2);
    for entry in &reads {
        assert_eq!(entry["actor"], "opr_alice");
        assert_eq!(entry["target"], grant.as_str());
        assert!(entry["summary"].as_str().unwrap().contains(&grant));
    }

    let (status, body) = owner(&planes, "Revoke", "owner-token", &grant).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["grant"]["state"], "revoked");
    assert_eq!(
        read_overview(&planes, "alice-token", &grant).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        read_audit(&planes, "alice-token", &grant).await,
        StatusCode::FORBIDDEN
    );

    let (status, body) = call(
        &planes.operator,
        &format!("{OPERATOR}ListSupportGrants"),
        "carol-token",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let activity = body["activity"].as_array().unwrap();
    assert!(
        activity
            .iter()
            .any(|e| e["kind"] == "support.access.read" && e["actor"] == "opr_alice")
    );
    assert!(
        activity
            .iter()
            .any(|e| e["kind"] == "support.access.approved" && e["actor"] == "acc_owner")
    );
    assert!(
        activity
            .iter()
            .all(|e| e["actor"] != crate::auth::OPERATOR_ADMIN_ID)
    );
}

#[tokio::test]
async fn an_expired_grant_gives_no_access() {
    let planes = planes();
    let grant = grant_id(&planes, "alice-token", "support").await;
    assert_eq!(
        owner(&planes, "Approve", "owner-token", &grant).await.0,
        StatusCode::OK
    );
    {
        let mut data = planes.state.inner.write().await;
        let record = data.surfaces.support_access.grant_mut(&grant).unwrap();
        let GrantLifecycle::Active(approval) = &mut record.lifecycle else {
            panic!("grant should be active");
        };
        approval.expires_at = Timestamp::now()
            .checked_sub(jiff::SignedDuration::from_secs(1))
            .unwrap();
    }
    assert_eq!(
        read_overview(&planes, "alice-token", &grant).await,
        StatusCode::FORBIDDEN
    );
    let (status, body) = call(
        &planes.console,
        &format!("{CONSOLE}ListSupportAccess"),
        "owner-token",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["grants"][0]["state"], "expired");
    let (status, _) = owner(&planes, "Revoke", "owner-token", &grant).await;
    assert_eq!(
        status,
        StatusCode::PRECONDITION_FAILED,
        "an expired grant cannot be revoked"
    );
}

#[tokio::test]
async fn break_glass_needs_a_second_stepped_up_operator_and_shows_in_the_organisation_log() {
    let planes = planes();
    let grant = grant_id(&planes, "alice-token", "break_glass").await;
    let approve = format!("{OPERATOR}ApproveBreakGlass");
    let body = json!({"grantId": grant});

    let (status, _) = owner(&planes, "Approve", "owner-token", &grant).await;
    assert_eq!(
        status,
        StatusCode::PRECONDITION_FAILED,
        "owners do not open break-glass"
    );
    let (status, _) = call(&planes.operator, &approve, "alice-token", body.clone()).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the requester cannot approve"
    );
    let (status, _) = call(&planes.operator, &approve, "carol-token", body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "approval needs step-up");
    assert_eq!(
        read_overview(&planes, "alice-token", &grant).await,
        StatusCode::FORBIDDEN
    );

    let (status, opened) = call(&planes.operator, &approve, "bob-token", body).await;
    assert_eq!(status, StatusCode::OK, "{opened}");
    assert_eq!(opened["grant"]["state"], "active");
    assert_eq!(opened["grant"]["approvedBy"], "opr_bob");
    assert_eq!(opened["grant"]["durationHours"], 4);
    assert_eq!(
        read_overview(&planes, "alice-token", &grant).await,
        StatusCode::OK
    );

    let log = organisation_log(&planes).await;
    let opened = log
        .iter()
        .find(|e| e["kind"] == "support.break_glass.opened")
        .unwrap();
    assert_eq!(opened["actor"], "opr_bob");
    assert!(opened["summary"].as_str().unwrap().contains("opr_alice"));
    assert!(
        log.iter()
            .any(|e| e["kind"] == "support.break_glass.requested" && e["actor"] == "opr_alice")
    );

    let (status, body) = call(
        &planes.console,
        &format!("{CONSOLE}UpdateSupportAccessSettings"),
        "admin-token",
        json!({"breakGlassAllowed": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        read_overview(&planes, "alice-token", &grant).await,
        StatusCode::FORBIDDEN
    );
    let (status, _) = request(&planes, "alice-token", "break_glass", 0).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "break-glass is off");

    let (status, _) = call(
        &planes.console,
        &format!("{CONSOLE}UpdateSupportAccessSettings"),
        "admin-token",
        json!({"breakGlassAllowed": true}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "turning break-glass back on needs step-up"
    );
}

#[tokio::test]
async fn requests_are_attributed_to_a_named_operator_and_bounded() {
    let planes = planes();
    let (status, _) = request(&planes, SHARED_OPERATOR_TOKEN, "support", 0).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = request(&planes, "alice-token", "support", 73).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = request(&planes, "alice-token", "break_glass", 8).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = request(&planes, "alice-token", "content", 0).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &planes.operator,
        &format!("{OPERATOR}RequestSupportAccess"),
        "alice-token",
        json!({"orgId": "org-unknown", "kind": "support", "ticketRef": "SUP-1", "reason": "x"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = request(&planes, "alice-token", "support", 72).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let grant = body["grant"]["grantId"].as_str().unwrap().to_owned();
    let end = format!("{OPERATOR}EndSupportAccess");
    let (status, _) = call(
        &planes.operator,
        &end,
        "bob-token",
        json!({"grantId": grant}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "only the requester ends a grant"
    );
    let (status, ended) = call(
        &planes.operator,
        &end,
        "alice-token",
        json!({"grantId": grant}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ended["grant"]["state"], "withdrawn");
    assert_eq!(
        owner(&planes, "Approve", "owner-token", &grant).await.0,
        StatusCode::PRECONDITION_FAILED
    );

    let (status, _) = call(
        &planes.console,
        &format!("{CONSOLE}ListSupportAccess"),
        "alice-token",
        json!({}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "operator credentials are not Console credentials"
    );
}
