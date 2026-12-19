// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use grdr_ports::operator_namespaces::OPERATOR_AUDIT;
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::access::is_bindable_role;
use crate::auth::{
    AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind, ServerSecurityConfig,
};
use crate::bff::browser_support_tests::BrowserPerson;
use crate::bff::{Account, Bff};
use crate::routes;
use crate::store::organisation_tests::FIXTURE_ID as DEFAULT_TENANT;
use crate::store::support_access::{Approval, GrantKind, GrantLifecycle, SupportGrantRecord};
use crate::store::support_access_store::{find_grant, insert_grant, replace_grant};
use crate::store::{AppState, StorageBackend};

pub(super) const OPERATOR: &str = "/grdr.operator.v1alpha1.OperatorService/";
pub(super) const CONSOLE: &str = "/grdr.api.tenancy.v1alpha1.SupportAccessService/";
const SHARED_OPERATOR_TOKEN: &str = "shared-operator-token";
const CONSOLE_HOST: &str = "console.example.test";
const OPERATOR_HOST: &str = "operator.example.test";

pub(super) struct Planes {
    pub(super) state: AppState,
    pub(super) console: Router,
    pub(super) operator: Router,
    console_bff: Arc<Bff>,
    operator_bff: Arc<Bff>,
    /// The organisation owner, signed in to the Console with a passkey.
    pub(super) owner: BrowserPerson,
    /// Support staff signed in to the Operator Plane, by name, once they first act.
    staff: tokio::sync::Mutex<BTreeMap<&'static str, Arc<BrowserPerson>>>,
}

/// The Operator Plane accounts tests sign in as people; any other name is a bearer token.
fn staff_account(who: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match who {
        "alice" => Some(("alice", "opr_alice", "support-staff")),
        "alice-case" => Some(("alice-case", "opr_Alice", "support-staff")),
        "carol" => Some(("carol", "opr_carol", "support-staff")),
        "dave" => Some(("dave", "opr_dave", "security-oncall")),
        _ => None,
    }
}

fn principal(
    id: &str,
    tenant: &str,
    plane: AuthPlane,
    roles: &[&str],
    assurance: ConfirmAssertion,
) -> PrincipalIdentity {
    PrincipalIdentity {
        principal_id: id.into(),
        tenant_id: tenant.into(),
        plane,
        kind: PrincipalKind::ServiceAccount,
        roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        assurance,
    }
}

pub(super) async fn planes() -> Planes {
    planes_on(StorageBackend::Memory).await
}

pub(super) async fn planes_on(backend: StorageBackend) -> Planes {
    let state = AppState::init(backend, false).unwrap();
    let realm = crate::bff::OPERATOR_TENANT;
    let mut security = ServerSecurityConfig {
        api_token: Some("console-admin-token".into()),
        operator_token: Some(SHARED_OPERATOR_TOKEN.into()),
        ..Default::default()
    };
    let operator =
        |id, roles, assurance| principal(id, realm, AuthPlane::Operator, roles, assurance);
    let console =
        |id, tenant, roles, assurance| principal(id, tenant, AuthPlane::Console, roles, assurance);
    for (token, identity) in [
        (
            "alice-token",
            operator("opr_alice", &["support-staff"], ConfirmAssertion::None),
        ),
        (
            "alice-case-token",
            operator("opr_Alice", &["support-staff"], ConfirmAssertion::None),
        ),
        (
            "bob-token",
            operator(
                "opr_bob",
                &["platform-operator", "support-staff", "security-oncall"],
                ConfirmAssertion::StepUpVerified,
            ),
        ),
        (
            "carol-token",
            operator("opr_carol", &["support-staff"], ConfirmAssertion::None),
        ),
        (
            "oncall-token",
            operator(
                "opr_dave",
                &["security-oncall"],
                ConfirmAssertion::StepUpVerified,
            ),
        ),
        (
            "owner-token",
            console(
                "acc_owner",
                DEFAULT_TENANT,
                &["owner"],
                ConfirmAssertion::StepUpVerified,
            ),
        ),
        (
            "admin-token",
            console(
                "acc_admin",
                DEFAULT_TENANT,
                &["owner"],
                ConfirmAssertion::ConfirmedIntent,
            ),
        ),
        (
            "viewer-token",
            console(
                "acc_viewer",
                DEFAULT_TENANT,
                &["responder"],
                ConfirmAssertion::None,
            ),
        ),
        (
            "agent-token",
            PrincipalIdentity {
                principal_id: "acc_agent".into(),
                tenant_id: DEFAULT_TENANT.into(),
                plane: AuthPlane::Console,
                kind: PrincipalKind::AgentSession,
                roles: vec!["owner".into()],
                assurance: ConfirmAssertion::StepUpVerified,
            },
        ),
        (
            "other-org-token",
            console(
                "acc_other",
                "org-other",
                &["owner"],
                ConfirmAssertion::StepUpVerified,
            ),
        ),
    ] {
        security.principal_tokens.insert(token.into(), identity);
    }
    let operator_bff = Arc::new(
        Bff::new(
            state.clone(),
            AuthPlane::Operator,
            format!("https://{OPERATOR_HOST}").parse().unwrap(),
        )
        .unwrap(),
    );
    let operator = routes::build_operator_router_with_security(
        state.clone(),
        None,
        ServerSecurityConfig {
            bff: Some(operator_bff.clone()),
            ..security.clone()
        },
    );
    let console_bff = Arc::new(
        Bff::new(
            state.clone(),
            AuthPlane::Console,
            format!("https://{CONSOLE_HOST}").parse().unwrap(),
        )
        .unwrap(),
    );
    security.bff = Some(console_bff.clone());
    security.allowed_origins = vec![
        grdr_server_config::AllowedOrigin::parse(
            "server.api.allowed_origins",
            &format!("https://{OPERATOR_HOST}"),
        )
        .unwrap(),
    ];
    let console = routes::build_console_router_with_security(state.clone(), None, security);
    let owner = console_person(&console, &console_bff, "acc_owner", &["owner"]).await;
    Planes {
        console,
        operator,
        console_bff,
        operator_bff,
        owner,
        staff: Default::default(),
        state,
    }
}

/// The signed-in Operator Plane person `name`, signing them in on first use.
async fn staff(planes: &Planes, name: &'static str, id: &str, role: &str) -> Arc<BrowserPerson> {
    let mut staff = planes.staff.lock().await;
    if let Some(person) = staff.get(name) {
        return person.clone();
    }
    let account = Account {
        id: id.into(),
        tenant: crate::bff::OPERATOR_TENANT.into(),
        roles: vec![role.to_owned()],
    };
    let person = Arc::new(
        BrowserPerson::sign_in(
            &planes.operator,
            &planes.operator_bff,
            OPERATOR_HOST,
            account,
        )
        .await,
    );
    staff.insert(name, person.clone());
    person
}

/// Calls an Operator Plane method as `who`: a staff person in their browser session, or else a
/// bearer token.
pub(super) async fn operator_rpc(
    planes: &Planes,
    who: &str,
    method: &str,
    body: Value,
) -> (StatusCode, Value) {
    let path = format!("{OPERATOR}{method}");
    match staff_account(who) {
        Some((name, id, role)) => {
            staff(planes, name, id, role)
                .await
                .post(&planes.operator, &path, &body, false)
                .await
        }
        None => call(&planes.operator, &path, who, body).await,
    }
}

async fn console_person(router: &Router, bff: &Bff, id: &str, roles: &[&str]) -> BrowserPerson {
    let account = Account {
        id: id.into(),
        tenant: DEFAULT_TENANT.into(),
        roles: roles.iter().map(|r| (*r).to_owned()).collect(),
    };
    BrowserPerson::sign_in(router, bff, CONSOLE_HOST, account).await
}

/// An owner decision from the owner's Console session, confirmed with a fresh passkey.
pub(super) async fn owner_decides(planes: &Planes, verb: &str, grant: &str) -> (StatusCode, Value) {
    planes
        .owner
        .post(
            &planes.console,
            &format!("{CONSOLE}{verb}SupportAccess"),
            &json!({"grantId": grant}),
            true,
        )
        .await
}

pub(super) async fn call(
    app: &Router,
    path: &str,
    token: &str,
    body: Value,
) -> (StatusCode, Value) {
    let auth_header = format!("Bearer {token}");
    let body_bytes = body.to_string().into_bytes();
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_header),
        ("content-type", "application/json"),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        app,
        axum::http::Method::POST,
        path,
        &src,
        &body_bytes,
    )
    .await;
    let mut builder = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, auth_header);
    for (k, v) in confirm {
        builder = builder.header(k, v);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body_bytes)).unwrap())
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

pub(super) async fn request(
    planes: &Planes,
    token: &str,
    kind: &str,
    hours: u32,
) -> (StatusCode, Value) {
    operator_rpc(
        planes,
        token,
        "RequestSupportAccess",
        json!({"orgId": DEFAULT_TENANT, "kind": kind, "ticketRef": "SUP-1042", "reason": "Device check-ins fail", "durationHours": hours}),
    )
    .await
}

pub(super) async fn grant_id(planes: &Planes, token: &str, kind: &str) -> String {
    let (status, body) = request(planes, token, kind, 0).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["grant"]["state"], "pending");
    body["grant"]["grantId"].as_str().unwrap().to_owned()
}

pub(super) async fn read_overview(planes: &Planes, token: &str, grant: &str) -> StatusCode {
    operator_rpc(
        planes,
        token,
        "GetOrganisationOverview",
        json!({"grantId": grant}),
    )
    .await
    .0
}

pub(super) async fn read_audit(planes: &Planes, token: &str, grant: &str) -> StatusCode {
    operator_rpc(
        planes,
        token,
        "ListOrganisationAuditEvents",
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

pub(super) async fn organisation_log(planes: &Planes) -> Vec<Value> {
    let (status, body) = call(
        &planes.console,
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
        "owner-token",
        json!({"pageSize": 1000}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["entries"].as_array().cloned().unwrap_or_default()
}

pub(super) async fn operator_log(planes: &Planes, token: &str) -> (StatusCode, Value) {
    call(
        &planes.operator,
        &format!("{OPERATOR}ListSupportGrants"),
        token,
        json!({}),
    )
    .await
}

pub(super) async fn approved(planes: &Planes) -> String {
    let grant = grant_id(planes, "alice", "support").await;
    let (status, body) = owner_decides(planes, "Approve", &grant).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    grant
}

/// Moves a stored grant's clock: the approval or the pending window ends a second ago.
fn age(state: &AppState, grant: &str) {
    let stored = find_grant(&state.operator_kv, grant).unwrap();
    let past = Timestamp::now()
        .checked_sub(SignedDuration::from_secs(1))
        .unwrap();
    let mut next = stored.record.clone();
    match &mut next.lifecycle {
        GrantLifecycle::Active(approval) => approval.expires_at = past,
        GrantLifecycle::Pending { until } => *until = past,
        other => panic!("cannot age {other:?}"),
    }
    replace_grant(&state.operator_kv, &stored, &next)
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn organisation_methods_are_not_served_on_the_operator_listener_even_with_a_grant() {
    let planes = planes().await;
    approved(&planes).await;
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
    let planes = planes().await;
    let grant = grant_id(&planes, "alice", "support").await;
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        read_audit(&planes, "alice", &grant).await,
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
    let (status, _) = owner(&planes, "Approve", "agent-token", &grant).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "agent sessions never decide");
    let (status, _) = owner(&planes, "Approve", "owner-token", &grant).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a bearer token never approves, even with an approval-key signature"
    );
    let admin = console_person(
        &planes.console,
        &planes.console_bff,
        "acc_approver",
        &["security-admin", "auditor"],
    )
    .await;
    let (status, _) = admin
        .post(
            &planes.console,
            &format!("{CONSOLE}ApproveSupportAccess"),
            &json!({"grantId": grant}),
            true,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "only the owner approves");
    let (status, _) = planes
        .owner
        .post(
            &planes.console,
            &format!("{CONSOLE}ApproveSupportAccess"),
            &json!({"grantId": grant}),
            false,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the owner proves a passkey");
    let (status, body) = owner_decides(&planes, "Approve", &grant).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["grant"]["state"], "active");
    assert_eq!(body["grant"]["approvedBy"], "acc_owner");
    assert_eq!(body["grant"]["durationHours"], 24);

    for _ in 0..3 {
        assert_eq!(
            read_overview(&planes, "alice", &grant).await,
            StatusCode::OK
        );
    }
    assert_eq!(read_audit(&planes, "alice", &grant).await, StatusCode::OK);
    assert_eq!(
        read_overview(&planes, "carol", &grant).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        read_overview(&planes, "alice-case", &grant).await,
        StatusCode::FORBIDDEN,
        "the holder is matched exactly"
    );

    let reads: Vec<_> = organisation_log(&planes)
        .await
        .into_iter()
        .filter(|entry| entry["kind"] == "support.access.read")
        .collect();
    assert_eq!(reads.len(), 2, "one record per kind of read");
    for entry in &reads {
        assert_eq!(entry["actor"], "opr_alice");
        assert_eq!(entry["target"], grant.as_str());
    }
    let (_, listed) = call(
        &planes.console,
        &format!("{CONSOLE}ListSupportAccess"),
        "owner-token",
        json!({}),
    )
    .await;
    assert_eq!(listed["grants"][0]["readCount"], 4);

    let (status, banner) = call(
        &planes.console,
        &format!("{CONSOLE}ListActiveSupportAccess"),
        "viewer-token",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "every console user sees the banner");
    assert_eq!(banner["grants"][0]["requestedBy"], "opr_alice");
    assert!(banner["grants"][0].get("reason").is_none_or(|r| r == ""));
    let (status, _) = call(
        &planes.console,
        &format!("{CONSOLE}ListSupportAccess"),
        "viewer-token",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = owner(&planes, "Revoke", "owner-token", &grant).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["grant"]["state"], "revoked");
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        read_audit(&planes, "alice", &grant).await,
        StatusCode::FORBIDDEN
    );
    let (_, banner) = call(
        &planes.console,
        &format!("{CONSOLE}ListActiveSupportAccess"),
        "viewer-token",
        json!({}),
    )
    .await;
    assert!(banner["grants"].as_array().is_none_or(Vec::is_empty));

    let (status, body) = operator_log(&planes, "carol-token").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["servedOrgId"], DEFAULT_TENANT);
    assert_eq!(body["defaultHours"], 24);
    assert_eq!(body["maxHours"], 72);
    assert_eq!(body["breakGlassHours"], 4);
    assert_eq!(body["callerId"], "opr_carol");
    let activity = body["activity"].as_array().unwrap();
    for (kind, actor) in [
        ("support.access.requested", "opr_alice"),
        ("support.access.approved", "acc_owner"),
        ("support.access.read", "opr_alice"),
        ("support.access.revoked", "acc_owner"),
    ] {
        assert!(
            activity
                .iter()
                .any(|e| e["kind"] == kind && e["actor"] == actor),
            "{kind}"
        );
    }
    assert!(
        activity
            .iter()
            .all(|e| e["actor"] != crate::auth::OPERATOR_ADMIN_ID)
    );
    let chain = planes
        .state
        .operator_audit_entries()
        .unwrap()
        .iter()
        .filter(|record| record.kind.starts_with("support."))
        .count();
    assert_eq!(chain, 5, "one chain holds every support record");
}

#[tokio::test]
async fn reads_and_other_records_cannot_push_the_approval_out_of_either_log() {
    let planes = planes().await;
    let grant = approved(&planes).await;
    for _ in 0..600 {
        assert_eq!(
            read_overview(&planes, "alice", &grant).await,
            StatusCode::OK
        );
    }
    for n in 0..600 {
        planes
            .state
            .audit_endpoint(
                "device.enrolled",
                "acc_admin",
                &format!("dev_{n}"),
                "enrolled",
            )
            .await
            .unwrap();
    }
    let log = organisation_log(&planes).await;
    for kind in [
        "support.access.requested",
        "support.access.approved",
        "support.access.read",
    ] {
        assert_eq!(
            log.iter().filter(|e| e["kind"] == kind).count(),
            1,
            "{kind}"
        );
    }
    let (_, body) = operator_log(&planes, "carol-token").await;
    let kinds: Vec<_> = body["activity"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].clone())
        .collect();
    assert_eq!(kinds.len(), 3, "600 reads add one operator record");
}

#[tokio::test]
async fn an_expired_grant_gives_no_access() {
    let planes = planes().await;
    let grant = approved(&planes).await;
    age(&planes.state, &grant);
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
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
async fn open_requests_lapse_and_are_capped_per_operator() {
    let planes = planes().await;
    let first = grant_id(&planes, "alice", "support").await;
    for _ in 1..5 {
        grant_id(&planes, "alice", "support").await;
    }
    let (status, _) = request(&planes, "alice", "support", 0).await;
    assert_eq!(
        status,
        StatusCode::PRECONDITION_FAILED,
        "a sixth open request"
    );
    age(&planes.state, &first);
    let (status, _) = owner_decides(&planes, "Approve", &first).await;
    assert_eq!(
        status,
        StatusCode::PRECONDITION_FAILED,
        "a lapsed request cannot be approved"
    );
    let (_, body) = call(
        &planes.console,
        &format!("{CONSOLE}ListSupportAccess"),
        "owner-token",
        json!({}),
    )
    .await;
    assert!(
        body["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["grantId"] == first.as_str() && g["state"] == "lapsed")
    );
    grant_id(&planes, "alice", "support").await;
}

#[tokio::test]
async fn break_glass_is_never_opened_with_a_bearer_token() {
    let planes = planes().await;
    let grant = grant_id(&planes, "alice", "break_glass").await;
    let approve = format!("{OPERATOR}ApproveBreakGlass");
    let (status, _) = owner_decides(&planes, "Approve", &grant).await;
    assert_eq!(
        status,
        StatusCode::PRECONDITION_FAILED,
        "owners do not open break-glass"
    );
    for token in ["alice-token", "carol-token"] {
        let (status, _) = call(&planes.operator, &approve, token, json!({"grantId": grant})).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{token} lacks operator:break_glass"
        );
    }
    for token in ["bob-token", "oncall-token"] {
        let (status, _) = call(&planes.operator, &approve, token, json!({"grantId": grant})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{token} is a service token");
    }
    let (status, _) = request(&planes, "dave", "support", 0).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "on-call alone cannot ask for access"
    );
    let log = organisation_log(&planes).await;
    assert!(
        log.iter()
            .any(|e| e["kind"] == "support.break_glass.requested" && e["actor"] == "opr_alice")
    );
    let notices = planes.state.inner.read().await.findings.clone();
    assert!(
        notices
            .iter()
            .any(|f| f.target == grant && f.title.contains("requested"))
    );
}

/// Dave, on the security on-call rota, opens a break-glass request with a fresh passkey proof.
pub(super) async fn dave_opens(planes: &Planes, grant: &str) -> (StatusCode, Value) {
    let (name, id, role) = staff_account("dave").unwrap();
    staff(planes, name, id, role)
        .await
        .post(
            &planes.operator,
            &format!("{OPERATOR}ApproveBreakGlass"),
            &json!({"grantId": grant}),
            true,
        )
        .await
}

#[tokio::test]
async fn a_service_token_never_asks_for_or_reads_under_a_grant() {
    let planes = planes().await;
    for kind in ["support", "break_glass"] {
        let (status, body) = request(&planes, "alice-token", kind, 0).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{kind}: {body}");
    }
    let grant = grant_id(&planes, "alice", "break_glass").await;
    let (status, body) = dave_opens(&planes, &grant).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::OK
    );
    assert_eq!(
        read_overview(&planes, "alice-token", &grant).await,
        StatusCode::FORBIDDEN,
        "a token naming the holder does not read as the holder"
    );
    assert_eq!(
        read_audit(&planes, "alice-token", &grant).await,
        StatusCode::FORBIDDEN
    );
    let support = approved(&planes).await;
    assert_eq!(
        read_audit(&planes, "alice-token", &support).await,
        StatusCode::FORBIDDEN
    );
    let requested = organisation_log(&planes)
        .await
        .into_iter()
        .filter(|e| {
            e["kind"] == "support.break_glass.requested" || e["kind"] == "support.access.requested"
        })
        .count();
    assert_eq!(requested, 2, "the refused token requests left no record");
}

#[tokio::test]
async fn request_churn_cannot_push_an_opened_break_glass_out() {
    let planes = planes().await;
    let opened = grant_id(&planes, "alice", "break_glass").await;
    assert_eq!(dave_opens(&planes, &opened).await.0, StatusCode::OK);
    let mut refused = None;
    for n in 0..20u32 {
        let (status, body) = request(&planes, "alice", "support", 0).await;
        if status != StatusCode::OK {
            refused = Some((n, status));
            break;
        }
        let grant = body["grant"]["grantId"].as_str().unwrap();
        let (status, _) = operator_rpc(
            &planes,
            "alice",
            "EndSupportAccess",
            json!({"grantId": grant}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let day = planes
        .state
        .limits
        .server
        .operator
        .support_requests_per_requester_day;
    assert_eq!(
        refused,
        Some((day - 1, StatusCode::PRECONDITION_FAILED)),
        "requests are capped per operator per day, withdrawn ones included"
    );
    for n in 0..2_500 {
        planes
            .state
            .append_support_audit(grdr_model::AuditEntry {
                organisation: None,
                id: format!("aud_churn_{n}"),
                timestamp: Timestamp::now(),
                kind: "support.access.withdrawn".into(),
                actor: "opr_alice".into(),
                summary: "churn".into(),
                target: format!("sgr_churn_{n}"),
                policy_change: None,
            })
            .await
            .unwrap();
    }
    let log = planes
        .state
        .audit_snapshot(&*planes.state.inner.read().await)
        .unwrap();
    assert!(
        log.iter()
            .any(|e| e.kind == "support.break_glass.opened" && e.target == opened),
        "the opening stays in the organisation's log"
    );
    assert!(find_grant(&planes.state.operator_kv, &opened).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn break_glass_opened_while_it_is_turned_off_is_ended() {
    for _ in 0..5 {
        let planes = planes().await;
        let grant = grant_id(&planes, "alice", "break_glass").await;
        let settings = format!("{CONSOLE}UpdateSupportAccessSettings");
        let off = call(
            &planes.console,
            &settings,
            "admin-token",
            json!({"breakGlassAllowed": false}),
        );
        let ((status, body), _) = tokio::join!(off, dave_opens(&planes, &grant));
        assert_eq!(
            status,
            StatusCode::OK,
            "turning it off always lands: {body}"
        );
        let stored = find_grant(&planes.state.operator_kv, &grant).unwrap();
        assert!(
            stored.record.is_finished(Timestamp::now()),
            "{:?}",
            stored.record.lifecycle
        );
        assert_eq!(
            read_overview(&planes, "alice", &grant).await,
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn turning_break_glass_off_ends_open_requests_and_blocks_new_ones() {
    let planes = planes().await;
    let grant = grant_id(&planes, "alice", "break_glass").await;
    let settings = format!("{CONSOLE}UpdateSupportAccessSettings");
    let (status, _) = call(
        &planes.console,
        &settings,
        "agent-token",
        json!({"breakGlassAllowed": false}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = call(
        &planes.console,
        &settings,
        "admin-token",
        json!({"breakGlassAllowed": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = request(&planes, "alice", "break_glass", 0).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "break-glass is off");
    let stored = find_grant(&planes.state.operator_kv, &grant).unwrap();
    assert!(matches!(stored.record.lifecycle, GrantLifecycle::Denied(_)));
    let (status, _) = call(
        &planes.console,
        &settings,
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
    let planes = planes().await;
    let (status, _) = request(&planes, SHARED_OPERATOR_TOKEN, "support", 0).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = operator_log(&planes, SHARED_OPERATOR_TOKEN).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the shared token lists nothing"
    );
    let (status, _) = request(&planes, "alice", "support", 73).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = request(&planes, "alice", "break_glass", 8).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = request(&planes, "alice", "content", 0).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = operator_rpc(
        &planes,
        "alice",
        "RequestSupportAccess",
        json!({"orgId": "org-unknown", "kind": "support", "ticketRef": "SUP-1", "reason": "x"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = request(&planes, "alice", "support", 72).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let grant = body["grant"]["grantId"].as_str().unwrap().to_owned();
    for who in ["carol", "alice-case", "carol-token"] {
        let (status, _) =
            operator_rpc(&planes, who, "EndSupportAccess", json!({"grantId": grant})).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{who} does not hold the grant"
        );
    }
    let (status, ended) = operator_rpc(
        &planes,
        "alice",
        "EndSupportAccess",
        json!({"grantId": grant}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ended["grant"]["state"], "withdrawn");
    assert_eq!(
        owner_decides(&planes, "Approve", &grant).await.0,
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

    let pending = grant_id(&planes, "alice", "support").await;
    let (status, viewer_active) = call(
        &planes.console,
        &format!("{CONSOLE}ListActiveSupportAccess"),
        "viewer-token",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{viewer_active}");
    assert_eq!(
        viewer_active["pendingSupportCount"].as_u64().unwrap_or(0),
        0,
        "viewer without support:read must not learn pending count: {viewer_active}"
    );
    let (status, owner_active) = call(
        &planes.console,
        &format!("{CONSOLE}ListActiveSupportAccess"),
        "owner-token",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_active}");
    assert_eq!(
        owner_active["pendingSupportCount"].as_u64(),
        Some(1),
        "owner with support:read sees pending support count in active banner: {owner_active}"
    );

    let alice_browser = staff(&planes, "alice", "opr_alice", "operator:support").await;
    let console_rpcs = [
        ("ListSupportAccess", json!({})),
        ("ListActiveSupportAccess", json!({})),
        ("ApproveSupportAccess", json!({"grantId": pending})),
        ("DenySupportAccess", json!({"grantId": pending})),
        ("RevokeSupportAccess", json!({"grantId": pending})),
        (
            "UpdateSupportAccessSettings",
            json!({"breakGlassAllowed": false}),
        ),
    ];
    for (method, payload) in &console_rpcs {
        let path = format!("{CONSOLE}{method}");
        for token in ["alice-token", "oncall-token"] {
            let (status, _) = call(&planes.console, &path, token, payload.clone()).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "Operator token {token} must be rejected on {method}"
            );
        }
        let (cookie_status, _) = alice_browser
            .post(&planes.console, &path, payload, false)
            .await;
        assert_eq!(
            cookie_status,
            StatusCode::UNAUTHORIZED,
            "Operator BFF session cookie must be rejected on {method}"
        );
        let (route_status, _) = call(&planes.operator, &path, "alice-token", payload.clone()).await;
        assert_eq!(
            route_status,
            StatusCode::NOT_FOUND,
            "Console support RPC {method} must not be served on Operator router"
        );
    }

    let operator_rpcs = [
        (
            "RequestSupportAccess",
            json!({
                "orgId": DEFAULT_TENANT,
                "kind": "support",
                "ticketRef": "SUP-NEG-1",
                "reason": "realm check",
                "durationHours": 2,
            }),
        ),
        ("ApproveBreakGlass", json!({"grantId": pending})),
        ("EndSupportAccess", json!({"grantId": pending})),
        ("RevokeBreakGlass", json!({"grantId": pending})),
        ("ListSupportGrants", json!({})),
        ("GetOrganisationOverview", json!({"grantId": pending})),
        ("ListOrganisationAuditEvents", json!({"grantId": pending})),
    ];
    for (method, payload) in &operator_rpcs {
        let path = format!("{OPERATOR}{method}");
        for token in ["owner-token", "console-admin-token", "viewer-token"] {
            let (status, _) = call(&planes.operator, &path, token, payload.clone()).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "Console token {token} must be rejected on {method}"
            );
        }
        let (cookie_status, _) = planes
            .owner
            .post(&planes.operator, &path, payload, false)
            .await;
        assert_eq!(
            cookie_status,
            StatusCode::UNAUTHORIZED,
            "Console BFF session cookie must be rejected on {method}"
        );
        let (route_status, _) = call(&planes.console, &path, "owner-token", payload.clone()).await;
        assert_eq!(
            route_status,
            StatusCode::NOT_FOUND,
            "Operator support RPC {method} must not be served on Console router"
        );
    }
}

#[tokio::test]
async fn a_change_whose_record_cannot_be_written_does_not_happen() {
    let planes = planes().await;
    let grant = grant_id(&planes, "alice", "support").await;
    planes
        .state
        .operator_kv
        .fail_writes_in(Some(OPERATOR_AUDIT));
    let (status, body) = owner_decides(&planes, "Approve", &grant).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "internal", "{body}");
    planes.state.operator_kv.fail_writes_in(None);
    let stored = find_grant(&planes.state.operator_kv, &grant).unwrap();
    assert!(
        stored.record.is_pending(Timestamp::now()),
        "the approval was undone"
    );
    assert!(
        !organisation_log(&planes)
            .await
            .iter()
            .any(|e| e["kind"] == "support.access.approved")
    );
    assert_eq!(
        read_overview(&planes, "alice", &grant).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_grant_for_another_organisation_reaches_nothing_here() {
    let planes = planes().await;
    let now = Timestamp::now();
    let foreign = SupportGrantRecord {
        id: "sgr_foreign".into(),
        org_id: "org-other".into(),
        kind: GrantKind::Support,
        ticket_ref: "SUP-9".into(),
        reason: "r".into(),
        requested_by: "opr_alice".into(),
        requested_at: now,
        duration_hours: 4,
        lifecycle: GrantLifecycle::Active(Approval {
            by: "acc_other".into(),
            at: now,
            expires_at: now.checked_add(SignedDuration::from_hours(4)).unwrap(),
        }),
        reads: Default::default(),
    };
    insert_grant(&planes.state.operator_kv, &foreign).unwrap();
    assert_eq!(
        read_overview(&planes, "alice", "sgr_foreign").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        read_audit(&planes, "alice", "sgr_foreign").await,
        StatusCode::FORBIDDEN
    );
    let (_, body) = call(
        &planes.console,
        &format!("{CONSOLE}ListSupportAccess"),
        "owner-token",
        json!({}),
    )
    .await;
    assert!(
        body["grants"].as_array().is_none_or(Vec::is_empty),
        "{body}"
    );
}

#[test]
fn operator_roles_come_from_the_method_table() {
    for role in [
        "support-staff",
        "security-oncall",
        "platform-observer",
        "platform-operator",
        "gitops-operator",
    ] {
        assert!(is_bindable_role(AuthPlane::Operator, role), "{role}");
    }
    for role in [
        "operator:anything",
        "support:read",
        "overview:read",
        "owner",
    ] {
        assert!(!is_bindable_role(AuthPlane::Operator, role), "{role}");
    }
    assert!(!is_bindable_role(AuthPlane::Console, "support-staff"));
}

async fn call_operator_with_idempotency(
    app: &Router,
    path: &str,
    token: &str,
    key: &str,
    body: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let auth_header = format!("Bearer {token}");
    let body_bytes = body.to_string().into_bytes();
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_header),
        ("content-type", "application/json"),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        app,
        axum::http::Method::POST,
        path,
        &src,
        &body_bytes,
    )
    .await;
    let mut builder = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, auth_header)
        .header("Idempotency-Key", key);
    for (k, v) in confirm {
        builder = builder.header(k, v);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body_bytes)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn call_staff_with_idempotency(
    planes: &Planes,
    name: &'static str,
    id: &str,
    role: &str,
    path: &str,
    key: &str,
    body: Value,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let person = staff(planes, name, id, role).await;
    let body_str = body.to_string();
    let origin = format!("https://{}", person.host);
    let src = crate::confirm::test_support::pair_headers(&[
        ("host", &person.host),
        ("cookie", &person.cookie),
        ("sec-fetch-site", "same-origin"),
        ("origin", &origin),
        ("content-type", "application/json"),
        ("x-grdr-csrf", &person.csrf),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        &planes.operator,
        axum::http::Method::POST,
        path,
        &src,
        body_str.as_bytes(),
    )
    .await;
    let mut request = crate::bff::browser_support_tests::browser(
        &person.host,
        axum::http::Method::POST,
        path,
        &person.cookie,
    )
    .header("x-grdr-csrf", &person.csrf)
    .header("Idempotency-Key", key);
    for (k, v) in confirm {
        request = request.header(k, v);
    }
    crate::bff::browser_support_tests::send(&planes.operator, request, body_str).await
}

#[tokio::test]
async fn operator_service_idempotency_uses_operator_kv_and_leaves_tenant_kv_untouched() {
    let dir = std::env::temp_dir().join(format!(
        "grdr-server-support-idemp-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let planes = planes_on(StorageBackend::Disk(dir.clone())).await;
    planes.state.kv.fail_writes_in(Some("rest.idempotency"));

    let req_path = format!("{OPERATOR}RequestSupportAccess");
    let req_body = json!({
        "orgId": DEFAULT_TENANT,
        "kind": "support",
        "ticketRef": "SUP-IDEMP-449",
        "reason": "must stay out of tenant storage",
        "durationHours": 2,
    });
    let (st1, body1, hdr1) = call_staff_with_idempotency(
        &planes,
        "alice",
        "opr_alice",
        "support-staff",
        &req_path,
        "op-support-key-1",
        req_body.clone(),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "{body1}");
    assert!(!hdr1.contains_key("idempotent-replay"));
    let grant_id = body1["grant"]["grantId"].as_str().unwrap().to_owned();

    let (st2, body2, hdr2) = call_staff_with_idempotency(
        &planes,
        "alice",
        "opr_alice",
        "support-staff",
        &req_path,
        "op-support-key-1",
        req_body,
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "{body2}");
    assert_eq!(
        hdr2.get("idempotent-replay").and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(body2["grant"]["grantId"].as_str(), Some(grant_id.as_str()));

    let stage_path = format!("{OPERATOR}StageConfigRevision");
    let stage_body = json!({
        "captureLevel": "metadata-only",
        "privacyProfile": "standard",
        "retentionPreset": "default",
        "otlpEnabled": false,
        "releaseChannel": "stable",
        "summary": "idempotency sibling mutation",
    });
    let (st3, _, body3) = call_operator_with_idempotency(
        &planes.operator,
        &stage_path,
        "bob-token",
        "op-stage-key-1",
        stage_body.clone(),
    )
    .await;
    assert_eq!(st3, StatusCode::OK, "{body3}");
    let (st4, hdr4, body4) = call_operator_with_idempotency(
        &planes.operator,
        &stage_path,
        "bob-token",
        "op-stage-key-1",
        stage_body,
    )
    .await;
    assert_eq!(st4, StatusCode::OK, "{body4}");
    assert_eq!(
        hdr4.get("idempotent-replay").and_then(|v| v.to_str().ok()),
        Some("true")
    );

    assert!(
        planes
            .state
            .kv
            .list::<Value>("rest.idempotency", "")
            .unwrap()
            .is_empty(),
        "tenant kv must hold no operator idempotency records"
    );
    assert!(
        planes
            .state
            .kv
            .list::<Value>("rest.idempotency_count", "")
            .unwrap()
            .is_empty(),
        "tenant kv must hold no operator idempotency counts"
    );
    assert_eq!(
        planes
            .state
            .operator_kv
            .list::<Value>("rest.idempotency", "")
            .unwrap()
            .len(),
        2
    );
    assert!(
        !planes
            .state
            .operator_kv
            .list::<Value>("rest.idempotency_count", "")
            .unwrap()
            .is_empty()
    );

    planes.state.kv.fail_writes_in(None);
    planes
        .state
        .operator_kv
        .fail_writes_in(Some("rest.idempotency"));
    let (st_fail, body_fail, _) = call_staff_with_idempotency(
        &planes,
        "alice",
        "opr_alice",
        "operator:support",
        &req_path,
        "op-support-key-fail",
        json!({
            "orgId": DEFAULT_TENANT,
            "kind": "support",
            "ticketRef": "SUP-IDEMP-FAIL",
            "reason": "operator kv fault check",
            "durationHours": 2,
        }),
    )
    .await;
    assert_eq!(st_fail, StatusCode::SERVICE_UNAVAILABLE, "{body_fail}");
    assert!(
        body_fail
            .to_string()
            .contains("IDEMPOTENCY_STORE_UNAVAILABLE"),
        "{body_fail}"
    );
    drop(planes);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn break_glass_only_operator_can_list_grants_and_is_denied_support_and_read_endpoints() {
    assert!(is_bindable_role(AuthPlane::Operator, "security-oncall"));
    let planes = planes().await;
    let grant_id = grant_id(&planes, "alice", "break_glass").await;

    let (st_list, listed) = operator_rpc(&planes, "dave", "ListSupportGrants", json!({})).await;
    assert_eq!(st_list, StatusCode::OK, "{listed}");
    assert!(
        listed["grants"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["grantId"] == grant_id)),
        "break_glass operator must see pending grant in ListSupportGrants: {listed}"
    );
    let (st_bearer_list, bearer_listed) = operator_log(&planes, "oncall-token").await;
    assert_eq!(st_bearer_list, StatusCode::OK, "{bearer_listed}");
    assert!(
        bearer_listed["grants"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["grantId"] == grant_id)),
        "oncall bearer must also list grants cleanly: {bearer_listed}"
    );

    for (method, payload) in [
        ("GetDeploymentHealth", json!({})),
        ("ListDeploymentKeys", json!({})),
        ("GetOperatorState", json!({})),
        (
            "RequestSupportAccess",
            json!({
                "orgId": DEFAULT_TENANT,
                "kind": "support",
                "ticketRef": "INC-DENY",
                "reason": "Denied without support scope",
                "durationHours": 2,
            }),
        ),
        ("EndSupportAccess", json!({"grantId": grant_id})),
        ("GetOrganisationOverview", json!({"grantId": grant_id})),
        ("ListOrganisationAuditEvents", json!({"grantId": grant_id})),
    ] {
        let (st, body) = operator_rpc(&planes, "dave", method, payload).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "operator:break_glass must be forbidden on {method}: {body}"
        );
    }

    let (st_open, opened) = dave_opens(&planes, &grant_id).await;
    assert_eq!(st_open, StatusCode::OK, "{opened}");
    assert_eq!(opened["grant"]["state"], "active");

    let (st_revoke, revoked) = operator_rpc(
        &planes,
        "dave",
        "RevokeBreakGlass",
        json!({"grantId": grant_id}),
    )
    .await;
    assert_eq!(st_revoke, StatusCode::OK, "{revoked}");
    assert_eq!(revoked["grant"]["state"], "revoked");
}

#[tokio::test]
async fn multi_org_support_access_routes_isolated_notices_audits_and_reads_to_target_organisation()
{
    use crate::store::organisation::{Organisation, OwnerOfRecord};
    use crate::store::{BackendTrust, LeaseStart, OpenOrganisationArgs, SeedMode};

    let primary = AppState::init(StorageBackend::Memory, false).unwrap();
    primary.organisation_directory.enable_multi_org_for_test();
    let org_a = primary.org_id().clone();
    let org_b =
        Organisation::new("Secondary Org", OwnerOfRecord::Customer, "opr_admin".into()).unwrap();
    primary
        .organisation_directory
        .insert_secondary_for_test(&org_b)
        .unwrap();

    let realm = crate::bff::OPERATOR_TENANT;
    let operator_bff = Arc::new(
        Bff::new(
            primary.clone(),
            AuthPlane::Operator,
            format!("https://{OPERATOR_HOST}").parse().unwrap(),
        )
        .unwrap(),
    );
    let primary_console_bff = Arc::new(
        Bff::new(
            primary.clone(),
            AuthPlane::Console,
            format!("https://{CONSOLE_HOST}").parse().unwrap(),
        )
        .unwrap(),
    );

    let secondary = AppState::open_organisation_with_operator(OpenOrganisationArgs {
        backend: StorageBackend::Memory,
        organisation: org_b.clone(),
        organisation_directory: primary.organisation_directory.clone(),
        operator_plane: primary.operator_plane.clone(),
        seed: SeedMode::Empty,
        trust: BackendTrust::default(),
        lease_start: LeaseStart::Standby,
        reused_dir_lock: None,
        role_bindings: None,
    })
    .unwrap();
    let secondary_console_bff = Arc::new(
        Bff::new(
            secondary.clone(),
            AuthPlane::Console,
            format!("https://{CONSOLE_HOST}").parse().unwrap(),
        )
        .unwrap(),
    );

    let mut security = ServerSecurityConfig::default();
    for (token, identity) in [
        (
            "org-a-owner",
            principal(
                "acc_a_owner",
                org_a.as_str(),
                AuthPlane::Console,
                &["owner"],
                ConfirmAssertion::StepUpVerified,
            ),
        ),
        (
            "org-b-owner",
            principal(
                "acc_b_owner",
                org_b.id.as_str(),
                AuthPlane::Console,
                &["owner"],
                ConfirmAssertion::StepUpVerified,
            ),
        ),
    ] {
        security.principal_tokens.insert(token.into(), identity);
    }

    let mut secondary_security = security.clone();
    secondary_security
        .principal_tokens
        .retain(|_, p| p.plane == AuthPlane::Console && p.tenant_id == org_b.id.as_str());
    secondary_security.bff = Some(secondary_console_bff.clone());
    let secondary_router =
        routes::build_console_router_with_security(secondary.clone(), None, secondary_security);

    let mut operator_security = security.clone();
    operator_security.bff = Some(operator_bff.clone());
    let operator =
        routes::build_operator_router_with_security(primary.clone(), None, operator_security);

    let mut console_security = security;
    console_security.bff = Some(primary_console_bff.clone());
    let (listener, console) = routes::build_tenant_listener_for_test(
        primary.clone(),
        None,
        console_security,
        crate::federation::FederationState::from_app(primary.clone()),
    );
    listener
        .insert_secondary_for_test(
            org_b.id.clone(),
            secondary.clone(),
            Some(secondary_console_bff.clone()),
            secondary_router.clone(),
        )
        .await;

    let op_alice = BrowserPerson::sign_in(
        &operator,
        &operator_bff,
        OPERATOR_HOST,
        Account {
            id: "opr_alice".into(),
            tenant: realm.into(),
            roles: vec!["support-staff".into()],
        },
    )
    .await;
    let op_dave = BrowserPerson::sign_in(
        &operator,
        &operator_bff,
        OPERATOR_HOST,
        Account {
            id: "opr_dave".into(),
            tenant: realm.into(),
            roles: vec!["security-oncall".into()],
        },
    )
    .await;
    let owner_a = BrowserPerson::sign_in(
        &console,
        &primary_console_bff,
        CONSOLE_HOST,
        Account {
            id: "acc_a_owner".into(),
            tenant: org_a.as_str().into(),
            roles: crate::access::all_builtin_roles(grdr_schema::access::Realm::Console),
        },
    )
    .await;
    let owner_b = BrowserPerson::sign_in(
        &secondary_router,
        &secondary_console_bff,
        CONSOLE_HOST,
        Account {
            id: "acc_b_owner".into(),
            tenant: org_b.id.as_str().into(),
            roles: crate::access::all_builtin_roles(grdr_schema::access::Realm::Console),
        },
    )
    .await;

    let list_findings_path = "/grdr.api.response.v1alpha1.ResponseService/ListFindings";

    // Unknown organisation returns NotFound.
    let (st_missing, missing_body) = op_alice
        .post(
            &operator,
            &format!("{OPERATOR}RequestSupportAccess"),
            &json!({
                "orgId": "org-missing",
                "kind": "support",
                "ticketRef": "SUP-MISSING",
                "reason": "unknown org must return not found",
                "durationHours": 2,
            }),
            false,
        )
        .await;
    assert_eq!(st_missing, StatusCode::NOT_FOUND, "{missing_body}");

    // Request support grant targeting secondary org_b.
    let (st_req, req_body) = op_alice
        .post(
            &operator,
            &format!("{OPERATOR}RequestSupportAccess"),
            &json!({
                "orgId": org_b.id.as_str(),
                "kind": "support",
                "ticketRef": "SUP-MULTI-1",
                "reason": "investigate secondary org alert",
                "durationHours": 2,
            }),
            false,
        )
        .await;
    assert_eq!(st_req, StatusCode::OK, "{req_body}");
    let grant_id = req_body["grant"]["grantId"].as_str().unwrap().to_owned();
    assert_eq!(req_body["grant"]["orgId"], org_b.id.as_str());

    // Primary org's owner cannot approve secondary org's support grant.
    let (st_cross, cross_body) = owner_a
        .post(
            &console,
            &format!("{CONSOLE}ApproveSupportAccess"),
            &json!({"grantId": grant_id}),
            true,
        )
        .await;
    assert_eq!(
        st_cross,
        StatusCode::NOT_FOUND,
        "primary owner must not see or approve secondary org grant: {cross_body}"
    );

    // Secondary org's own owner approves the grant via TenantListener routing.
    let (st_approve, approve_body) = owner_b
        .post(
            &console,
            &format!("{CONSOLE}ApproveSupportAccess"),
            &json!({"grantId": grant_id}),
            true,
        )
        .await;
    assert_eq!(st_approve, StatusCode::OK, "{approve_body}");
    assert_eq!(approve_body["grant"]["state"], "active");

    // Overview and audit reads succeed and route support audit entries exclusively to org_b.
    let (st_ov, ov_body) = op_alice
        .post(
            &operator,
            &format!("{OPERATOR}GetOrganisationOverview"),
            &json!({"grantId": grant_id}),
            false,
        )
        .await;
    assert_eq!(st_ov, StatusCode::OK, "{ov_body}");

    let (st_aud, aud_body) = op_alice
        .post(
            &operator,
            &format!("{OPERATOR}ListOrganisationAuditEvents"),
            &json!({"grantId": grant_id}),
            false,
        )
        .await;
    assert_eq!(st_aud, StatusCode::OK, "{aud_body}");
    assert!(
        aud_body["entries"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["kind"]
                .as_str()
                .is_some_and(|k| k.starts_with("support."))
                && row["target"] == grant_id)),
        "secondary org audit must record grant events: {aud_body}"
    );

    {
        let data_a = primary.inner.read().await;
        let audit_a = primary.audit_snapshot_for(&data_a, org_a.as_str()).unwrap();
        assert!(
            audit_a.iter().all(|e| !e.kind.starts_with("support.")),
            "primary org audit must not receive secondary org support records: {audit_a:?}"
        );
    }

    let (st_end, end_body) = op_alice
        .post(
            &operator,
            &format!("{OPERATOR}EndSupportAccess"),
            &json!({"grantId": grant_id}),
            false,
        )
        .await;
    assert_eq!(st_end, StatusCode::OK, "{end_body}");

    // Break-glass notice finding lands in secondary org_b only, never in primary org_a.
    let (st_bg, bg_body) = op_alice
        .post(
            &operator,
            &format!("{OPERATOR}RequestSupportAccess"),
            &json!({
                "orgId": org_b.id.as_str(),
                "kind": "break_glass",
                "ticketRef": "INC-MULTI-BG",
                "reason": "urgent secondary org inspection",
            }),
            false,
        )
        .await;
    assert_eq!(st_bg, StatusCode::OK, "{bg_body}");
    let bg_grant = bg_body["grant"]["grantId"].as_str().unwrap().to_owned();

    let (st_bg_open, bg_open_body) = op_dave
        .post(
            &operator,
            &format!("{OPERATOR}ApproveBreakGlass"),
            &json!({"grantId": bg_grant}),
            true,
        )
        .await;
    assert_eq!(st_bg_open, StatusCode::OK, "{bg_open_body}");

    let (st_fb, findings_b) = call(&console, list_findings_path, "org-b-owner", json!({})).await;
    assert_eq!(st_fb, StatusCode::OK, "{findings_b}");
    assert!(
        findings_b["findings"].as_array().is_some_and(|rows| rows
            .iter()
            .any(|f| { f["summary"].as_str().is_some_and(|s| s.contains(&bg_grant)) })),
        "secondary org must receive its break-glass notice finding: {findings_b}"
    );

    let (st_fa, findings_a) = call(&console, list_findings_path, "org-a-owner", json!({})).await;
    assert_eq!(st_fa, StatusCode::OK, "{findings_a}");
    assert!(
        findings_a["findings"].as_array().is_some_and(|rows| !rows
            .iter()
            .any(|f| { f["summary"].as_str().is_some_and(|s| s.contains(&bg_grant)) })),
        "primary org must never receive secondary org break-glass notice: {findings_a}"
    );

    let (st_rev, rev_body) = op_dave
        .post(
            &operator,
            &format!("{OPERATOR}RevokeBreakGlass"),
            &json!({"grantId": bg_grant}),
            false,
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK, "{rev_body}");
    primary.prune_support_audit_across_tenants().await;

    drop(secondary);
    drop(listener);
    drop(console);
    drop(operator);
    drop(primary);
}
