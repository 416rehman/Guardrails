// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Who may read Activity and keep saved views, and what each caller sees.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use jiff::Timestamp;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use grdr_model::{
    ActionAttempt, ActionClass, ControlPoint, DecisionReceipt, IdentityMode, Verdict,
};

use super::tests::{ACTIVITY, VIEWS, grdr_code, post_as, seed};
use crate::access::custom_roles::{self, RoleDraft};
use crate::auth::{
    AuthContext, AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind,
    ServerSecurityConfig,
};
use crate::routes;
use crate::store::{AppState, MAX_RETAINED_EVENTS, StorageBackend};

const ADMIN: &str = "test-console-token";
const ALICE: &str = "alice-token";
const BOB: &str = "bob-token";
const NO_SCOPE: &str = "no-scope-token";
const READ_ONLY: &str = "read-only-token";
const OPERATOR: &str = "operator-principal-token";
const OTHER_ORG: &str = "other-org-token";
const INVENTORY: &str = "/grdr.api.inventory.v1alpha1.InventoryService/";
const SESSIONS: &str = "/grdr.api.activity.v1alpha1.SessionService/";
const WINDOW: &str = r#"{ "window": { "relativeWindow": { "seconds": 3600 } } }"#;

use crate::store::organisation_tests::{FIXTURE_ID, tenant_with_id};

const DEFAULT_TENANT: &str = FIXTURE_ID;

fn principal(id: &str, plane: AuthPlane, kind: PrincipalKind, roles: &[&str]) -> PrincipalIdentity {
    PrincipalIdentity {
        principal_id: id.into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane,
        kind,
        roles: roles.iter().map(ToString::to_string).collect(),
        assurance: ConfirmAssertion::None,
    }
}

fn other_org_principal() -> PrincipalIdentity {
    PrincipalIdentity {
        principal_id: "acc_carol".into(),
        tenant_id: "org_other".into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["policy-author".into()],
        assurance: ConfirmAssertion::None,
    }
}

fn bad_org_principal() -> PrincipalIdentity {
    PrincipalIdentity {
        principal_id: "acc_bad".into(),
        tenant_id: "bad org".into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["auditor".into()],
        assurance: ConfirmAssertion::None,
    }
}

const BAD_ORG: &str = "bad-org-token";

fn security() -> ServerSecurityConfig {
    let console = AuthPlane::Console;
    let person = PrincipalKind::Person;
    ServerSecurityConfig {
        api_token: Some(ADMIN.into()),
        operator_token: Some("test-operator-token".into()),
        principal_tokens: BTreeMap::from([
            (
                ALICE.into(),
                principal("acc_alice", console, person, &["auditor"]),
            ),
            (
                BOB.into(),
                principal("acc_bob", console, person, &["auditor"]),
            ),
            (
                NO_SCOPE.into(),
                principal(
                    "acc_none",
                    console,
                    PrincipalKind::ServiceAccount,
                    &["gateway"],
                ),
            ),
            (
                READ_ONLY.into(),
                principal("acc_reader", console, person, &["activity-reader"]),
            ),
            (OTHER_ORG.into(), other_org_principal()),
            (BAD_ORG.into(), bad_org_principal()),
            (
                OPERATOR.into(),
                principal(
                    "opr_ops",
                    AuthPlane::Operator,
                    person,
                    &["platform-operator"],
                ),
            ),
        ]),
        ..ServerSecurityConfig::default()
    }
}

async fn get_as(app: &Router, token: &str, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::get(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, body)
}

async fn app() -> (AppState, Router) {
    app_on(StorageBackend::Memory).await
}

async fn other_app() -> (AppState, Router) {
    let state = tenant_with_id("Other", "acc_carol", "org_other");
    seed(&state).await;
    {
        let mut data = state.inner.write().await;
        data.attempts.retain(|a| a.session_id == "ses_2");
        data.receipts.retain(|r| r.session_id == "ses_2");
        for a in &mut data.attempts {
            a.device_id = "dev_2".into();
        }
        for r in &mut data.receipts {
            r.device_id = "dev_2".into();
        }
    }
    let app = routes::build_router_with_security(state.clone(), None, security());
    (state, app)
}

async fn app_on(backend: StorageBackend) -> (AppState, Router) {
    let state = match backend {
        StorageBackend::Disk(ref dir) => {
            crate::fleet_key::ensure_online_keys(dir);
            AppState::init(backend, false).unwrap()
        }
        StorageBackend::Memory => AppState::init(backend, false)
            .unwrap()
            .with_placed_fleet_key(),
        other => AppState::init(other, false).unwrap(),
    };
    let owner_ctx = AuthContext {
        principal_id: "acc_owner".into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["owner".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    };
    custom_roles::create(
        &state,
        &owner_ctx,
        16,
        RoleDraft {
            id: "activity-reader".into(),
            name: "Activity reader".into(),
            summary: "Reads Activity metadata without saving views".into(),
            permissions: vec!["session.metadata.read".into()],
        },
    )
    .await
    .expect("create activity-reader role");
    seed(&state).await;
    let app = routes::build_router_with_security(state.clone(), None, security());
    (state, app)
}

fn window() -> Value {
    serde_json::from_str(WINDOW).unwrap()
}

async fn create_view(app: &Router, token: &str, name: &str, visibility: &str) -> String {
    let (status, body) = post_as(
        app,
        token,
        &format!("{VIEWS}CreateSavedView"),
        &json!({ "view": {
            "name": name,
            "route_id": "activity",
            "search": "?filter=verdict%3Ddeny",
            "visibility": visibility,
        } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["view"]["id"].as_str().unwrap().to_owned()
}

async fn view_names(app: &Router, token: &str) -> Vec<String> {
    let (status, body) = post_as(app, token, &format!("{VIEWS}ListSavedViews"), &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["views"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|v| v["name"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn other_realms_and_missing_scopes_cannot_read_activity_or_views() {
    let (state, app) = app().await;
    let operator = routes::build_operator_router_with_security(state.clone(), None, security());
    let calls = [
        (
            format!("{ACTIVITY}SearchEvents"),
            json!({ "lens": window() }),
        ),
        (format!("{ACTIVITY}GetEvent"), json!({ "id": "att_000" })),
        (format!("{VIEWS}ListSavedViews"), json!({})),
        (
            format!("{VIEWS}CreateSavedView"),
            json!({ "view": { "name": "x", "route_id": "activity", "visibility": "private" } }),
        ),
    ];
    for (path, req) in &calls {
        for (router, token) in [
            (&app, "test-operator-token"),
            (&app, OPERATOR),
            (&operator, "test-operator-token"),
            (&operator, OPERATOR),
            (&app, NO_SCOPE),
        ] {
            let (status, body) = post_as(router, token, path, req).await;
            assert!(
                matches!(
                    status,
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                ),
                "{token} reached {path}: {status} {body}"
            );
            assert!(!body.to_string().contains("att_0"), "{path}: {body}");
        }
    }
    let (status, body) = post_as(
        &app,
        READ_ONLY,
        &format!("{VIEWS}CreateSavedView"),
        &calls[3].1,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "session.metadata.read without session.saved_view.write cannot save views: {body}"
    );

    let endpoint = crate::device_auth_tests::TestEndpoint::named(&state, "activity-reader");
    endpoint.enrol(&app, &state, "activity-reader").await;
    for (path, req) in &calls {
        let (status, body) =
            crate::device_auth_tests::post(&app, endpoint.request(path, req, None)).await;
        assert!(
            matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
            "a device credential reached {path}: {status} {body}"
        );
    }
}

#[tokio::test]
async fn private_views_stay_private_and_only_their_owner_changes_a_shared_one() {
    let (_, app) = app().await;
    let private = create_view(&app, ALICE, "Alice private", "private").await;
    let shared = create_view(&app, ALICE, "Alice shared", "organisation").await;

    assert_eq!(view_names(&app, BOB).await, vec!["Alice shared".to_owned()]);
    let mine = view_names(&app, ALICE).await;
    assert!(mine.contains(&"Alice private".to_owned()), "{mine:?}");

    let change = |id: &str| {
        json!({ "view": {
            "id": id,
            "name": "Taken",
            "route_id": "activity",
            "visibility": "organisation",
        } })
    };
    let (status, body) = post_as(
        &app,
        BOB,
        &format!("{VIEWS}UpdateSavedView"),
        &change(&shared),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = post_as(
        &app,
        BOB,
        &format!("{VIEWS}DeleteSavedView"),
        &json!({ "id": shared }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    for (method, req) in [
        ("UpdateSavedView", change(&private)),
        ("DeleteSavedView", json!({ "id": private })),
    ] {
        let (status, body) = post_as(&app, BOB, &format!("{VIEWS}{method}"), &req).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "another person's private view reads as missing: {body}"
        );
    }
    assert_eq!(view_names(&app, ALICE).await.len(), 2);
}

#[tokio::test]
async fn saved_view_ids_must_be_ones_the_server_issued() {
    let (_, app) = app().await;
    for id in [
        "../x",
        "svw_",
        "svw_ZZ",
        "svw_0123456789abcdef0123456789ABCDEF",
        "a/b",
    ] {
        let (status, body) = post_as(
            &app,
            ALICE,
            &format!("{VIEWS}DeleteSavedView"),
            &json!({ "id": id }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{id}: {body}");
        assert_eq!(grdr_code(&body), "GRDR-ACTIVITY-0005", "{id}: {body}");
    }
}

#[tokio::test]
async fn sensitive_reads_are_audited_without_the_filter() {
    let (state, app) = app().await;
    let (status, body) = post_as(
        &app,
        ALICE,
        &format!("{ACTIVITY}SearchEvents"),
        &json!({ "lens": { "window": { "relativeWindow": { "seconds": 3600 } }, "filter": "agent_name = \"claude-code\"" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = post_as(
        &app,
        ALICE,
        &format!("{ACTIVITY}AggregateEvents"),
        &json!({ "lens": window(), "group_by": ["verdict"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = post_as(
        &app,
        ALICE,
        "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
        &json!({ "lens": window() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let audit = state.inner.read().await.audit.clone();
    let mut access: Vec<_> = audit.iter().filter(|e| e.kind == "audit.access").collect();
    access.sort_by_key(|e| e.timestamp);
    assert_eq!(
        access.len(),
        2,
        "only the sensitive reads are recorded: {access:?}"
    );
    assert!(access.iter().all(|e| e.actor == "acc_alice"));
    assert!(
        access
            .iter()
            .all(|e| e.organisation.as_deref() == Some(DEFAULT_TENANT)),
        "{access:?}"
    );
    assert!(access[0].target.ends_with("SearchEvents"));
    assert!(access[1].target.ends_with("ListSessions"));
    assert!(!format!("{access:?}").contains("claude-code"), "{access:?}");

    let (status, _) = post_as(
        &app,
        OTHER_ORG,
        &format!("{ACTIVITY}SearchEvents"),
        &json!({ "lens": window() }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_other_state, other) = other_app().await;
    let (status, body) = post_as(
        &other,
        OTHER_ORG,
        &format!("{ACTIVITY}SearchEvents"),
        &json!({ "lens": window() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, listed) = post_as(
        &app,
        ADMIN,
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
        &json!({ "page_size": 100 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let listed = listed.to_string();
    assert!(listed.contains("acc_alice"), "{listed}");
    assert!(
        !listed.contains("acc_carol"),
        "another organisation's reads are not listed: {listed}"
    );
}

#[tokio::test]
async fn reads_never_push_changes_out_of_the_audit_log() {
    let dir = std::env::temp_dir().join(format!("grdr-audit-budget-{}", uuid::Uuid::now_v7()));
    let (state, app) = app_on(StorageBackend::Disk(dir.clone())).await;
    state
        .audit_endpoint("policy.rule.mode_updated", "acc_admin", "rule-1", "Changed")
        .await
        .unwrap();
    let view = create_view(&app, ALICE, "Kept", "organisation").await;
    for _ in 0..600 {
        state
            .audit_org_endpoint(
                DEFAULT_TENANT,
                crate::store::AUDIT_ACCESS,
                "acc_reader",
                "SearchEvents",
                "Read Activity",
            )
            .await
            .unwrap();
    }
    let (status, body) = post_as(
        &app,
        READ_ONLY,
        &format!("{ACTIVITY}SearchEvents"),
        &json!({ "lens": window() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let in_memory = state.inner.read().await.audit.clone();
    let persisted = {
        let data = state.inner.read().await;
        state.audit_snapshot(&data).unwrap()
    };
    for audit in [&in_memory, &persisted] {
        assert!(
            audit.iter().any(|e| e.kind == "policy.rule.mode_updated"),
            "a policy change survives the reads"
        );
        assert!(
            audit.iter().any(|e| e.target == view),
            "a saved view change survives the reads"
        );
        let reads = audit.iter().filter(|e| e.kind == "audit.access").count();
        assert_eq!(
            reads,
            MAX_RETAINED_EVENTS / 4,
            "reads keep their own budget"
        );
    }
    drop(app);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tail_polls_are_spaced_per_principal() {
    let (_, app) = app().await;
    let tail = format!("{ACTIVITY}TailEvents");
    let req = json!({ "lens": window() });
    let (status, body) = post_as(&app, ALICE, &tail, &req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = post_as(&app, ALICE, &tail, &req).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(grdr_code(&body), "GRDR-ACTIVITY-0007", "{body}");
    let (status, body) = post_as(&app, BOB, &tail, &req).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "another person polls on their own budget: {body}"
    );
}

#[tokio::test]
async fn pseudonymous_organisations_never_show_or_filter_by_person() {
    let (state, app) = app().await;
    state.inner.write().await.privacy.identity_mode = IdentityMode::Pseudonymous;

    let (status, schema) = post_as(
        &app,
        ALICE,
        &format!("{ACTIVITY}GetActivitySchema"),
        &json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{schema}");
    assert!(!schema.to_string().contains("\"user_id\""), "{schema}");

    let (status, body) = post_as(
        &app,
        ALICE,
        &format!("{ACTIVITY}SearchEvents"),
        &json!({ "lens": { "window": { "relativeWindow": { "seconds": 3600 } }, "filter": "user_id = \"usr_1\"" } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(grdr_code(&body), "GRDR-ACTIVITY-0003", "{body}");

    for (method, req) in [
        ("SearchEvents", json!({ "lens": window() })),
        ("GetEvent", json!({ "id": "att_000" })),
        ("GetSessionSummary", json!({ "id": "ses_0" })),
    ] {
        let (status, body) = post_as(&app, ALICE, &format!("{ACTIVITY}{method}"), &req).await;
        assert_eq!(status, StatusCode::OK, "{method}: {body}");
        assert!(
            !body.to_string().contains("usr_"),
            "{method} showed a person: {body}"
        );
    }
}

#[tokio::test]
async fn receipts_past_the_store_horizon_leave_coverage_incomplete() {
    let (state, app) = app().await;
    let tenant = grdr_ports::SingleCtx::new(grdr_ports::OrgId::new(DEFAULT_TENANT).unwrap());
    let before = {
        use grdr_model::activity::ActivitySource as _;
        state.org_activity(&tenant).await.source.revision()
    };
    {
        let mut data = state.inner.write().await;
        let now = Timestamp::now();
        let extra = MAX_RETAINED_EVENTS.saturating_add(10);
        for i in 0..extra {
            let at = now
                .checked_sub(jiff::SignedDuration::from_millis(
                    i64::try_from(extra - i).unwrap() * 100,
                ))
                .unwrap();
            let attempt = ActionAttempt {
                id: format!("bulk_{i:04}"),
                session_id: "ses_bulk".into(),
                device_id: "dev_1".into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::FileRead,
                control_point: ControlPoint::Hook,
                target: "/tmp/x".into(),
                timestamp: at,
                ..Default::default()
            };
            let receipt = DecisionReceipt {
                receipt_id: format!("rcp_bulk_{i:04}"),
                attempt_id: attempt.id.clone(),
                session_id: "ses_bulk".into(),
                device_id: "dev_1".into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::FileRead,
                control_point: ControlPoint::Hook,
                target: "/tmp/x".into(),
                verdict: Verdict::Allow,
                would_be: None,
                rule_id: None,
                pack_id: None,
                mode_applied: None,
                grant_id: None,
                reason: String::new(),
                next_step: String::new(),
                receipt_digest: String::new(),
                decided_at: at,
                key_id: None,
                signature: None,
                signature_verified: None,
                claimed_session_id: None,
                root_session_id: None,
            };
            crate::store::record_attempt_and_receipt(
                &mut data,
                attempt,
                receipt,
                at,
                DEFAULT_TENANT,
                "acc_alice",
            );
        }
        assert_eq!(data.receipts.len(), MAX_RETAINED_EVENTS);
        assert!(data.retained.unassigned.dropped_receipts > 0);
    }
    let after = {
        use grdr_model::activity::ActivitySource as _;
        state.org_activity(&tenant).await.source.revision()
    };
    assert!(
        after > before,
        "the revision moves forward as receipts roll off"
    );

    let (status, body) = post_as(
        &app,
        ALICE,
        &format!("{ACTIVITY}AggregateEvents"),
        &json!({ "lens": window(), "group_by": ["verdict"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let coverage = &body["coverage"]["state"];
    assert!(coverage.get("complete").is_none(), "{body}");
    assert!(
        coverage.get("partial").is_some() || coverage.get("couldNotLook").is_some(),
        "{body}"
    );
    assert_eq!(
        body["coverage"]["gaps"][0]["reason"], "COULD_NOT_LOOK_REASON_RETENTION",
        "{body}"
    );
}

#[tokio::test]
async fn list_sessions_page_tokens_stay_with_their_lens() {
    let (_, app) = app().await;
    let path = "/grdr.api.activity.v1alpha1.SessionService/ListSessions";
    let (status, first) = post_as(
        &app,
        ALICE,
        path,
        &json!({ "page_size": 1, "lens": { "window": { "relativeWindow": { "seconds": 3600 } } } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let token = first["pageInfo"]["nextPageToken"]
        .as_str()
        .unwrap_or_else(|| panic!("{first}"))
        .to_owned();
    let (status, body) = post_as(
        &app,
        ALICE,
        path,
        &json!({
            "page_size": 1,
            "page_token": token,
            "lens": { "window": { "relativeWindow": { "seconds": 3600 } }, "filter": "verdict = deny" },
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn an_organisation_reads_only_its_own_activity() {
    let (state, app) = app().await;
    let (other_state, other) = other_app().await;
    state
        .inner
        .write()
        .await
        .respond
        .session_orgs
        .insert("ses_2".into(), "org_other".into());
    {
        let mut other_data = other_state.inner.write().await;
        other_data
            .respond
            .session_orgs
            .insert("ses_2".into(), "org_other".into());
    }

    let reads = [
        ("SearchEvents", json!({ "lens": window() })),
        (
            "AggregateEvents",
            json!({ "lens": window(), "group_by": ["session_id"] }),
        ),
        (
            "CompareEvents",
            json!({
                "selection": {
                    "window": { "relativeWindow": { "seconds": 3600 } },
                    "filter": "verdict = allow"
                },
                "baseline": window(),
                "dimensions": ["session_id"],
            }),
        ),
        ("ListEventPatterns", json!({ "lens": window() })),
        (
            "SuggestValues",
            json!({ "field": "session_id", "prefix": "ses_", "lens": window() }),
        ),
        ("TailEvents", json!({ "lens": window() })),
    ];
    for (method, req) in &reads {
        let path = format!("{ACTIVITY}{method}");
        let (status, mine) = post_as(&app, ALICE, &path, req).await;
        assert_eq!(status, StatusCode::OK, "{method}: {mine}");
        assert!(
            !mine.to_string().contains("ses_2"),
            "{method} showed another organisation's session: {mine}"
        );
        let (cross_status, _) = post_as(&app, OTHER_ORG, &path, req).await;
        assert_eq!(cross_status, StatusCode::FORBIDDEN, "{method}");
        let (status, theirs) = post_as(&other, OTHER_ORG, &path, req).await;
        assert_eq!(status, StatusCode::OK, "{method}: {theirs}");
        let text = theirs.to_string();
        assert!(
            !text.contains("ses_0") && !text.contains("ses_1"),
            "{method} showed the default organisation's sessions: {theirs}"
        );
    }

    let (_, totals) = post_as(
        &other,
        OTHER_ORG,
        &format!("{ACTIVITY}AggregateEvents"),
        &json!({ "lens": window() }),
    )
    .await;
    assert_eq!(
        totals["totals"][0]["values"][0]["value"].as_u64(),
        Some(8),
        "{totals}"
    );
    let (_, facets) = post_as(
        &other,
        OTHER_ORG,
        &format!("{ACTIVITY}GetFacetCounts"),
        &json!({ "lens": window(), "facets": ["verdict"] }),
    )
    .await;
    let facet = &facets["facets"][0];
    let counted: u64 = facet["values"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["count"].as_u64())
        .sum::<u64>()
        + facet["otherCount"].as_u64().unwrap_or(0);
    assert_eq!(counted, 8, "{facets}");

    for (method, req) in [
        ("GetEvent", json!({ "id": "att_000" })),
        ("GetSessionSummary", json!({ "id": "ses_0" })),
        ("ListSessionEvents", json!({ "id": "ses_0" })),
    ] {
        let path = format!("{ACTIVITY}{method}");
        let (status, body) = post_as(&other, OTHER_ORG, &path, &req).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {body}");
        let (status, body) = post_as(&app, ALICE, &path, &req).await;
        assert_eq!(status, StatusCode::OK, "{method}: {body}");
    }
    let (status, body) = post_as(
        &other,
        OTHER_ORG,
        &format!("{ACTIVITY}GetEvent"),
        &json!({ "id": "att_002" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    for (label, req) in [
        ("ListSessions", json!({})),
        ("ListSessions+lens", json!({ "lens": window() })),
    ] {
        let path = format!("{SESSIONS}ListSessions");
        let (status, mine) = post_as(&app, ALICE, &path, &req).await;
        assert_eq!(status, StatusCode::OK, "{label}: {mine}");
        let mine_text = mine.to_string();
        assert!(
            mine_text.contains("ses_0") && mine_text.contains("ses_1"),
            "{label}: {mine}"
        );
        assert!(!mine_text.contains("ses_2"), "{label}: {mine}");

        let (status, theirs) = post_as(&other, OTHER_ORG, &path, &req).await;
        assert_eq!(status, StatusCode::OK, "{label}: {theirs}");
        let theirs_text = theirs.to_string();
        assert!(theirs_text.contains("ses_2"), "{label}: {theirs}");
        assert!(
            !theirs_text.contains("ses_0") && !theirs_text.contains("ses_1"),
            "{label}: {theirs}"
        );
    }

    let get_session = format!("{SESSIONS}GetSession");
    let carol_audits_before = other_state
        .inner
        .read()
        .await
        .audit
        .iter()
        .filter(|e| e.kind == "audit.access" && e.actor == "acc_carol")
        .count();
    let (status, body) = post_as(&other, OTHER_ORG, &get_session, &json!({ "id": "ses_0" })).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let carol_audits_after = other_state
        .inner
        .read()
        .await
        .audit
        .iter()
        .filter(|e| e.kind == "audit.access" && e.actor == "acc_carol")
        .count();
    assert_eq!(
        carol_audits_after, carol_audits_before,
        "a refused cross-organisation GetSession writes no audit.access entry"
    );
    let (status, body) = post_as(&app, ALICE, &get_session, &json!({ "id": "ses_0" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = post_as(&app, ALICE, &get_session, &json!({ "id": "ses_2" })).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = post_as(&other, OTHER_ORG, &get_session, &json!({ "id": "ses_2" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn shared_session_id_does_not_mix_organisations_in_session_service() {
    let (state, app) = app().await;
    let (other_state, other) = other_app().await;
    let now = Timestamp::now();
    {
        let mut data = state.inner.write().await;
        data.privacy.identity_mode = IdentityMode::Pseudonymous;
        data.respond
            .device_orgs
            .insert("dev_other".into(), "org_other".into());
        data.user_directory.push(
            serde_json::from_value(json!({
                "id": "usr_other",
                "display_name": "Carol Other",
                "email": "carol@other.example",
                "department": "Sec",
                "idp_source": "okta",
                "pseudonym_id": "prn_other"
            }))
            .unwrap(),
        );
        let attempt = ActionAttempt {
            id: "att_other_ses0".into(),
            session_id: "ses_0".into(),
            device_id: "dev_other".into(),
            device_name: "other-01".into(),
            agent_name: "codex".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/tmp/other".into(),
            summary: "other org attempt".into(),
            timestamp: now,
            user_id: Some("usr_other".into()),
            ..Default::default()
        };
        let receipt = DecisionReceipt {
            receipt_id: "rcp_other_ses0".into(),
            attempt_id: "att_other_ses0".into(),
            session_id: "ses_0".into(),
            device_id: "dev_other".into(),
            agent_name: "codex".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/tmp/other".into(),
            verdict: Verdict::StepUp,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: String::new(),
            next_step: String::new(),
            receipt_digest: String::new(),
            decided_at: now,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        };
        crate::store::record_attempt_and_receipt(
            &mut data,
            attempt.clone(),
            receipt.clone(),
            now,
            "org_other",
            "acc_carol",
        );

        let mut other_data = other_state.inner.write().await;
        other_data.privacy.identity_mode = IdentityMode::Pseudonymous;
        other_data.attempts.clear();
        other_data.receipts.clear();
        other_data.user_directory.push(
            serde_json::from_value(json!({
                "id": "usr_other",
                "display_name": "Carol Other",
                "email": "carol@other.example",
                "department": "Sec",
                "idp_source": "okta",
                "pseudonym_id": "prn_other"
            }))
            .unwrap(),
        );
        other_data
            .respond
            .device_orgs
            .insert("dev_other".into(), "org_other".into());
        crate::store::record_attempt_and_receipt(
            &mut other_data,
            attempt,
            receipt,
            now,
            "org_other",
            "acc_carol",
        );
    }

    for (label, req) in [
        ("ListSessions", json!({})),
        ("ListSessions+lens", json!({ "lens": window() })),
    ] {
        let path = format!("{SESSIONS}ListSessions");
        let (status, mine) = post_as(&app, ALICE, &path, &req).await;
        assert_eq!(status, StatusCode::OK, "{label}: {mine}");
        let ses0 = mine["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "ses_0")
            .unwrap_or_else(|| panic!("{label}: missing ses_0 in {mine}"));
        assert_eq!(ses0["deviceId"], "dev_1", "{label}: {ses0}");
        assert_eq!(ses0["agentName"], "claude-code", "{label}: {ses0}");
        assert_eq!(ses0["totalActions"].as_u64(), Some(8), "{label}: {ses0}");
        assert_eq!(ses0["blockedCount"].as_u64(), Some(4), "{label}: {ses0}");
        assert_eq!(
            ses0.get("stepUpCount").and_then(Value::as_u64).unwrap_or(0),
            0,
            "{label}: {ses0}"
        );
        assert!(
            !mine.to_string().contains("prn_other") && !mine.to_string().contains("dev_other"),
            "{label}: {mine}"
        );

        let (status, theirs) = post_as(&other, OTHER_ORG, &path, &req).await;
        assert_eq!(status, StatusCode::OK, "{label}: {theirs}");
        let list = theirs["sessions"].as_array().unwrap();
        assert_eq!(list.len(), 1, "{label}: {theirs}");
        let ses0 = &list[0];
        assert_eq!(ses0["id"], "ses_0", "{label}: {ses0}");
        assert_eq!(ses0["deviceId"], "dev_other", "{label}: {ses0}");
        assert_eq!(ses0["agentName"], "codex", "{label}: {ses0}");
        assert_eq!(ses0["totalActions"].as_u64(), Some(1), "{label}: {ses0}");
        assert_eq!(ses0["stepUpCount"].as_u64(), Some(1), "{label}: {ses0}");
        assert_eq!(ses0["userDisplay"], "prn_other", "{label}: {ses0}");
        assert!(
            !theirs.to_string().contains("usr_"),
            "{label}: pseudonymous ListSessions leaked usr_ id: {theirs}"
        );
    }

    let get_session = format!("{SESSIONS}GetSession");
    let (status, mine) = post_as(&app, ALICE, &get_session, &json!({ "id": "ses_0" })).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(mine["session"]["totalActions"].as_u64(), Some(8), "{mine}");
    assert_eq!(mine["receipts"].as_array().map(Vec::len), Some(8), "{mine}");
    assert!(
        !mine.to_string().contains("dev_other")
            && !mine.to_string().contains("prn_other")
            && !mine.to_string().contains("usr_"),
        "{mine}"
    );

    let (status, theirs) =
        post_as(&other, OTHER_ORG, &get_session, &json!({ "id": "ses_0" })).await;
    assert_eq!(status, StatusCode::OK, "{theirs}");
    assert!(
        !theirs.to_string().contains("usr_"),
        "pseudonymous GetSession leaked usr_ id: {theirs}"
    );
    assert_eq!(
        theirs["session"]["totalActions"].as_u64(),
        Some(1),
        "{theirs}"
    );
    assert_eq!(
        theirs["receipts"].as_array().map(Vec::len),
        Some(1),
        "{theirs}"
    );
    assert!(
        !theirs.to_string().contains("dev_1") && !theirs.to_string().contains("att_000"),
        "{theirs}"
    );
}

#[tokio::test]
async fn saved_views_are_listed_a_page_at_a_time() {
    let (_, app) = app().await;
    for name in ["A", "B", "C"] {
        create_view(&app, ALICE, name, "organisation").await;
    }
    let list = |req: Value| {
        let app = app.clone();
        async move { post_as(&app, BOB, &format!("{VIEWS}ListSavedViews"), &req).await }
    };
    let (status, first) = list(json!({ "page_size": 2 })).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["views"].as_array().map(Vec::len), Some(2), "{first}");
    let token = first["pageInfo"]["nextPageToken"].as_str().unwrap();
    assert!(!token.is_empty(), "{first}");

    let (status, rest) = list(json!({ "page_size": 2, "page_token": token })).await;
    assert_eq!(status, StatusCode::OK, "{rest}");
    assert_eq!(rest["views"][0]["name"], "C", "{rest}");
    assert_eq!(rest["pageInfo"]["nextPageToken"].as_str().unwrap_or(""), "");

    let (status, body) =
        list(json!({ "page_size": 2, "page_token": token, "route_id": "other" })).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a token stays with its route: {body}"
    );
}

#[tokio::test]
async fn another_organisation_cannot_list_change_or_delete_a_shared_view() {
    let (_, app) = app().await;
    let (_other_state, other) = other_app().await;
    let shared = create_view(&app, ALICE, "Alice shared", "organisation").await;
    assert!(view_names(&other, OTHER_ORG).await.is_empty());
    for (method, req) in [
        (
            "UpdateSavedView",
            json!({ "view": {
                "id": shared,
                "name": "Taken",
                "route_id": "activity",
                "visibility": "organisation",
            } }),
        ),
        ("DeleteSavedView", json!({ "id": shared })),
    ] {
        let (status, body) = post_as(&app, OTHER_ORG, &format!("{VIEWS}{method}"), &req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}: {body}");
        let (status, body) = post_as(&other, OTHER_ORG, &format!("{VIEWS}{method}"), &req).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{method}: a view of another organisation reads as missing: {body}"
        );
    }
    assert_eq!(view_names(&app, BOB).await, vec!["Alice shared".to_owned()]);
}

#[tokio::test]
async fn pseudonymous_organisations_clear_other_saved_view_owners() {
    let (state, app) = app().await;
    create_view(&app, ALICE, "Alice shared", "organisation").await;
    create_view(&app, BOB, "Bob own", "private").await;

    let (status, named_etag, named_body) = get_views_as(&app, BOB, None).await;
    assert_eq!(status, StatusCode::OK, "{named_body}");
    assert!(named_body.contains("acc_alice"), "{named_body}");
    let named_etag = named_etag.unwrap();

    state.inner.write().await.privacy.identity_mode = IdentityMode::Pseudonymous;

    let (status, _, body) = get_views_as(&app, BOB, Some(&named_etag)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "privacy mode change ends cached list: {body}"
    );
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let views = parsed["views"].as_array().unwrap();
    let alice_view = views.iter().find(|v| v["name"] == "Alice shared").unwrap();
    assert_eq!(
        alice_view
            .get("owner")
            .and_then(Value::as_str)
            .unwrap_or(""),
        "",
        "{alice_view}"
    );
    let bob_view = views.iter().find(|v| v["name"] == "Bob own").unwrap();
    assert_eq!(bob_view["owner"], "acc_bob", "{bob_view}");
    assert!(
        !body.contains("acc_alice"),
        "other saved view owners stay hidden: {body}"
    );
}

async fn get_views(app: &Router, etag: Option<&str>) -> (StatusCode, Option<String>, String) {
    get_views_as(app, ALICE, etag).await
}

async fn get_views_as(
    app: &Router,
    token: &str,
    etag: Option<&str>,
) -> (StatusCode, Option<String>, String) {
    let mut req = Request::get(format!("{VIEWS}ListSavedViews?encoding=json"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(etag) = etag {
        req = req.header(header::IF_NONE_MATCH, etag);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let etag = resp
        .headers()
        .get(header::ETAG)
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, etag, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn a_saved_view_change_ends_the_cached_list() {
    let (_, app) = app().await;
    let id = create_view(&app, ALICE, "Soon gone", "private").await;
    let (status, etag, body) = get_views(&app, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Soon gone"), "{body}");
    let etag = etag.unwrap();
    let (status, _, _) = get_views(&app, Some(&etag)).await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);

    let (status, body) = post_as(
        &app,
        ALICE,
        &format!("{VIEWS}DeleteSavedView"),
        &json!({ "id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) = get_views(&app, Some(&etag)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a deleted view is not served from cache"
    );
    assert!(!body.contains("Soon gone"), "{body}");
}

fn far_receipt(i: usize, at: Timestamp) -> DecisionReceipt {
    DecisionReceipt {
        receipt_id: format!("rcp_far_{i:04}"),
        attempt_id: format!("far_{i:04}"),
        session_id: "ses_far".into(),
        device_id: "dev_far".into(),
        agent_name: "claude-code".into(),
        action_class: ActionClass::FileRead,
        control_point: ControlPoint::Hook,
        target: "/tmp/x".into(),
        verdict: Verdict::Allow,
        would_be: None,
        rule_id: None,
        pack_id: None,
        mode_applied: None,
        grant_id: None,
        reason: String::new(),
        next_step: String::new(),
        receipt_digest: String::new(),
        decided_at: at,
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: None,
        root_session_id: None,
    }
}

async fn default_revision(state: &AppState) -> u64 {
    use grdr_model::activity::ActivitySource as _;
    let tenant = grdr_ports::SingleCtx::new(grdr_ports::OrgId::new(DEFAULT_TENANT).unwrap());
    state.org_activity(&tenant).await.source.revision()
}

#[tokio::test]
async fn one_organisations_dropped_receipts_leave_others_coverage_alone() {
    let (state, app) = app().await;
    let (other_state, other) = other_app().await;
    let before = default_revision(&state).await;
    for target in [&state, &other_state] {
        let mut data = target.inner.write().await;
        data.respond
            .device_orgs
            .insert("dev_far".into(), "org_other".into());
        let now = Timestamp::now();
        let far_future: Timestamp = "2099-01-01T00:00:00Z".parse().unwrap();
        data.receipts.insert(0, far_receipt(0, far_future));
        let room = MAX_RETAINED_EVENTS.saturating_sub(data.receipts.len());
        for i in 1..=room.saturating_add(1) {
            let attempt = ActionAttempt {
                id: format!("far_{i:04}"),
                session_id: "ses_far".into(),
                device_id: "dev_far".into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::FileRead,
                control_point: ControlPoint::Hook,
                target: "/tmp/x".into(),
                timestamp: now,
                ..Default::default()
            };
            crate::store::record_attempt_and_receipt(
                &mut data,
                attempt,
                far_receipt(i, now),
                now,
                "org_other",
                "acc_carol",
            );
        }
        assert!(
            !data.receipts.iter().any(|r| r.decided_at == far_future),
            "the far-future receipt was dropped"
        );
        assert!(data.retained.by_org["org_other"].dropped_through <= Some(Timestamp::now()));
        assert_eq!(data.retained.unassigned.dropped_receipts, 0);
    }
    assert_eq!(
        default_revision(&state).await,
        before,
        "another organisation's ingest does not move this revision"
    );

    let aggregate = json!({ "lens": window(), "group_by": ["verdict"] });
    let path = format!("{ACTIVITY}AggregateEvents");
    let (status, mine) = post_as(&app, ALICE, &path, &aggregate).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert!(
        mine["coverage"]["gaps"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{mine}"
    );
    let (status, theirs) = post_as(&other, OTHER_ORG, &path, &aggregate).await;
    assert_eq!(status, StatusCode::OK, "{theirs}");
    let end: Timestamp = theirs["coverage"]["gaps"][0]["endTime"]
        .as_str()
        .unwrap_or_else(|| panic!("{theirs}"))
        .parse()
        .unwrap();
    assert!(
        end <= Timestamp::now(),
        "a device clock cannot push the gap past now: {theirs}"
    );
}

#[tokio::test]
async fn audit_exports_and_rest_never_leak_other_organisations_or_admit_foreign_tenants() {
    let (state, app) = app().await;
    let now = Timestamp::now();
    {
        let mut data = state.inner.write().await;
        data.respond
            .device_orgs
            .insert("dev_other".into(), "org_other".into());
        data.attempts.push(ActionAttempt {
            id: "att_other_export".into(),
            session_id: "ses_other_export".into(),
            device_id: "dev_other".into(),
            device_name: "other-ws".into(),
            agent_name: "codex".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/tmp/other_export_secret".into(),
            summary: "other org export".into(),
            timestamp: now,
            user_id: Some("usr_other_export".into()),
            ..Default::default()
        });
        data.receipts.push(DecisionReceipt {
            receipt_id: "rcp_other_export".into(),
            attempt_id: "att_other_export".into(),
            session_id: "ses_other_export".into(),
            device_id: "dev_other".into(),
            agent_name: "codex".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/tmp/other_export_secret".into(),
            verdict: Verdict::Deny,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "other org secret reason".into(),
            next_step: String::new(),
            receipt_digest: String::new(),
            decided_at: now,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        });
    }

    let (_other_state, other) = other_app().await;
    let (status, _) = post_as(
        &other,
        OTHER_ORG,
        &format!("{ACTIVITY}SearchEvents"),
        &json!({ "lens": window() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let _ = create_view(&other, OTHER_ORG, "Other Org Private View", "organisation").await;

    let (status, _) = post_as(
        &app,
        OTHER_ORG,
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        &json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get_as(&app, OTHER_ORG, "/v1/audit-events").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, jsonl) = post_as(
        &app,
        ADMIN,
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        &json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{jsonl}");
    let payload = jsonl["payload"].as_str().unwrap_or("");
    assert!(!payload.contains("org_other"), "{payload}");
    assert!(!payload.contains("acc_carol"), "{payload}");
    assert!(!payload.contains("other_export_secret"), "{payload}");

    let (status, ocsf) = post_as(
        &app,
        ADMIN,
        "/grdr.api.overview.v1alpha1.OverviewService/ExportOcsf",
        &json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ocsf}");
    let ocsf_payload = ocsf["payload"].as_str().unwrap_or("");
    assert!(
        !ocsf_payload.contains("other_export_secret"),
        "{ocsf_payload}"
    );

    let (status, rest_audit) = get_as(&app, ADMIN, "/v1/audit-events").await;
    assert_eq!(status, StatusCode::OK, "{rest_audit}");
    assert!(
        !rest_audit.to_string().contains("org_other"),
        "{rest_audit}"
    );
    assert!(
        !rest_audit.to_string().contains("acc_carol"),
        "{rest_audit}"
    );
}

#[tokio::test]
async fn rest_sessions_and_connect_sample_query_scope_to_organisation_and_log_access() {
    let (state, app) = app().await;
    let (other_state, other) = other_app().await;
    let now = Timestamp::now();
    {
        let mut data = other_state.inner.write().await;
        data.respond
            .device_orgs
            .insert("dev_other".into(), "org_other".into());
        data.user_directory.push(
            serde_json::from_value(json!({
                "id": "usr_other_iso",
                "display_name": "Carol Isolation",
                "email": "carol@other.example",
                "department": "Sec",
                "idp_source": "okta",
                "pseudonym_id": "prn_other_iso"
            }))
            .unwrap(),
        );
        let attempt = ActionAttempt {
            id: "att_other_only".into(),
            session_id: "ses_other_only".into(),
            device_id: "dev_other".into(),
            device_name: "other-ws".into(),
            agent_name: "codex".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/tmp/other_iso".into(),
            summary: "other iso attempt".into(),
            timestamp: now,
            user_id: Some("usr_other_iso".into()),
            ..Default::default()
        };
        let receipt = DecisionReceipt {
            receipt_id: "rcp_other_only".into(),
            attempt_id: "att_other_only".into(),
            session_id: "ses_other_only".into(),
            device_id: "dev_other".into(),
            agent_name: "codex".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/tmp/other_iso".into(),
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: String::new(),
            next_step: String::new(),
            receipt_digest: String::new(),
            decided_at: now,
            key_id: None,
            signature: None,
            signature_verified: None,
            claimed_session_id: None,
            root_session_id: None,
        };
        crate::store::record_attempt_and_receipt(
            &mut data,
            attempt,
            receipt,
            now,
            "org_other",
            "acc_carol",
        );
        let mut default_data = state.inner.write().await;
        default_data
            .respond
            .device_orgs
            .insert("dev_other".into(), "org_other".into());
        default_data
            .respond
            .session_orgs
            .insert("ses_other_only".into(), "org_other".into());
        default_data.attempts.push(ActionAttempt {
            id: "att_other_only".into(),
            session_id: "ses_other_only".into(),
            device_id: "dev_other".into(),
            device_name: "other-ws".into(),
            agent_name: "codex".into(),
            action_class: ActionClass::FileRead,
            control_point: ControlPoint::Hook,
            target: "/tmp/other_iso".into(),
            summary: "other iso attempt".into(),
            timestamp: now,
            user_id: Some("usr_other_iso".into()),
            ..Default::default()
        });
    }

    let (status, _) = get_as(&app, OTHER_ORG, "/v1/sessions").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, other_list) = get_as(&other, OTHER_ORG, "/v1/sessions").await;
    assert_eq!(status, StatusCode::OK, "{other_list}");
    assert!(
        other_list.to_string().contains("ses_other_only")
            && !other_list.to_string().contains("ses_0")
            && !other_list.to_string().contains("dev_1"),
        "{other_list}"
    );
    let (status, _) = get_as(&other, OTHER_ORG, "/v1/sessions/ses_other_only").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = get_as(&other, OTHER_ORG, "/v1/sessions/ses_0").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        !other_state
            .access_records("org_other")
            .unwrap()
            .iter()
            .any(|r| r.method == "SessionService/GetSession" && r.target == "ses_0"),
        "refused cross-org REST GetSession must not log audit.access"
    );
    let (status, _) = get_as(&app, BAD_ORG, "/v1/sessions").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, rest_list) = get_as(&app, ALICE, "/v1/sessions").await;
    assert_eq!(status, StatusCode::OK, "{rest_list}");
    assert!(
        !rest_list.to_string().contains("ses_other_only")
            && !rest_list.to_string().contains("dev_other"),
        "{rest_list}"
    );
    let get_access_before = state
        .access_records(DEFAULT_TENANT)
        .unwrap()
        .into_iter()
        .filter(|r| r.method == "SessionService/GetSession")
        .count();
    let (status, _) = get_as(&app, ALICE, "/v1/sessions/ses_other_only").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let get_access_after = state
        .access_records(DEFAULT_TENANT)
        .unwrap()
        .into_iter()
        .filter(|r| r.method == "SessionService/GetSession")
        .count();
    assert_eq!(
        get_access_after, get_access_before,
        "missing/non-owned REST session must not log GetSession audit.access"
    );
    let (status, rest_detail) = get_as(&app, ALICE, "/v1/sessions/ses_0").await;
    assert_eq!(status, StatusCode::OK, "{rest_detail}");

    let sample_path = format!("{SESSIONS}SampleQuery");
    for entity in ["sessions", "users"] {
        let (status, mine) = post_as(
            &app,
            ALICE,
            &sample_path,
            &json!({ "entity": entity, "limit": 20 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{entity}: {mine}");
        assert!(
            !mine.to_string().contains("ses_other_only")
                && !mine.to_string().contains("usr_other_iso")
                && !mine.to_string().contains("dev_other"),
            "{entity} leaked foreign tenant: {mine}"
        );

        let (status, theirs) = post_as(
            &other,
            OTHER_ORG,
            &sample_path,
            &json!({ "entity": entity, "limit": 20 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{entity}: {theirs}");
        assert!(
            !theirs.to_string().contains("ses_0") && !theirs.to_string().contains("dev_1"),
            "{entity} leaked default tenant: {theirs}"
        );
    }

    let alice_records = state.access_records(DEFAULT_TENANT).unwrap();
    let other_records = other_state.access_records("org_other").unwrap();
    assert!(
        alice_records
            .iter()
            .any(|r| r.method == "SessionService/ListSessions" && r.principal == "acc_alice")
    );
    assert!(
        alice_records
            .iter()
            .any(|r| r.method == "SessionService/GetSession" && r.principal == "acc_alice")
    );
    assert!(
        alice_records
            .iter()
            .any(|r| r.method == "SessionService/SampleQuery" && r.principal == "acc_alice")
    );
    assert!(
        other_records
            .iter()
            .any(|r| r.method == "SessionService/SampleQuery" && r.principal == "acc_carol")
    );
    let data = state.inner.read().await;
    let other_data = other_state.inner.read().await;
    let alice_audit = state.audit_snapshot_for(&data, DEFAULT_TENANT).unwrap();
    let other_audit = other_state
        .audit_snapshot_for(&other_data, "org_other")
        .unwrap();
    assert!(
        alice_audit
            .iter()
            .any(|e| e.target == "SampleQuery" && e.actor == "acc_alice")
    );
    assert!(
        other_audit
            .iter()
            .any(|e| e.target == "SampleQuery" && e.actor == "acc_carol")
    );
}

#[tokio::test]
async fn pseudonymous_mode_omits_user_ids_and_rejects_user_id_filters_on_sessions_and_rest() {
    let (state, app) = app().await;
    {
        let mut data = state.inner.write().await;
        data.privacy.identity_mode = IdentityMode::Pseudonymous;
        data.user_directory.push(
            serde_json::from_value(json!({
                "id": "usr_alice_pseudo",
                "display_name": "Alice Pseudo",
                "email": "alice@pseudo.example",
                "department": "Eng",
                "idp_source": "okta",
                "pseudonym_id": "prn_alice_pseudo"
            }))
            .unwrap(),
        );
        for a in &mut data.attempts {
            a.user_id = Some("usr_alice_pseudo".into());
            a.user_display = Some("Alice Pseudo".into());
        }
    }

    let (status, list_resp) =
        post_as(&app, ALICE, &format!("{SESSIONS}ListSessions"), &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{list_resp}");
    assert!(!list_resp.to_string().contains("usr_"), "{list_resp}");

    let (status, det_resp) = post_as(
        &app,
        ALICE,
        &format!("{SESSIONS}GetSession"),
        &json!({ "id": "ses_0" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{det_resp}");
    assert!(!det_resp.to_string().contains("usr_"), "{det_resp}");
    assert!(
        det_resp.get("user").is_none_or(Value::is_null),
        "{det_resp}"
    );

    let (status, rest_list) = get_as(&app, ALICE, "/v1/sessions").await;
    assert_eq!(status, StatusCode::OK, "{rest_list}");
    assert!(!rest_list.to_string().contains("usr_"), "{rest_list}");

    let (status, rest_det) = get_as(&app, ALICE, "/v1/sessions/ses_0").await;
    assert_eq!(status, StatusCode::OK, "{rest_det}");
    assert!(!rest_det.to_string().contains("usr_"), "{rest_det}");
    assert!(
        rest_det.get("user").is_none_or(Value::is_null),
        "{rest_det}"
    );

    for entity in ["sessions", "users"] {
        let (status, sample_resp) = post_as(
            &app,
            ALICE,
            &format!("{SESSIONS}SampleQuery"),
            &json!({ "entity": entity, "limit": 20 }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{entity}: {sample_resp}");
        assert!(
            !sample_resp.to_string().contains("usr_"),
            "{entity} leaked usr_ in Pseudonymous mode: {sample_resp}"
        );
    }

    for filter in [
        "user_id = usr_alice_pseudo",
        "(agent_name = claude-code AND user_id = usr_alice_pseudo)",
    ] {
        let (status, err) = post_as(
            &app,
            ALICE,
            &format!("{SESSIONS}ListSessions"),
            &json!({ "filter": filter }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{filter}: {err}");
        assert_eq!(grdr_code(&err), "GRDR-ACTIVITY-0003", "{err}");

        let encoded: String = filter
            .bytes()
            .map(|b| match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect();
        let (status, rest_err) =
            get_as(&app, ALICE, &format!("/v1/sessions?filter={encoded}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{filter}: {rest_err}");
        assert_eq!(grdr_code(&rest_err), "GRDR-ACTIVITY-0003", "{rest_err}");
    }
}

#[tokio::test]
async fn noisy_organisation_audit_burst_never_evicts_other_organisations_audit_log() {
    let dir = std::env::temp_dir().join(format!("grdr-multi-org-audit-{}", uuid::Uuid::now_v7()));
    let (state, app) = app_on(StorageBackend::Disk(dir.clone())).await;
    let search = format!("{ACTIVITY}SearchEvents");
    let req = json!({ "lens": window() });

    for _ in 0..3 {
        let (status, _) = post_as(&app, ALICE, &search, &req).await;
        assert_eq!(status, StatusCode::OK);
    }
    let _ = create_view(&app, ALICE, "Quiet View", "organisation").await;

    for i in 0..135 {
        state
            .audit_org_endpoint(
                "org_other",
                crate::store::AUDIT_ACCESS,
                "acc_carol",
                "SearchEvents",
                &format!("read {i}"),
            )
            .await
            .unwrap();
    }

    let in_memory_default: Vec<_> = state
        .inner
        .read()
        .await
        .audit
        .iter()
        .filter(|e| e.organisation.as_deref().unwrap_or(DEFAULT_TENANT) == DEFAULT_TENANT)
        .cloned()
        .collect();
    let persisted_default = {
        let data = state.inner.read().await;
        state.audit_snapshot_for(&data, DEFAULT_TENANT).unwrap()
    };
    let persisted_other = {
        let data = state.inner.read().await;
        state.audit_snapshot_for(&data, "org_other").unwrap()
    };
    for mine in [&in_memory_default, &persisted_default] {
        assert!(
            mine.iter()
                .filter(|e| e.kind == crate::store::AUDIT_ACCESS)
                .count()
                >= 3,
            "quiet org reads were evicted: {mine:?}"
        );
        assert!(
            mine.iter().any(|e| e.kind == "activity.saved_view"),
            "quiet org saved view entry was evicted: {mine:?}"
        );
    }
    assert_eq!(
        persisted_other
            .iter()
            .filter(|e| e.kind == crate::store::AUDIT_ACCESS)
            .count(),
        MAX_RETAINED_EVENTS / 4,
    );
    drop(app);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn schema_and_query_metadata_validate_caller_organisation() {
    let (_state, app) = app().await;
    for path in [
        format!("{ACTIVITY}GetActivitySchema"),
        format!("{SESSIONS}GetQuerySchema"),
        format!("{SESSIONS}GetQueryEntities"),
        format!("{SESSIONS}GetQueryUserIntent"),
        format!("{SESSIONS}SampleQuery"),
    ] {
        let body = if path.ends_with("SampleQuery") {
            json!({ "entity": "sessions", "limit": 5 })
        } else {
            json!({})
        };
        let (status, err) = post_as(&app, BAD_ORG, &path, &body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {err}");
        let (status, ok_body) = post_as(&app, ALICE, &path, &body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {ok_body}");
    }
    for path in [
        format!("{VIEWS}ListSavedViews"),
        format!("{VIEWS}CreateSavedView"),
        format!("{VIEWS}UpdateSavedView"),
        format!("{VIEWS}DeleteSavedView"),
    ] {
        let (status, err) = post_as(&app, BAD_ORG, &path, &json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {err}");
    }
}

fn test_inventory_device(
    tag: &str,
    os: &str,
    user_id: &str,
    user_display: &str,
) -> grdr_model::Device {
    use grdr_model::{
        ArtifactEntry, ArtifactKind, ArtifactScope, AssuranceLevel, AssuranceRecord,
        ControlStrength, Device, DiscoveredAgent, InstallProfile, McpServerEntry, OnFailure,
        TamperGrade, Visibility,
    };
    let now = Timestamp::now();
    let id = format!("dev_{tag}");
    let hostname = format!("{tag}-laptop");
    let agent_id = format!("ag_{tag}");
    let mcp_name = format!("mcp_{tag}");
    let artifact_id = format!("art_{tag}");
    Device {
        id: id.clone(),
        hostname: hostname.clone(),
        os: os.into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::Protected,
        daemon_version: "0.4.0".into(),
        online: true,
        hook_effective: true,
        user_id: Some(user_id.into()),
        user_display: Some(user_display.into()),
        agents: vec![DiscoveredAgent {
            id: agent_id.clone(),
            name: format!("Agent {agent_id}"),
            kind: "claude-code".into(),
            config_path: "~/.claude".into(),
            hook_installed: true,
            mcp_count: 1,
            assurance_level: AssuranceLevel::Al2Guided,
            assurance: AssuranceRecord {
                visibility: Visibility::Observed,
                control: ControlStrength::ScopedBoundary,
                on_failure: OnFailure::Open,
                tamper: TamperGrade::User,
            },
            sponsor: None,
            detected_at: now,
        }],
        mcp_servers: vec![McpServerEntry {
            name: mcp_name,
            transport: "stdio".into(),
            command: "npx server".into(),
            source_agent: format!("Agent {agent_id}"),
            source_agents: vec![format!("Agent {agent_id}")],
            config_path: "~/.mcp.json".into(),
            pinned: true,
        }],
        artifacts: vec![ArtifactEntry {
            id: artifact_id.clone(),
            name: format!("skill-{artifact_id}"),
            kind: ArtifactKind::Skill,
            kind_other: None,
            scope: ArtifactScope::Workspace,
            source_agent: format!("Agent {agent_id}"),
            source_agents: vec![format!("Agent {agent_id}")],
            path: format!("/tmp/{artifact_id}"),
            content_digest: "sha256:0123".into(),
            file_count: 1,
            total_bytes: 128,
            usage_count: 2,
            pinned: false,
            risk_signals: Vec::new(),
            device_id: id,
            device_name: hostname,
            user_id: Some(user_id.into()),
            detected_at: now,
        }],
        last_seen: now,
        public_key: None,
        last_refusal: None,
    }
}

async fn seed_inventory_fixture(state: &AppState) {
    let mut data = state.inner.write().await;
    data.user_directory.push(
        serde_json::from_value(json!({
            "id": "usr_default_dev",
            "display_name": "Alice Default",
            "email": "alice@default.example",
            "department": "Eng",
            "idp_source": "okta",
            "pseudonym_id": "prn_default_dev"
        }))
        .unwrap(),
    );
    data.user_directory.push(
        serde_json::from_value(json!({
            "id": "usr_other_dev",
            "display_name": "Carol Foreign",
            "email": "carol@other.example",
            "department": "Sec",
            "idp_source": "okta",
            "pseudonym_id": "prn_other_dev"
        }))
        .unwrap(),
    );
    data.devices.push(test_inventory_device(
        "default",
        "linux",
        "usr_default_dev",
        "Alice Default",
    ));
    data.devices.push(test_inventory_device(
        "unlisted",
        "macos",
        "usr_unlisted",
        "Unlisted Person",
    ));
    data.devices.push(test_inventory_device(
        "foreign",
        "linux",
        "usr_other_dev",
        "Carol Foreign",
    ));
    data.respond
        .device_orgs
        .insert("dev_default".into(), DEFAULT_TENANT.into());
    data.respond
        .device_orgs
        .insert("dev_unlisted".into(), DEFAULT_TENANT.into());
    data.respond
        .device_orgs
        .insert("dev_foreign".into(), "org_other".into());
    drop(data);
    for (dev_id, org_id) in [
        ("dev_default", state.org_id().as_str()),
        ("dev_unlisted", state.org_id().as_str()),
        ("dev_foreign", "org_other"),
    ] {
        let kp = grdr_crypto::SigningKeypair::generate().unwrap();
        state
            .seed_test_admitted_device(
                dev_id,
                org_id,
                grdr_model::TrustedKeyInfo::device_key(kp.key_id().to_owned(), kp.public_key_b64()),
            )
            .unwrap();
    }
}

#[tokio::test]
async fn inventory_connect_endpoints_and_store_helpers_scope_by_organisation() {
    let (state, app) = app().await;
    seed_inventory_fixture(&state).await;

    for (method, included, excluded) in [
        (
            "ListDevices",
            "dev_default",
            &["dev_foreign", "usr_other_dev", "Carol Foreign"][..],
        ),
        (
            "ListAgents",
            "ag_default",
            &["ag_foreign", "dev_foreign"][..],
        ),
        (
            "ListMcpServers",
            "mcp_default",
            &["mcp_foreign", "dev_foreign"][..],
        ),
        (
            "ListArtifacts",
            "art_default",
            &["art_foreign", "dev_foreign"][..],
        ),
    ] {
        let path = format!("{INVENTORY}{method}");
        let (status, mine) = post_as(&app, ADMIN, &path, &json!({})).await;
        assert_eq!(status, StatusCode::OK, "{method}: {mine}");
        let mine_text = mine.to_string();
        assert!(
            mine_text.contains(included),
            "{method} missing owned record: {mine}"
        );
        for forbidden_id in excluded {
            assert!(
                !mine_text.contains(forbidden_id),
                "{method} returned unexpected foreign record {forbidden_id}: {mine}"
            );
        }

        let (forbidden_status, _) = post_as(&app, OTHER_ORG, &path, &json!({})).await;
        assert_eq!(
            forbidden_status,
            StatusCode::FORBIDDEN,
            "{method} should enforce tenant console"
        );
    }

    state
        .inner
        .write()
        .await
        .devices
        .push(test_inventory_device(
            "unassigned",
            "linux",
            "usr_unassigned",
            "Unassigned",
        ));

    let other_devices = state.devices_in("org_other").await.unwrap();
    assert_eq!(other_devices.len(), 1);
    assert_eq!(other_devices[0].id, "dev_foreign");

    let other_agents = state.agent_rows_in("org_other").await.unwrap();
    assert_eq!(other_agents.len(), 1);
    assert_eq!(other_agents[0].device_id, "dev_foreign");
    assert_eq!(other_agents[0].agent.id, "ag_foreign");

    let other_mcps = state.mcp_rows_in("org_other").await.unwrap();
    assert_eq!(other_mcps.len(), 1);
    assert_eq!(other_mcps[0].device_id, "dev_foreign");
    assert_eq!(other_mcps[0].server.name, "mcp_foreign");

    let other_artifacts = state.artifacts_in("org_other").await.unwrap();
    assert_eq!(other_artifacts.len(), 1);
    assert_eq!(other_artifacts[0].id, "art_foreign");
}

#[tokio::test]
async fn inventory_connect_list_devices_and_artifacts_enforce_pseudonymous_mode() {
    let (state, app) = app().await;
    seed_inventory_fixture(&state).await;

    let list_devices = format!("{INVENTORY}ListDevices");
    let list_artifacts = format!("{INVENTORY}ListArtifacts");

    let (status, named_page) = post_as(&app, ADMIN, &list_devices, &json!({ "pageSize": 1 })).await;
    assert_eq!(status, StatusCode::OK, "{named_page}");
    assert!(
        named_page.to_string().contains("usr_default_dev")
            || named_page.to_string().contains("usr_unlisted")
    );
    let named_token = named_page["pageInfo"]["nextPageToken"]
        .as_str()
        .expect("named nextPageToken")
        .to_owned();
    let named_etag = named_page["revision"]["etag"]
        .as_str()
        .expect("named etag")
        .to_owned();

    let (status, filter_ok) = post_as(
        &app,
        ADMIN,
        &list_devices,
        &json!({ "filter": "user_id = \"usr_default_dev\"" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filter_ok}");

    let devices_rev_before = state
        .revisions
        .current(grdr_proto::common::CollectionKind::Devices);
    let artifacts_rev_before = state
        .revisions
        .current(grdr_proto::common::CollectionKind::Artifacts);
    let update_path = "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig";
    let update_body = json!({
        "identityMode": grdr_model::proto_conv::identity_mode_to_proto(IdentityMode::Pseudonymous),
        "userRiskScoring": false,
    })
    .to_string();
    let auth_header = format!("Bearer {ADMIN}");
    let update_src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_header),
        ("content-type", "application/json"),
        ("connect-protocol-version", "1"),
    ]);
    let update_confirm = crate::confirm::test_support::preview_confirm_headers(
        &app,
        axum::http::Method::POST,
        update_path,
        &update_src,
        update_body.as_bytes(),
    )
    .await;
    let mut update_builder = Request::post(update_path)
        .header(header::AUTHORIZATION, &auth_header)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    for (k, v) in update_confirm {
        update_builder = update_builder.header(k, v);
    }
    let update_req = update_builder.body(Body::from(update_body)).unwrap();
    let update_http = app.clone().oneshot(update_req).await.unwrap();
    let status = update_http.status();
    let update_bytes = axum::body::to_bytes(update_http.into_body(), usize::MAX)
        .await
        .unwrap();
    let update_resp: Value = serde_json::from_slice(&update_bytes).unwrap();
    assert_eq!(status, StatusCode::OK, "{update_resp}");
    assert!(
        state
            .revisions
            .current(grdr_proto::common::CollectionKind::Devices)
            > devices_rev_before
    );
    assert!(
        state
            .revisions
            .current(grdr_proto::common::CollectionKind::Artifacts)
            > artifacts_rev_before
    );

    let (status, pseudo_page) = post_as(&app, ADMIN, &list_devices, &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{pseudo_page}");
    let pseudo_etag = pseudo_page["revision"]["etag"]
        .as_str()
        .expect("pseudo etag");
    assert_ne!(pseudo_etag, named_etag);

    let pseudo_text = pseudo_page.to_string();
    assert!(
        !pseudo_text.contains("usr_default_dev")
            && !pseudo_text.contains("usr_unlisted")
            && !pseudo_text.contains("Alice Default")
            && !pseudo_text.contains("Unlisted Person"),
        "pseudonymous ListDevices exposed raw identity fields: {pseudo_page}"
    );
    let devices = pseudo_page["devices"].as_array().unwrap();
    let dev_default = devices.iter().find(|d| d["id"] == "dev_default").unwrap();
    assert_eq!(dev_default["userDisplay"], "prn_default_dev");
    assert!(
        dev_default.get("userId").is_none_or(Value::is_null),
        "{dev_default}"
    );
    assert!(
        dev_default["artifacts"][0]
            .get("userId")
            .is_none_or(Value::is_null),
        "{dev_default}"
    );
    let dev_unlisted = devices.iter().find(|d| d["id"] == "dev_unlisted").unwrap();
    assert_eq!(dev_unlisted["userDisplay"], "prn_masked");
    assert!(
        dev_unlisted.get("userId").is_none_or(Value::is_null),
        "{dev_unlisted}"
    );

    let (status, stale_cursor_err) = post_as(
        &app,
        ADMIN,
        &list_devices,
        &json!({ "pageSize": 1, "pageToken": named_token }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{stale_cursor_err}");

    for bad_filter in [
        "user_id = \"usr_default_dev\"",
        "os = \"linux\" AND user_id = \"usr_default_dev\"",
    ] {
        let (status, err) =
            post_as(&app, ADMIN, &list_devices, &json!({ "filter": bad_filter })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_filter}: {err}");
        assert_eq!(grdr_code(&err), "GRDR-ACTIVITY-0003", "{bad_filter}: {err}");
    }

    let (status, ok_filter) = post_as(
        &app,
        ADMIN,
        &list_devices,
        &json!({ "filter": "os = \"linux\"" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ok_filter}");
    assert_eq!(ok_filter["devices"].as_array().unwrap().len(), 1);

    let (status, art_ok) = post_as(&app, ADMIN, &list_artifacts, &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{art_ok}");
    assert!(
        !art_ok.to_string().contains("usr_default_dev")
            && !art_ok.to_string().contains("usr_unlisted"),
        "pseudonymous ListArtifacts exposed userId: {art_ok}"
    );
    let (status, art_err) = post_as(
        &app,
        ADMIN,
        &list_artifacts,
        &json!({ "filter": "user_id = \"usr_default_dev\"" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{art_err}");
    assert_eq!(grdr_code(&art_err), "GRDR-ACTIVITY-0003", "{art_err}");
}
