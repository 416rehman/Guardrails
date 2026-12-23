// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A host product reads traces with a service account that holds the `trace-reader` role.

use std::collections::BTreeMap;

use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};

use super::tests::{ACTIVITY, VIEWS, grdr_code, post_as, seed};
use crate::access::service_accounts::{self, AccountDraft};
use crate::auth::{
    AuthContext, AuthPlane, ConfirmAssertion, DEFAULT_TENANT, PrincipalIdentity, PrincipalKind,
    ServerSecurityConfig,
};
use crate::routes;
use crate::store::{AppState, StorageBackend};

const SESSIONS: &str = "/grdr.api.activity.v1alpha1.SessionService/";
const SERVICE_ACCOUNTS: &str = "/grdr.api.tenancy.v1alpha1.ServiceAccountService/";
const OTHER_ORG_HOST: &str = "other-org-host-token";
const WINDOW: &str = r#"{ "window": { "relativeWindow": { "seconds": 3600 } } }"#;

fn owner() -> AuthContext {
    AuthContext {
        principal_id: "acc_owner".into(),
        tenant_id: DEFAULT_TENANT.into(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: vec!["owner".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    }
}

fn security() -> ServerSecurityConfig {
    ServerSecurityConfig {
        principal_tokens: BTreeMap::from([(
            OTHER_ORG_HOST.into(),
            PrincipalIdentity {
                principal_id: "acc_other_host".into(),
                tenant_id: "org_other".into(),
                plane: AuthPlane::Console,
                kind: PrincipalKind::ServiceAccount,
                roles: vec!["trace-reader".into()],
                assurance: ConfirmAssertion::None,
            },
        )]),
        ..ServerSecurityConfig::default()
    }
}

async fn host_app() -> (AppState, Router, String, String) {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    seed(&state).await;
    state
        .inner
        .write()
        .await
        .respond
        .session_orgs
        .insert("ses_2".into(), "org_other".into());
    let issued = service_accounts::create(
        &state,
        &owner(),
        AccountDraft {
            name: "host product".into(),
            roles: vec!["trace-reader".into()],
            ttl_days: 0,
        },
    )
    .await
    .unwrap();
    let id = issued.account.value.id.clone();
    let token = issued.token.to_string();
    let app = routes::build_router_with_security(state.clone(), None, security());
    (state, app, id, token)
}

fn session_ids(body: &Value) -> Vec<String> {
    body["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn a_host_credential_pages_the_sessions_of_its_own_organisation_only() {
    let (_, app, _, token) = host_app().await;
    let list = format!("{SESSIONS}ListSessions");

    let (status, first) = post_as(&app, &token, &list, &json!({ "page_size": 1 })).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let next = first["pageInfo"]["nextPageToken"]
        .as_str()
        .unwrap_or_default();
    assert!(
        !next.is_empty(),
        "a page of one leaves a next page: {first}"
    );
    let (status, second) = post_as(
        &app,
        &token,
        &list,
        &json!({ "page_size": 5, "page_token": next }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");

    let seen: Vec<String> = session_ids(&first)
        .into_iter()
        .chain(session_ids(&second))
        .collect();
    assert!(seen.contains(&"ses_0".to_owned()) && seen.contains(&"ses_1".to_owned()));
    assert!(!seen.contains(&"ses_2".to_owned()), "{seen:?}");

    let (_, theirs) = post_as(&app, OTHER_ORG_HOST, &list, &json!({ "page_size": 5 })).await;
    assert_eq!(session_ids(&theirs), vec!["ses_2".to_owned()], "{theirs}");

    let events = format!("{ACTIVITY}ListSessionEvents");
    let (status, page) = post_as(
        &app,
        &token,
        &events,
        &json!({ "id": "ses_0", "page_size": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["events"].as_array().map(Vec::len), Some(2), "{page}");
    assert!(!page["after"].is_null(), "more events remain: {page}");
}

#[tokio::test]
async fn a_host_credential_reads_other_activity_shapes_but_never_another_organisations() {
    let (_, app, _, token) = host_app().await;
    for (method, req) in [
        (
            "SearchEvents",
            json!({ "lens": serde_json::from_str::<Value>(WINDOW).unwrap() }),
        ),
        (
            "AggregateEvents",
            json!({ "lens": serde_json::from_str::<Value>(WINDOW).unwrap(), "auto_buckets": 6 }),
        ),
        ("GetSessionSummary", json!({ "id": "ses_0" })),
    ] {
        let (status, body) = post_as(&app, &token, &format!("{ACTIVITY}{method}"), &req).await;
        assert_eq!(status, StatusCode::OK, "{method}: {body}");
        assert!(!body.to_string().contains("ses_2"), "{method}: {body}");
    }
    let (status, body) = post_as(
        &app,
        &token,
        &format!("{ACTIVITY}GetSessionSummary"),
        &json!({ "id": "ses_2" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test]
async fn a_host_credential_cannot_write_anything() {
    let (_, app, _, token) = host_app().await;
    let (status, body) = post_as(
        &app,
        &token,
        &format!("{VIEWS}CreateSavedView"),
        &json!({ "view": { "name": "mine", "route_id": "activity", "search": "", "visibility": "private" } }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = post_as(
        &app,
        &token,
        &format!("{SERVICE_ACCOUNTS}CreateServiceAccount"),
        &json!({ "name": "escalation", "roles": ["owner"] }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn a_host_credential_cannot_read_content_without_a_grant() {
    let (_, app, _, token) = host_app().await;
    let (status, body) = post_as(
        &app,
        &token,
        &format!("{ACTIVITY}GetEvent"),
        &json!({ "id": "att_000", "include_content": true }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(grdr_code(&body), "GRDR-ACTIVITY-0010");
}

#[tokio::test]
async fn every_sensitive_read_names_the_credential_that_made_it() {
    let (state, app, account_id, token) = host_app().await;
    let (status, body) = post_as(
        &app,
        &token,
        &format!("{ACTIVITY}ListSessionEvents"),
        &json!({ "id": "ses_0", "page_size": 2 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let audit = state.inner.read().await.audit.clone();
    let mine: Vec<_> = audit
        .iter()
        .filter(|e| e.kind == "audit.access" && e.actor == account_id)
        .collect();
    assert_eq!(mine.len(), 1, "{audit:?}");
    assert!(mine[0].target.ends_with("ListSessionEvents"));
    assert_eq!(mine[0].org_id.as_deref(), Some(DEFAULT_TENANT));
}
