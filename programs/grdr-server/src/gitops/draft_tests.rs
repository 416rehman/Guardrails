// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::access::custom_roles::{self, RoleDraft};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind};
use crate::store::{AppState, StorageBackend};

use super::tests::{send_req, test_security};

const DRY_RUN_PATH: &str = "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateDryRun";

fn app() -> Router {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    crate::routes::build_console_router_with_security(state, None, test_security())
}

fn role_security() -> crate::auth::ServerSecurityConfig {
    let mut security = test_security();
    let default_org = crate::store::organisation_tests::FIXTURE_ID;
    for (tok, id, roles, assurance) in [
        (
            "default-admin",
            "default-alice",
            crate::access::builtin_roles_without_response(),
            ConfirmAssertion::StepUpVerified,
        ),
        (
            "owner-tok",
            "owner-u",
            vec!["owner".to_owned()],
            ConfirmAssertion::ConfirmedIntent,
        ),
        (
            "author-tok",
            "author-u",
            vec!["policy-author".to_owned()],
            ConfirmAssertion::ConfirmedIntent,
        ),
        (
            "approver-only-tok",
            "approver-u",
            vec!["policy-approver".to_owned()],
            ConfirmAssertion::ConfirmedIntent,
        ),
        (
            "gateway-tok",
            "gateway-u",
            vec!["gateway".to_owned()],
            ConfirmAssertion::ConfirmedIntent,
        ),
        (
            "policy-read-only-tok",
            "reader-u",
            vec!["policy-read-only".to_owned()],
            ConfirmAssertion::ConfirmedIntent,
        ),
    ] {
        security.principal_tokens.insert(
            tok.into(),
            PrincipalIdentity {
                principal_id: id.into(),
                tenant_id: default_org.into(),
                plane: AuthPlane::Console,
                kind: PrincipalKind::ServiceAccount,
                roles,
                assurance,
            },
        );
    }
    security
}

async fn propose_blocking_draft_marker_as(app: &Router, token: &str) -> String {
    let (status, created) = send_req(
        app,
        "POST",
        "/v1/policy-changes",
        token,
        Some("idem-draft-create"),
        Some(json!({
            "title": "Block draft marker",
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": "pack-essentials-slice0",
                "id": "custom.block_draft_marker",
                "title": "Block draft marker",
                "description": "Draft rule under test",
                "mode": "block",
                "matcher": {
                    "action_classes": ["exec"],
                    "target_prefixes": [],
                    "target_contains": ["draft-marker"],
                    "agents": []
                },
                "reason_template": "Blocked by the draft"
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    created["change"]["id"]
        .as_str()
        .expect("change id")
        .to_owned()
}

async fn propose_blocking_draft_marker(app: &Router) -> String {
    propose_blocking_draft_marker_as(app, "human-admin").await
}

async fn dry_run(app: &Router, policy_change_id: Option<&str>) -> (StatusCode, Value) {
    send_req(
        app,
        "POST",
        DRY_RUN_PATH,
        "human-admin",
        None,
        Some(json!({
            "agentName": "claude-code",
            "actionClass": "exec",
            "target": "echo draft-marker",
            "policyChangeId": policy_change_id,
        })),
    )
    .await
}

#[tokio::test]
async fn a_draft_dry_run_shows_the_drafts_verdict_while_live_policy_is_unchanged() {
    let app = app();
    let change_id = propose_blocking_draft_marker(&app).await;

    let (status, live) = dry_run(&app, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, draft) = dry_run(&app, Some(&change_id)).await;
    assert_eq!(status, StatusCode::OK);
    let (_, live_again) = dry_run(&app, None).await;

    assert_eq!(live["verdict"], "VERDICT_ALLOW");
    assert_eq!(draft["verdict"], "VERDICT_DENY");
    assert_eq!(draft["ruleId"], "custom.block_draft_marker");
    assert_eq!(live_again, live);
}

#[tokio::test]
async fn an_unknown_draft_is_not_found_instead_of_falling_back_to_live_policy() {
    let (status, _) = dry_run(&app(), Some("pc_missing")).await;

    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn another_organisations_draft_cannot_be_tested() {
    let app = app();
    let change_id = propose_blocking_draft_marker(&app).await;

    let (status, _) = send_req(
        &app,
        "POST",
        DRY_RUN_PATH,
        "org2-admin",
        None,
        Some(json!({
            "agentName": "claude-code",
            "actionClass": "exec",
            "target": "echo draft-marker",
            "policyChangeId": change_id,
        })),
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn evaluate_dry_run_refuses_get_requests() {
    let app = app();
    let (status, _) = send_req(&app, "GET", DRY_RUN_PATH, "human-admin", None, None).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn evaluate_dry_run_enforces_policy_read_roles_and_omits_grant_id_without_session_read() {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let default_org = crate::store::organisation_tests::FIXTURE_ID;
    let owner_ctx = AuthContext {
        principal_id: "owner-setup".into(),
        tenant_id: default_org.into(),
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
        10,
        RoleDraft {
            id: "policy-read-only".into(),
            name: "Policy Reader".into(),
            summary: "Reads policy only.".into(),
            permissions: vec!["policy.read".into()],
        },
    )
    .await
    .expect("create custom role");
    {
        let mut guard = state.inner.write().await;
        guard
            .respond
            .session_orgs
            .insert("sess-g".into(), default_org.into());
        guard
            .respond
            .device_orgs
            .insert("dev-g".into(), default_org.into());
        guard.grants.push(grdr_model::Grant {
            grant_id: "grn_secret_id".into(),
            rule_id: "essentials.credential-stores".into(),
            session_id: "sess-g".into(),
            device_id: "dev-g".into(),
            action_class: grdr_model::ActionClass::FileRead,
            target_pattern: "/home/ci/.ssh/id_rsa".into(),
            scope: grdr_model::GrantScope::Once,
            grade: grdr_model::ApprovalGrade::G1,
            granted_at: jiff::Timestamp::now(),
            expires_at: None,
            remaining_uses: Some(1),
            note: "approver:owner".into(),
            key_id: None,
            signature: None,
        });
    }
    let app = crate::routes::build_console_router_with_security(state, None, role_security());
    let change_id = propose_blocking_draft_marker_as(&app, "default-admin").await;

    for token in ["owner-tok", "author-tok", "approver-only-tok"] {
        let (status, _) = send_req(
            &app,
            "POST",
            DRY_RUN_PATH,
            token,
            None,
            Some(json!({
                "agentName": "claude-code",
                "actionClass": "exec",
                "target": "echo draft-marker",
                "policyChangeId": change_id,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "expected {token} to be allowed");
    }

    let (gateway_status, _) = send_req(
        &app,
        "POST",
        DRY_RUN_PATH,
        "gateway-tok",
        None,
        Some(json!({
            "agentName": "claude-code",
            "actionClass": "exec",
            "target": "echo hi",
        })),
    )
    .await;
    assert_eq!(gateway_status, StatusCode::FORBIDDEN);

    let grant_body = json!({
        "sessionId": "sess-g",
        "deviceId": "dev-g",
        "agentName": "claude-code",
        "actionClass": "file.read",
        "target": "/home/ci/.ssh/id_rsa",
    });
    let (owner_status, owner_res) = send_req(
        &app,
        "POST",
        DRY_RUN_PATH,
        "owner-tok",
        None,
        Some(grant_body.clone()),
    )
    .await;
    assert_eq!(owner_status, StatusCode::OK);
    assert_eq!(owner_res["verdict"], "VERDICT_ALLOW");
    assert_eq!(owner_res["grantId"], "grn_secret_id");

    let (ro_status, ro_res) = send_req(
        &app,
        "POST",
        DRY_RUN_PATH,
        "policy-read-only-tok",
        None,
        Some(grant_body),
    )
    .await;
    assert_eq!(ro_status, StatusCode::OK);
    assert_eq!(ro_res["verdict"], "VERDICT_ALLOW");
    assert!(
        ro_res.get("grantId").is_none_or(Value::is_null),
        "unexpected grantId: {ro_res}"
    );
}

#[tokio::test]
async fn guard_endpoint_rejects_missing_and_dry_run_session_ids() {
    let app = app();
    for payload in [
        json!({
            "agent_name": "claude-code",
            "action_class": "exec",
            "target": "echo hi",
        }),
        json!({
            "session_id": "dry_spoofed",
            "device_id": "dev-1",
            "agent_name": "claude-code",
            "action_class": "exec",
            "target": "echo hi",
        }),
    ] {
        let (status, _) = send_req(
            &app,
            "POST",
            "/v1/guard",
            "human-admin",
            None,
            Some(payload),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
}
