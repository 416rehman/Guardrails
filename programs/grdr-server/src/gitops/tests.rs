// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use grdr_crypto::{SigningKeypair, sha256_digest};
use grdr_model::SigningKeypairExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
use crate::routes;
use crate::store::{AppState, StorageBackend};

pub(super) fn test_security() -> ServerSecurityConfig {
    let mut tokens = BTreeMap::new();
    tokens.insert(
        "human-admin".into(),
        PrincipalIdentity {
            principal_id: "alice".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    tokens.insert(
        "human-reviewer".into(),
        PrincipalIdentity {
            principal_id: "carol".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    tokens.insert(
        "human-normal".into(),
        PrincipalIdentity {
            principal_id: "bob".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    tokens.insert(
        "org2-admin".into(),
        PrincipalIdentity {
            principal_id: "dave".into(),
            tenant_id: "org-2".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    tokens.insert(
        "agent-tok".into(),
        PrincipalIdentity {
            principal_id: "agent:triage".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::AgentSession,
            roles: vec!["policy-contributor".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    tokens.insert(
        "contributor-tok".into(),
        PrincipalIdentity {
            principal_id: "contrib-bob".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["policy-contributor".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    tokens.insert(
        "mixed-writer-responder".into(),
        PrincipalIdentity {
            principal_id: "mixed-eve".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["policy-author".into(), "responder".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    tokens.insert(
        "approver-tok".into(),
        PrincipalIdentity {
            principal_id: "grace".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["policy-approver".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    tokens.insert(
        "erin-contrib".into(),
        PrincipalIdentity {
            principal_id: "erin".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["policy-contributor".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    tokens.insert(
        "erin-approver".into(),
        PrincipalIdentity {
            principal_id: "erin".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["policy-approver".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    tokens.insert(
        "local-console-tok".into(),
        PrincipalIdentity {
            principal_id: "acc_local_console".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["auditor".into(), "policy-contributor".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    tokens.insert(
        "default-admin".into(),
        PrincipalIdentity {
            principal_id: "alice-default".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::Person,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    tokens.insert(
        "draft-writer-tok".into(),
        PrincipalIdentity {
            principal_id: "frank".into(),
            tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["custom-draft-writer".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    for (token, principal, assurance) in [
        ("op-alice", "op-alice", ConfirmAssertion::StepUpVerified),
        ("op-bob", "op-bob", ConfirmAssertion::StepUpVerified),
        ("op-carol", "op-carol", ConfirmAssertion::StepUpVerified),
        ("op-plain", "op-plain", ConfirmAssertion::ConfirmedIntent),
    ] {
        tokens.insert(
            token.into(),
            PrincipalIdentity {
                principal_id: principal.into(),
                tenant_id: "operator-realm".into(),
                plane: AuthPlane::Operator,
                kind: crate::auth::PrincipalKind::ServiceAccount,
                roles: vec!["gitops-operator".into()],
                assurance,
            },
        );
    }
    let step_up_public_keys = ["op-alice", "op-bob", "op-carol", "bob"]
        .iter()
        .map(|name| ((*name).to_owned(), operator_key(name).public_key_b64()))
        .collect();
    ServerSecurityConfig {
        step_up_public_keys,
        api_token: Some("console-fallback".into()),
        principal_tokens: tokens,
        ..Default::default()
    }
}

/// Each operator's approval key. The server only ever holds the public half.
pub(super) fn operator_key(name: &str) -> SigningKeypair {
    SigningKeypair::from_seed(sha256_digest(name.as_bytes()))
}

/// The key the policy repository's CI signs bundles with.
pub(super) fn ci_key() -> SigningKeypair {
    SigningKeypair::from_seed(sha256_digest(b"policy-repository-ci"))
}

pub(super) fn both_apps(state: AppState) -> (axum::Router, axum::Router) {
    let console = routes::build_console_router_with_security(state.clone(), None, test_security());
    let operator = routes::build_operator_router_with_security(state, None, test_security());
    (console, operator)
}

pub(super) fn git_binding_body() -> Value {
    json!({
        "source": "git",
        "repoUrl": "https://git.example/security-policy",
        "branch": "main",
        "path": "packs/",
        "commit": "c0ffee",
        "signers": [ci_key().public_info()],
    })
}

pub(super) async fn send_req(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: &str,
    idem: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    send_req_with(app, method, path, token, idem, body, &[]).await
}

pub(super) async fn send_req_with(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: &str,
    idem: Option<&str>,
    body: Option<Value>,
    extra_headers: &[(&str, String)],
) -> (StatusCode, Value) {
    let auth_header = format!("Bearer {token}");
    let bytes = match &body {
        Some(v) => serde_json::to_vec(v).unwrap(),
        None => Vec::new(),
    };
    let parsed_method = axum::http::Method::from_bytes(method.as_bytes()).unwrap();
    let has_explicit_confirm = extra_headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("x-grdr-confirm") || k.eq_ignore_ascii_case("x-grdr-confirm-nonce")
    });
    let confirm = if has_explicit_confirm || parsed_method == axum::http::Method::GET {
        Vec::new()
    } else {
        let src = crate::confirm::test_support::pair_headers(&[
            ("authorization", &auth_header),
            ("content-type", "application/json"),
        ]);
        crate::confirm::test_support::preview_confirm_headers(
            app,
            parsed_method,
            path,
            &src,
            &bytes,
        )
        .await
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, auth_header);
    for (k, v) in confirm {
        builder = builder.header(k, v);
    }
    for (name, value) in extra_headers {
        builder = builder.header(*name, value);
    }
    if let Some(k) = idem {
        builder = builder.header("idempotency-key", k);
    }
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let req = builder.body(Body::from(bytes)).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let out = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json_val: Value = serde_json::from_slice(&out).unwrap_or_else(|_| json!({}));
    (status, json_val)
}

#[tokio::test]
async fn policy_change_narrowing_autostarts_while_widening_and_agent_require_human_approval() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = routes::build_console_router_with_security(state.clone(), None, test_security());

    // 1. Human narrowing change (new Watch rule) checks, simulates via SQLite jobs, and auto-rolls out.
    let (st, created) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-pc-1"),
        Some(json!({
            "title": "Watch suspicious curl",
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": "pack-essentials-slice0",
                "id": "custom.watch_curl",
                "title": "Watch curl",
                "description": "Audit curl exec",
                "mode": "watch",
                "matcher": {
                    "action_classes": ["exec"],
                    "target_prefixes": [],
                    "target_contains": ["curl "],
                    "agents": []
                },
                "reason_template": "curl observed"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let chg_id = created["change"]["id"].as_str().unwrap().to_owned();

    let (st_chk, checked) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{chg_id}:check"),
        "human-admin",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(st_chk, StatusCode::OK);
    assert_eq!(checked["change"]["state"], "CHECKED");
    assert_eq!(checked["change"]["diff"]["isWidening"], false);

    let (st_sim, simulated) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{chg_id}:simulate"),
        "human-admin",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(st_sim, StatusCode::OK);
    assert!(simulated["change"]["simulationJobId"].as_str().is_some());
    assert!(simulated["change"]["replaySummary"].is_object());

    let job_id = simulated["change"]["simulationJobId"].as_str().unwrap();
    let (st_op, op) = send_req(
        &app,
        "GET",
        &format!("/v1/operations/{job_id}"),
        "human-admin",
        None,
        None,
    )
    .await;
    assert_eq!(st_op, StatusCode::OK);
    assert!(op["operation"]["id"].as_str().is_some());

    let (st_app, applied) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{chg_id}:apply"),
        "human-admin",
        Some("idem-pc-apply-1"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_app, StatusCode::OK);
    assert_eq!(applied["change"]["state"], "ROLLING_OUT");

    // 2. Widening change waits in AWAITING_APPROVAL and demands step-up confirmation to approve.
    let (st_w, w_created) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-pc-2"),
        Some(json!({
            "title": "Relax credential stores rule to Off",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "off"
            }]
        })),
    )
    .await;
    assert_eq!(st_w, StatusCode::OK);
    let widen_id = w_created["change"]["id"].as_str().unwrap().to_owned();

    let (st_wa, w_applied) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{widen_id}:apply"),
        "human-admin",
        Some("idem-pc-apply-2"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_wa, StatusCode::OK);
    assert_eq!(w_applied["change"]["state"], "AWAITING_APPROVAL");
    assert_eq!(w_applied["change"]["diff"]["isWidening"], true);

    // Non-step-up human approval fails; agent self-approval fails; proposer self-approval fails.
    let (st_agent_app, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{widen_id}:approve"),
        "agent-tok",
        Some("idem-pc-app-agent"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_agent_app, StatusCode::FORBIDDEN);

    let (st_self, self_err) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{widen_id}:approve"),
        "human-admin",
        Some("idem-pc-app-self"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_self, StatusCode::FORBIDDEN);
    assert_eq!(
        self_err["details"][0]["debug"]["reason"],
        "PROPOSER_SELF_APPROVAL_FORBIDDEN"
    );

    let (st_nostep, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{widen_id}:approve"),
        "human-normal",
        Some("idem-pc-app-nostep"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_nostep, StatusCode::FORBIDDEN);

    let (st_ok, approved) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{widen_id}:approve"),
        "human-reviewer",
        Some("idem-pc-app-ok"),
        Some(json!({ "note": "step-up approved" })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(approved["change"]["state"], "APPLIED");
    let data = state.inner.read().await;
    let entry = data
        .audit
        .iter()
        .find(|entry| entry.target == "essentials.credential-stores")
        .unwrap();
    let change = entry.policy_change.as_ref().unwrap();
    assert_eq!(entry.actor, "alice");
    assert_eq!(change.approver.as_deref(), Some("carol"));
    assert_eq!(change.change_id, widen_id);
    assert_ne!(change.before.as_ref().unwrap().mode, grdr_model::Mode::Off);
    assert_eq!(change.after.as_ref().unwrap().mode, grdr_model::Mode::Off);
    let pack = data
        .packs_for(state.org_id().as_str())
        .iter()
        .find(|pack| pack.id == change.pack_id)
        .unwrap();
    assert_eq!(
        change.revision_digest.as_deref(),
        Some(grdr_model::pack_revision_digest(pack).unwrap().as_str())
    );
}

#[tokio::test]
async fn apply_refuses_a_change_checked_against_packs_that_have_since_changed() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = routes::build_console_router_with_security(state, None, test_security());
    let watch_rule = |id: &str, target: &str| {
        json!({
            "title": id,
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": "pack-essentials-slice0",
                "id": id,
                "title": id,
                "description": "stale snapshot probe",
                "mode": "watch",
                "matcher": {
                    "action_classes": ["net.request"],
                    "target_prefixes": [],
                    "target_contains": [target],
                    "agents": []
                },
                "reason_template": "probe"
            }]
        })
    };

    let (_, first) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-stale-1"),
        Some(watch_rule("custom.first", "first.example")),
    )
    .await;
    let first_id = first["change"]["id"].as_str().unwrap().to_owned();
    let (_, second) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-stale-2"),
        Some(watch_rule("custom.second", "second.example")),
    )
    .await;
    let second_id = second["change"]["id"].as_str().unwrap().to_owned();

    for id in [&first_id, &second_id] {
        let (st, _) = send_req(
            &app,
            "POST",
            &format!("/v1/policy-changes/{id}:check"),
            "human-admin",
            None,
            Some(json!({})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    let (st_second, applied) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{second_id}:apply"),
        "human-admin",
        Some("idem-stale-apply-2"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_second, StatusCode::OK);
    assert_eq!(applied["change"]["state"], "ROLLING_OUT");

    // The first change was checked against the packs as they were before the second one landed.
    let (st_first, stale) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{first_id}:apply"),
        "human-admin",
        Some("idem-stale-apply-1"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_first, StatusCode::CONFLICT);
    assert_eq!(stale["details"][0]["debug"]["reason"], "ETAG_MISMATCH");
    let (_, reread) = send_req(
        &app,
        "GET",
        &format!("/v1/policy-changes/{first_id}"),
        "human-admin",
        None,
        None,
    )
    .await;
    assert_eq!(reread["change"]["state"], "DRAFT");
}

#[tokio::test]
async fn if_match_gates_policy_change_actions() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = routes::build_console_router_with_security(state, None, test_security());
    let (_, created) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-etag-create"),
        Some(json!({
            "title": "etag probe",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "watch"
            }]
        })),
    )
    .await;
    let id = created["change"]["id"].as_str().unwrap().to_owned();
    let request = |if_match: &str| {
        let app_ref = &app;
        let path = format!("/v1/policy-changes/{id}:cancel");
        let tag = if_match.to_owned();
        async move {
            let src = crate::confirm::test_support::pair_headers(&[
                ("authorization", "Bearer human-admin"),
                ("content-type", "application/json"),
            ]);
            let confirm = crate::confirm::test_support::preview_confirm_headers(
                app_ref,
                axum::http::Method::POST,
                &path,
                &src,
                b"{}",
            )
            .await;
            let mut b = Request::builder()
                .method("POST")
                .uri(&path)
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header("idempotency-key", format!("idem-etag-cancel-{tag}"))
                .header(header::IF_MATCH, &tag)
                .header(header::CONTENT_TYPE, "application/json");
            for (k, v) in confirm {
                b = b.header(k, v);
            }
            app_ref
                .clone()
                .oneshot(b.body(Body::from("{}")).unwrap())
                .await
                .unwrap()
        }
    };
    let stale = request("\"99\"").await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let current = request("\"1\"").await;
    assert_eq!(current.status(), StatusCode::OK);
    assert!(current.headers().get(header::ETAG).is_some());
}

#[tokio::test]
async fn gitops_cross_tenant_isolation_lock_on_apply_terminal_states_and_diff_hardening() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let body = git_binding_body();
    let (app, op_app) = both_apps(state);

    // The lock guards server-wide packs, so one binding locks every tenant.
    let (st_b, _) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some("idem-b-t1"),
        Some(body),
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);

    let (st_other, _) = send_req(&app, "GET", "/v1/gitops-binding", "org2-admin", None, None).await;
    assert_eq!(st_other, StatusCode::FORBIDDEN);
    let (st_b2, b2) = send_req(
        &app,
        "GET",
        "/v1/gitops-binding",
        "human-normal",
        None,
        None,
    )
    .await;
    assert_eq!(st_b2, StatusCode::OK);
    assert_eq!(b2["binding"]["source"], "git");
    for operator_field in [
        "lockedBy",
        "editAnywayApprovers",
        "signers",
        "repoUrl",
        "branch",
        "path",
        "commit",
    ] {
        assert!(
            b2["binding"].get(operator_field).is_none(),
            "console GET /v1/gitops-binding leaked operator field `{operator_field}`"
        );
    }
    let (st_op_bind, op_bind) = send_req(
        &op_app,
        "GET",
        "/v1/operator/gitops-binding",
        "op-alice",
        None,
        None,
    )
    .await;
    assert_eq!(st_op_bind, StatusCode::OK);
    assert_eq!(op_bind["binding"]["lockedBy"], "op-alice");
    assert_eq!(
        op_bind["binding"]["repoUrl"],
        "https://git.example/security-policy"
    );

    // Org-1 PolicyChange cannot bypass GITOPS_LOCKED via :apply, and org-2 cannot access it.
    let (_, c1) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-pc-lock"),
        Some(json!({
            "title": "Blocked apply under GitOps lock",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "block"
            }]
        })),
    )
    .await;
    let c1_id = c1["change"]["id"].as_str().unwrap();
    let _ = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{c1_id}:check"),
        "human-admin",
        None,
        Some(json!({})),
    )
    .await;
    let (st_apply_locked, err_locked) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{c1_id}:apply"),
        "human-admin",
        Some("idem-pc-apply-lock"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_apply_locked, StatusCode::PRECONDITION_FAILED);
    assert_eq!(err_locked["details"][0]["debug"]["reason"], "GITOPS_LOCKED");

    let (st_cross, _) = send_req(
        &app,
        "GET",
        &format!("/v1/policy-changes/{c1_id}"),
        "org2-admin",
        None,
        None,
    )
    .await;
    assert_eq!(st_cross, StatusCode::FORBIDDEN);

    // Nobody can drop the lock with a plain PUT; it takes the two-operator removal flow.
    let (st_unlock_fail, _) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some("idem-unlock-fail"),
        Some(json!({ "source": "none" })),
    )
    .await;
    assert_eq!(st_unlock_fail, StatusCode::PRECONDITION_FAILED);
    super::lock_tests::remove_lock(&op_app).await;

    // Promoted enforcement (Ask -> Block) awaits human step-up; Watch addition auto-starts rollout.
    let (st_app_ok, app_ok) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{c1_id}:apply"),
        "human-admin",
        Some("idem-pc-apply-unlocked"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_app_ok, StatusCode::OK);
    assert_eq!(app_ok["change"]["state"], "AWAITING_APPROVAL");
    let _ = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{c1_id}:cancel"),
        "human-admin",
        Some("idem-pc-cancel-ok"),
        Some(json!({})),
    )
    .await;

    let (_, c_watch) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-pc-watch"),
        Some(json!({
            "title": "Narrow Watch rule",
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": "pack-essentials-slice0",
                "id": "custom.watch_env",
                "title": "Watch env",
                "description": "Observe env reads",
                "mode": "watch",
                "matcher": {
                    "action_classes": ["file.read"],
                    "target_prefixes": [],
                    "target_contains": [".env.local"],
                    "agents": []
                },
                "reason_template": "env read observed"
            }]
        })),
    )
    .await;
    let cw_id = c_watch["change"]["id"].as_str().unwrap();
    let _ = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{cw_id}:check"),
        "human-admin",
        None,
        Some(json!({})),
    )
    .await;
    let (st_watch_app, watch_app) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{cw_id}:apply"),
        "human-admin",
        Some("idem-pc-watch-apply"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_watch_app, StatusCode::OK);
    assert_eq!(watch_app["change"]["state"], "ROLLING_OUT");
    // Create, check, apply a fresh change cleanly to APPLIED (via non-widening approval? Create Watch then approve, or org-2) and assert cancel fails on terminal Applied.
    let (_, c2) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-pc-term"),
        Some(json!({
            "title": "Widen then approve then cancel-deny",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "off"
            }]
        })),
    )
    .await;
    let c2_id = c2["change"]["id"].as_str().unwrap();
    let _ = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{c2_id}:apply"),
        "human-admin",
        Some("idem-pc-term-app"),
        Some(json!({})),
    )
    .await;
    let (st_rev, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{c2_id}:approve"),
        "human-reviewer",
        Some("idem-pc-term-rev"),
        Some(json!({ "note": "ok" })),
    )
    .await;
    assert_eq!(st_rev, StatusCode::OK);
    let (st_cancel_term, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{c2_id}:cancel"),
        "human-admin",
        Some("idem-pc-term-cancel"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_cancel_term, StatusCode::PRECONDITION_FAILED);

    // ReplacePackRules locked rule bypass, Effect::Permit/grdr.base smuggling, and min_grade weakening detected.
    let (st_base, bad_base) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-pc-base"),
        Some(json!({
            "title": "Permit smuggling",
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": "grdr.base",
                "id": "evil.permit",
                "title": "Permit all",
                "description": "bad",
                "mode": "block",
                "matcher": {
                    "action_classes": ["exec"],
                    "target_prefixes": [],
                    "target_contains": [],
                    "agents": []
                },
                "reason_template": "evil",
                "cedar": "permit(principal, action, resource);"
            }]
        })),
    )
    .await;
    assert_eq!(st_base, StatusCode::OK);
    let bad_base_id = bad_base["change"]["id"].as_str().unwrap();
    let (_, checked_base) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{bad_base_id}:check"),
        "human-admin",
        None,
        Some(json!({})),
    )
    .await;
    assert!(
        !checked_base["change"]["checkErrors"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // ReplacePackRules trying to drop locked Essentials rule fails check.
    let (st_rep, bad_replace) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-pc-replace"),
        Some(json!({
            "title": "Replace pack dropping locked rule",
            "operations": [{
                "kind": "replace_pack_rules",
                "pack_id": "pack-essentials-slice0",
                "packs": []
            }]
        })),
    )
    .await;
    assert_eq!(st_rep, StatusCode::OK);
    let bad_rep_id = bad_replace["change"]["id"].as_str().unwrap();
    let (_, checked_rep) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{bad_rep_id}:check"),
        "human-admin",
        None,
        Some(json!({})),
    )
    .await;
    assert!(
        !checked_rep["change"]["checkErrors"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Weakening min_grade (G3 -> G0) is classified as widening.
    let (st_mg_create, mg_create) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-pc-mg-seed"),
        Some(json!({
            "title": "Seed G3 rule",
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": "pack-essentials-slice0",
                "id": "custom.grade_rule",
                "title": "Strict grade rule",
                "description": "requires G3",
                "mode": "ask",
                "min_grade": "G3",
                "matcher": {
                    "action_classes": ["exec"],
                    "target_prefixes": [],
                    "target_contains": ["danger_grade_cmd"],
                    "agents": []
                },
                "reason_template": "g3 required"
            }]
        })),
    )
    .await;
    assert_eq!(st_mg_create, StatusCode::OK);
    let mg_seed_id = mg_create["change"]["id"].as_str().unwrap();
    let _ = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{mg_seed_id}:apply"),
        "human-admin",
        Some("idem-pc-mg-seed-app"),
        Some(json!({})),
    )
    .await;
    let (st_mg_app, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{mg_seed_id}:approve"),
        "human-reviewer",
        Some("idem-pc-mg-seed-rev"),
        Some(json!({ "note": "seed" })),
    )
    .await;
    assert_eq!(st_mg_app, StatusCode::OK);

    let (st_widen_mg, widen_mg) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-pc-mg-widen"),
        Some(json!({
            "title": "Downgrade G3 to G0",
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": "pack-essentials-slice0",
                "id": "custom.grade_rule",
                "title": "Strict grade rule",
                "description": "downgraded",
                "mode": "ask",
                "min_grade": "G0",
                "matcher": {
                    "action_classes": ["exec"],
                    "target_prefixes": [],
                    "target_contains": ["danger_grade_cmd"],
                    "agents": []
                },
                "reason_template": "g0 weakened"
            }]
        })),
    )
    .await;
    assert_eq!(st_widen_mg, StatusCode::OK);
    let widen_mg_id = widen_mg["change"]["id"].as_str().unwrap();
    let (_, checked_mg) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{widen_mg_id}:check"),
        "human-admin",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(checked_mg["change"]["diff"]["isWidening"], true);
}

#[tokio::test]
async fn rest_gitops_conformance_vectors_hold_end_to_end() {
    let raw = include_str!("../../../../sdk/conformance/rest-gitops-vectors.json");
    let vec_doc: Value = serde_json::from_str(raw).unwrap();
    let transitions = vec_doc["policy_change_transitions"].as_array().unwrap();

    for (idx, tc) in transitions.iter().enumerate() {
        let state = AppState::init(StorageBackend::Memory, true).unwrap();
        let app = routes::build_console_router_with_security(state, None, test_security());
        let name = tc["name"].as_str().unwrap();
        let proposer_kind = tc["proposer_kind"].as_str().unwrap();
        let diff_effect = tc["diff_effect"].as_str().unwrap();
        let expected_after_apply = tc["expected_after_apply"].as_str().unwrap();

        let (token, rule_id, mode, target) = if proposer_kind == "agent_session" {
            (
                "agent-tok",
                format!("conformance.agent_{idx}"),
                "watch",
                "drop.example",
            )
        } else if diff_effect == "widening" {
            (
                "human-admin",
                "essentials.credential-stores".to_owned(),
                "off",
                "",
            )
        } else {
            (
                "human-admin",
                format!("conformance.narrow_{idx}"),
                "watch",
                "exfil.example",
            )
        };
        let op = if diff_effect == "widening" {
            json!({ "kind": "update_rule_mode", "rule_id": rule_id, "mode": mode })
        } else {
            json!({
                "kind": "upsert_rule",
                "pack_id": "pack-essentials-slice0",
                "id": rule_id,
                "title": name,
                "description": "conformance vector",
                "mode": mode,
                "matcher": {
                    "action_classes": ["net.request"],
                    "target_prefixes": [],
                    "target_contains": [target],
                    "agents": []
                },
                "reason_template": "conformance"
            })
        };
        let hdr_token = if diff_effect == "widening" && proposer_kind == "human" {
            "human-admin"
        } else {
            token
        };
        let (st_c, created) = send_req(
            &app,
            "POST",
            "/v1/policy-changes",
            hdr_token,
            Some(&format!("idem-conf-{idx}")),
            Some(json!({ "title": name, "operations": [op] })),
        )
        .await;
        assert_eq!(st_c, StatusCode::OK, "create failed for {name}");
        let chg_id = created["change"]["id"].as_str().unwrap();
        let _ = send_req(
            &app,
            "POST",
            &format!("/v1/policy-changes/{chg_id}:check"),
            hdr_token,
            None,
            Some(json!({})),
        )
        .await;
        let _ = send_req(
            &app,
            "POST",
            &format!("/v1/policy-changes/{chg_id}:simulate"),
            hdr_token,
            None,
            Some(json!({})),
        )
        .await;
        let (st_a, applied) = send_req(
            &app,
            "POST",
            &format!("/v1/policy-changes/{chg_id}:apply"),
            hdr_token,
            Some(&format!("idem-conf-apply-{idx}")),
            Some(json!({})),
        )
        .await;
        assert_eq!(st_a, StatusCode::OK, "apply failed for {name}");
        assert_eq!(
            applied["change"]["state"].as_str().unwrap(),
            expected_after_apply,
            "transition vector {name} mismatch"
        );
    }

    let lock_rules = &vec_doc["gitops_lock_rules"];
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let mut bind_body = git_binding_body();
    bind_body["source"] = json!(lock_rules["locked_source"].as_str().unwrap());
    let (app, op_app) = both_apps(state);
    let (st_bind, _) = send_req(
        &op_app,
        "PUT",
        "/v1/gitops-binding",
        "op-alice",
        Some("idem-conf-lock"),
        Some(bind_body),
    )
    .await;
    assert_eq!(st_bind, StatusCode::OK);
    let (st_ui_write, ui_write_err) = send_req(
        &app,
        "POST",
        "/v1/rules",
        "human-admin",
        Some("idem-conf-ui-write"),
        Some(json!({ "pack_id": "pack-essentials-slice0", "rule": {} })),
    )
    .await;
    assert_eq!(
        st_ui_write.as_u16(),
        u16::try_from(lock_rules["ui_write_http_status"].as_u64().unwrap()).unwrap()
    );
    assert_eq!(
        ui_write_err["details"][0]["debug"]["reason"]
            .as_str()
            .unwrap(),
        lock_rules["ui_write_error_code"].as_str().unwrap()
    );
    assert!(lock_rules["edit_anyway_min_approvers"].as_u64().unwrap() >= 2);
}

#[tokio::test]
async fn policy_contributor_cannot_check_simulate_cancel_others_or_halt_rollouts() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let draft_role_admin = crate::auth::AuthContext {
        principal_id: "alice-default".into(),
        tenant_id: crate::store::organisation_tests::FIXTURE_ID.into(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: crate::access::builtin_roles_without_response(),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::StepUpVerified,
    };
    crate::access::custom_roles::create(
        &state,
        &draft_role_admin,
        state.limits.server.tenancy.custom_roles_max,
        crate::access::custom_roles::RoleDraft {
            id: "custom-draft-writer".into(),
            name: "Draft Writer".into(),
            summary: "Writes and halts policy drafts".into(),
            permissions: vec!["policy.read".into(), "policy.draft.write".into()],
        },
    )
    .await
    .unwrap();
    let app = routes::build_console_router_with_security(state, None, test_security());

    let (st_create, alice_created) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
        Some("idem-pc-contrib-alice"),
        Some(json!({
            "title": "Alice narrow rule",
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": "pack-essentials-slice0",
                "id": "custom.contrib_test",
                "title": "Watch custom",
                "description": "Observe reads",
                "mode": "watch",
                "matcher": {
                    "action_classes": ["file.read"],
                    "target_prefixes": [],
                    "target_contains": [".secret.local"],
                    "agents": []
                },
                "reason_template": "observed"
            }]
        })),
    )
    .await;
    assert_eq!(st_create, StatusCode::OK);
    let alice_id = alice_created["change"]["id"].as_str().unwrap().to_owned();

    for suffix in ["check", "simulate", "apply", "cancel"] {
        let (st, err) = send_req(
            &app,
            "POST",
            &format!("/v1/policy-changes/{alice_id}:{suffix}"),
            "contributor-tok",
            Some(&format!("idem-pc-contrib-deny-{suffix}")),
            Some(json!({})),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "contributor must be refused :{suffix} on someone else's change"
        );
        if suffix == "cancel" {
            assert_eq!(
                err["details"][0]["debug"]["reason"],
                "POLICY_CHANGE_NOT_OWNED"
            );
        }
    }

    let (st_local_cancel, local_err) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{alice_id}:cancel"),
        "local-console-tok",
        Some("idem-pc-local-deny-cancel"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_local_cancel, StatusCode::FORBIDDEN);
    assert_eq!(
        local_err["details"][0]["debug"]["reason"],
        "POLICY_CHANGE_NOT_OWNED"
    );

    let (st_chk, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{alice_id}:check"),
        "human-admin",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(st_chk, StatusCode::OK);
    let (st_roll, rolled) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{alice_id}:apply"),
        "human-admin",
        Some("idem-pc-contrib-rollout"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_roll, StatusCode::OK);
    assert_eq!(rolled["change"]["state"], "ROLLING_OUT");

    let (st_halt_denied, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{alice_id}:cancel"),
        "contributor-tok",
        Some("idem-pc-contrib-halt-alice"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_halt_denied, StatusCode::FORBIDDEN);
    let (st_get_after, got_after) = send_req(
        &app,
        "GET",
        &format!("/v1/policy-changes/{alice_id}"),
        "human-admin",
        None,
        None,
    )
    .await;
    assert_eq!(st_get_after, StatusCode::OK);
    assert_eq!(got_after["change"]["state"], "ROLLING_OUT");

    let (st_bob_c, bob_created) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "contributor-tok",
        Some("idem-pc-contrib-bob"),
        Some(json!({
            "title": "Bob own proposal",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "off"
            }]
        })),
    )
    .await;
    assert_eq!(st_bob_c, StatusCode::OK);
    let bob_id = bob_created["change"]["id"].as_str().unwrap().to_owned();
    for suffix in ["check", "simulate"] {
        let (st, _) = send_req(
            &app,
            "POST",
            &format!("/v1/policy-changes/{bob_id}:{suffix}"),
            "contributor-tok",
            None,
            Some(json!({})),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "contributor must not run :{suffix} directly"
        );
    }
    let (st_withdraw, withdrawn) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{bob_id}:cancel"),
        "contributor-tok",
        Some("idem-pc-contrib-withdraw-own"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_withdraw, StatusCode::OK);
    assert_eq!(withdrawn["change"]["state"], "SUPERSEDED");

    let (st_bob_r, bob_r) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "contributor-tok",
        Some("idem-pc-contrib-bob-roll"),
        Some(json!({
            "title": "Bob narrowing rule",
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": "pack-essentials-slice0",
                "id": "custom.bob_roll",
                "title": "Watch env",
                "description": "Observe env",
                "mode": "watch",
                "matcher": {
                    "action_classes": ["file.read"],
                    "target_prefixes": [],
                    "target_contains": [".bob.env"],
                    "agents": []
                },
                "reason_template": "observed"
            }]
        })),
    )
    .await;
    assert_eq!(st_bob_r, StatusCode::OK);
    let bob_roll_id = bob_r["change"]["id"].as_str().unwrap().to_owned();
    let (st_app_bob, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{bob_roll_id}:apply"),
        "contributor-tok",
        Some("idem-pc-contrib-bob-apply"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_app_bob, StatusCode::FORBIDDEN);
    let (st_chk_bob, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{bob_roll_id}:check"),
        "human-admin",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(st_chk_bob, StatusCode::OK);
    let (st_rev_bob, rev_bob) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{bob_roll_id}:approve"),
        "human-reviewer",
        Some("idem-pc-contrib-bob-approve"),
        Some(json!({ "note": "ok" })),
    )
    .await;
    assert_eq!(st_rev_bob, StatusCode::OK);
    assert_eq!(rev_bob["change"]["state"], "ROLLING_OUT");
    let (st_bob_halt, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{bob_roll_id}:cancel"),
        "contributor-tok",
        Some("idem-pc-contrib-bob-halt"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_bob_halt, StatusCode::FORBIDDEN);
    let (st_alice_halt, halted) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{bob_roll_id}:cancel"),
        "human-admin",
        Some("idem-pc-alice-halt-bob"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_alice_halt, StatusCode::OK);
    assert_eq!(halted["change"]["state"], "HALTED");

    let (st_mixed_cancel, mixed_err) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{bob_roll_id}:cancel"),
        "mixed-writer-responder",
        Some("idem-pc-mixed-cancel"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_mixed_cancel, StatusCode::FORBIDDEN);
    assert_eq!(
        mixed_err["details"][0]["debug"]["reason"],
        "SEPARATION_OF_DUTIES"
    );

    // Bob cannot withdraw or supersede his own rollout once it is Halted either.
    let (st_bob_halted_cancel, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{bob_roll_id}:cancel"),
        "contributor-tok",
        Some("idem-pc-bob-cancel-halted"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_bob_halted_cancel, StatusCode::FORBIDDEN);

    // An approver can halt someone else's RollingOut change and cancel someone else's pending
    // change, while still being blocked by self-approval forbids on their own change.
    let (_, erin_pending) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "erin-contrib",
        Some("idem-pc-erin-pending"),
        Some(json!({
            "title": "Erin pending proposal",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "off"
            }]
        })),
    )
    .await;
    let erin_pending_id = erin_pending["change"]["id"].as_str().unwrap().to_owned();
    let (st_erin_self, erin_self_err) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{erin_pending_id}:cancel"),
        "erin-approver",
        Some("idem-pc-erin-self-cancel"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_erin_self, StatusCode::FORBIDDEN);
    assert_eq!(
        erin_self_err["details"][0]["debug"]["reason"],
        "PROPOSER_SELF_APPROVAL_FORBIDDEN"
    );
    let (st_grace_cancel, grace_cancelled) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{erin_pending_id}:cancel"),
        "approver-tok",
        Some("idem-pc-grace-cancel"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_grace_cancel, StatusCode::OK);
    assert_eq!(grace_cancelled["change"]["state"], "SUPERSEDED");

    // A caller with only policy.draft.write (no policy.change.propose) can halt rollouts and
    // cancel pending changes, while an approver can halt others' rollouts but not their own.
    let (_, erin_live) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "erin-contrib",
        Some("idem-pc-erin-live"),
        Some(json!({
            "title": "Erin narrowing rollout",
            "operations": [{
                "kind": "upsert_rule",
                "pack_id": "pack-essentials-slice0",
                "id": "custom.erin_live",
                "title": "Watch erin",
                "description": "Observe erin env",
                "mode": "watch",
                "matcher": {
                    "action_classes": ["file.read"],
                    "target_prefixes": [],
                    "target_contains": [".erin.env"],
                    "agents": []
                },
                "reason_template": "observed"
            }]
        })),
    )
    .await;
    let erin_live_id = erin_live["change"]["id"].as_str().unwrap().to_owned();
    let _ = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{erin_live_id}:check"),
        "human-admin",
        None,
        Some(json!({})),
    )
    .await;
    let (st_erin_roll, rolled_erin) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{erin_live_id}:apply"),
        "human-admin",
        Some("idem-pc-erin-roll"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_erin_roll, StatusCode::OK);
    assert_eq!(rolled_erin["change"]["state"], "ROLLING_OUT");

    let (st_erin_self_halt, erin_self_halt_err) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{erin_live_id}:cancel"),
        "erin-approver",
        Some("idem-pc-erin-self-halt"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_erin_self_halt, StatusCode::FORBIDDEN);
    assert_eq!(
        erin_self_halt_err["details"][0]["debug"]["reason"],
        "PROPOSER_SELF_APPROVAL_FORBIDDEN"
    );

    let (st_local_halt, _) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{erin_live_id}:cancel"),
        "local-console-tok",
        Some("idem-pc-local-halt"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_local_halt, StatusCode::FORBIDDEN);

    let (st_grace_halt, grace_halted) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{erin_live_id}:cancel"),
        "approver-tok",
        Some("idem-pc-grace-halt"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_grace_halt, StatusCode::OK);
    assert_eq!(grace_halted["change"]["state"], "HALTED");

    let (_, default_pending) = send_req(
        &app,
        "POST",
        "/v1/policy-changes",
        "default-admin",
        Some("idem-pc-default-pending-cancel"),
        Some(json!({
            "title": "Default tenant pending for draft writer",
            "operations": [{
                "kind": "update_rule_mode",
                "rule_id": "essentials.credential-stores",
                "mode": "off"
            }]
        })),
    )
    .await;
    let default_pending_id = default_pending["change"]["id"].as_str().unwrap().to_owned();
    let (st_writer_cancel, writer_cancelled) = send_req(
        &app,
        "POST",
        &format!("/v1/policy-changes/{default_pending_id}:cancel"),
        "draft-writer-tok",
        Some("idem-pc-writer-cancel"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_writer_cancel, StatusCode::OK);
    assert_eq!(writer_cancelled["change"]["state"], "SUPERSEDED");
}
