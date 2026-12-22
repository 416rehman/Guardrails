// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use grdr_model::error::CODE_UNAUTHORIZED;
use grdr_model::{
    AuditEntry, Mode, SignatureStatus, SigningKeypairExt as _, pack_revision_digest, verify_pack,
};
use grdr_proto::api::overview::{ExportAuditJsonlResponse, ExportOcsfResponse};
use grdr_proto::api::policy::CreateRuleResponse;
use grdr_proto::api::response::ListAuditEventsResponse;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::{
    AuthPlane, ConfirmAssertion, PrincipalIdentity, PrincipalKind, ServerSecurityConfig,
};
use crate::routes::build_router_with_security;
use crate::store::policy_ops::CODE_POLICY_SUBJECT_REQUIRED;
use crate::store::{AppState, StorageBackend};

const POLICY: &str = "/grdr.api.policy.v1alpha1.PolicyService";
const ALICE: &str = "alice";
const BOB: &str = "bob";
const CAROL: &str = "carol";

fn router(state: AppState) -> Router {
    let roles = crate::access::builtin_roles_without_response();
    let principal_tokens = [
        (ALICE, ALICE, ConfirmAssertion::ConfirmedIntent),
        (BOB, BOB, ConfirmAssertion::ConfirmedIntent),
        ("empty", " ", ConfirmAssertion::ConfirmedIntent),
        (CAROL, CAROL, ConfirmAssertion::StepUpVerified),
    ]
    .into_iter()
    .map(|(token, principal, assurance)| {
        (
            token.into(),
            PrincipalIdentity {
                principal_id: principal.into(),
                tenant_id: "org-default".into(),
                plane: AuthPlane::Console,
                kind: PrincipalKind::Person,
                roles: roles.clone(),
                assurance,
            },
        )
    })
    .collect();
    build_router_with_security(
        state,
        None,
        ServerSecurityConfig {
            principal_tokens,
            ..ServerSecurityConfig::default()
        },
    )
}

async fn rest_post(
    app: &Router,
    path: &str,
    token: &str,
    idem_key: &str,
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
    let mut req = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", idem_key)
        .header(header::AUTHORIZATION, auth_header);
    for (k, v) in confirm {
        req = req.header(k, v);
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body_bytes)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn post_with_confirm(
    app: &Router,
    path: &str,
    token: Option<&str>,
    confirm: bool,
    body: Value,
) -> (StatusCode, Value) {
    let body_bytes = body.to_string().into_bytes();
    let confirm_hdrs = if confirm {
        let auth_header = token.map(|t| format!("Bearer {t}")).unwrap_or_default();
        let src = crate::confirm::test_support::pair_headers(&[
            ("authorization", &auth_header),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ]);
        crate::confirm::test_support::preview_confirm_headers(
            app,
            axum::http::Method::POST,
            path,
            &src,
            &body_bytes,
        )
        .await
    } else {
        Vec::new()
    };
    let mut req = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    for (k, v) in confirm_hdrs {
        req = req.header(k, v);
    }
    if let Some(token) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body_bytes)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn post(app: &Router, path: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    post_with_confirm(app, path, token, true, body).await
}

async fn write(app: &Router, method: &str, token: &str, body: Value) -> Value {
    let (status, reply) = post(app, &format!("{POLICY}/{method}"), Some(token), body).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    reply
}

async fn create(app: &Router, title: &str) -> String {
    let reply = write(app, "CreateRule", ALICE, json!({
        "title": title, "mode": "MODE_WATCH", "description": "Review plaintext traffic",
        "matcher": {"actionClasses": ["ACTION_CLASS_NET_REQUEST"], "targetPrefixes": ["http://"]},
        "reasonTemplate": "Plaintext traffic",
    })).await;
    let created: CreateRuleResponse = serde_json::from_value(reply).unwrap();
    created.rule.unwrap().id
}

async fn latest_change(state: &AppState, rule_id: &str, actor: &str) -> AuditEntry {
    let data = state.inner.read().await;
    let entry = data
        .audit
        .iter()
        .find(|entry| entry.policy_change.is_some())
        .unwrap();
    let change = entry.policy_change.as_ref().unwrap();
    let pack = data
        .packs_for(state.org_id().as_str())
        .iter()
        .find(|pack| pack.id == change.pack_id)
        .unwrap();
    assert_eq!(entry.target, rule_id);
    assert_eq!(entry.actor, actor);
    assert_eq!(
        change.revision_digest.as_deref(),
        Some(pack_revision_digest(pack).unwrap().as_str())
    );
    assert_eq!(
        verify_pack(pack, &[state.signing_key.public_info()]),
        SignatureStatus::Verified
    );
    entry.clone()
}

#[tokio::test]
async fn console_writes_record_principals_content_and_signed_revisions() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = router(state.clone());
    let id = create(&app, "Plaintext rule").await;
    let initial = latest_change(&state, &id, ALICE).await;
    let other = create(&app, "Another rule").await;

    write(
        &app,
        "UpdateRule",
        BOB,
        json!({
            "id": id,
            "actor": "display-name",
            "title": "Updated plaintext rule",
            "mode": "MODE_ASK",
            "description": "Escalate plaintext traffic to Ask"
        }),
    )
    .await;
    let updated = latest_change(&state, &id, BOB).await;
    let change = updated.policy_change.as_ref().unwrap();
    let before = change.before.as_ref().unwrap();
    let after = change.after.as_ref().unwrap();
    assert_eq!(before.mode, Mode::Watch);
    assert_eq!(after.mode, Mode::Ask);
    assert_eq!(before.title, "Plaintext rule");
    assert_eq!(after.title, "Updated plaintext rule");
    assert_ne!(
        initial.policy_change.unwrap().revision_digest,
        change.revision_digest
    );

    write(
        &app,
        "UpdateRuleMode",
        ALICE,
        json!({
            "id": id, "actor": BOB, "mode": "MODE_BLOCK", "replayConfirmed": true,
        }),
    )
    .await;
    let mode_edit = latest_change(&state, &id, ALICE).await;
    assert!(mode_edit.summary.contains("(replay verified)"));
    assert_eq!(
        mode_edit.policy_change.unwrap().after.unwrap().mode,
        Mode::Block
    );

    write(
        &app,
        "UpdateBrowserPolicy",
        BOB,
        json!({"id": "chatgpt", "mode": "MODE_BLOCK"}),
    )
    .await;
    {
        let data = state.inner.read().await;
        let browser_entry = data.audit.first().unwrap();
        assert_eq!(browser_entry.kind, "browser.policy.updated");
        assert_eq!(browser_entry.actor, BOB);
        assert_eq!(browser_entry.target, "chatgpt");
    }

    let (direct_delete_status, _) = post_with_confirm(
        &app,
        &format!("{POLICY}/DeleteRule"),
        Some(BOB),
        false,
        json!({"id": id}),
    )
    .await;
    assert_eq!(direct_delete_status, StatusCode::PRECONDITION_FAILED);

    let (st_pc, created_pc) = rest_post(
        &app,
        "/v1/policy-changes",
        ALICE,
        "idem-policy-audit-del-1",
        json!({
            "title": "Remove obsolete rule",
            "operations": [{"kind": "delete_rule", "rule_id": id}]
        }),
    )
    .await;
    assert_eq!(st_pc, StatusCode::OK, "{created_pc}");
    let change_id = created_pc["change"]["id"].as_str().unwrap().to_owned();

    let (st_apply, applied_pc) = rest_post(
        &app,
        &format!("/v1/policy-changes/{change_id}:apply"),
        ALICE,
        "idem-policy-audit-del-2",
        json!({}),
    )
    .await;
    assert_eq!(st_apply, StatusCode::OK, "{applied_pc}");
    assert_eq!(applied_pc["change"]["state"], "AWAITING_APPROVAL");

    let (st_app, approved_pc) = rest_post(
        &app,
        &format!("/v1/policy-changes/{change_id}:approve"),
        CAROL,
        "idem-policy-audit-del-3",
        json!({"note": "step-up delete approved"}),
    )
    .await;
    assert_eq!(st_app, StatusCode::OK, "{approved_pc}");
    assert_eq!(approved_pc["change"]["state"], "APPLIED");

    let removed = latest_change(&state, &id, ALICE).await;
    let deletion = removed.policy_change.as_ref().unwrap();
    assert_eq!(deletion.approver.as_deref(), Some(CAROL));
    assert_eq!(deletion.change_id, change_id);
    assert_eq!(deletion.before.as_ref().unwrap().id, id);
    assert!(deletion.after.is_none());

    let (status, reply) = post(
        &app,
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
        Some(ALICE),
        json!({"filter": format!("target = \"{id}\" AND kind : \"policy.\"")}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let history: ListAuditEventsResponse = serde_json::from_value(reply).unwrap();
    assert_eq!(history.entries.len(), 4);
    assert!(
        history
            .entries
            .iter()
            .all(|entry| entry.target == id && entry.target != other)
    );
    assert!(
        history
            .entries
            .iter()
            .any(|entry| entry.id == updated.id && entry.policy_change.is_some())
    );
    let (status, reply) = post(
        &app,
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
        Some(ALICE),
        json!({"filter": format!("target = \"{id}\" AND kind = \"policy.gitops.applied\"")}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let history: ListAuditEventsResponse = serde_json::from_value(reply).unwrap();
    assert_eq!(history.entries.len(), 1);
    assert_eq!(history.entries.first().unwrap().actor, ALICE);

    let (status, reply) = post(
        &app,
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        Some(ALICE),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let export: ExportAuditJsonlResponse = serde_json::from_value(reply).unwrap();
    let meta_line = export
        .payload
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|record| record["entry"]["id"] == updated.id)
        .unwrap();
    assert_eq!(meta_line["entry"]["actor"], BOB);
    assert!(
        meta_line["entry"]["policy_change"]["before"]["cedar"]
            .as_str()
            .is_some_and(|s| s.starts_with("[redacted len=")),
        "{}",
        meta_line["entry"]["policy_change"]
    );

    {
        let mut data = state.inner.write().await;
        crate::store::surfaces_comply_seed::ensure_compliance_seeded_for(
            &mut data,
            state.org_id().as_str(),
            jiff::Timestamp::UNIX_EPOCH,
        );
        if let Some(c) = data
            .surfaces
            .compliance_by_org
            .get_mut(state.org_id().as_str())
        {
            c.capture_level = "metadata-and-signals".to_owned();
        }
    }

    let (status, reply) = post(
        &app,
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        Some(ALICE),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let export: ExportAuditJsonlResponse = serde_json::from_value(reply).unwrap();
    let line = export
        .payload
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|record| record["entry"]["id"] == updated.id)
        .unwrap();
    assert_eq!(line["entry"]["actor"], BOB);
    assert_eq!(
        line["entry"]["policy_change"],
        serde_json::to_value(change).unwrap()
    );

    let (status, reply) = post(
        &app,
        "/grdr.api.overview.v1alpha1.OverviewService/ExportOcsf",
        Some(ALICE),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let export: ExportOcsfResponse = serde_json::from_value(reply).unwrap();
    let events: Vec<Value> = serde_json::from_str(&export.payload).unwrap();
    let event = events
        .iter()
        .find(|event| event["metadata"]["uid"] == updated.id)
        .unwrap();
    assert_eq!(event["class_uid"], 6003);
    assert_eq!(event["actor"]["user"]["uid"], BOB);
    assert_eq!(
        event["unmapped"]["policy_change"],
        serde_json::to_value(change).unwrap()
    );
}

#[tokio::test]
async fn missing_subject_and_invalid_edits_leave_rules_and_history_intact() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = router(state.clone());
    let id = create(&app, "Protected traffic").await;
    let baseline = latest_change(&state, &id, ALICE).await;

    for method in [
        "UpdateRule",
        "UpdateRuleMode",
        "DeleteRule",
        "UpdateBrowserPolicy",
    ] {
        let body = if method == "UpdateBrowserPolicy" {
            json!({"id": "chatgpt", "mode": "MODE_BLOCK"})
        } else {
            json!({"id": id, "mode": "MODE_ASK", "actor": BOB})
        };
        for (token, expected_code) in [
            (None, CODE_UNAUTHORIZED),
            (Some("empty"), CODE_POLICY_SUBJECT_REQUIRED),
        ] {
            let (status, reply) =
                post(&app, &format!("{POLICY}/{method}"), token, body.clone()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{reply}");
            let details = reply["details"].as_array().unwrap();
            assert!(
                details
                    .iter()
                    .any(|detail| detail["debug"]["code"] == expected_code),
                "{reply}"
            );
        }
    }
    let (status, reply) = post(
        &app,
        &format!("{POLICY}/UpdateRule"),
        Some(BOB),
        json!({"id": id, "title": "Unapplied title", "cedar": "invalid Cedar"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
    assert_eq!(latest_change(&state, &id, ALICE).await, baseline);
}

#[tokio::test]
async fn pack_and_audit_survive_restart_and_roll_back_together() {
    let dir = std::env::temp_dir().join(format!("grdr-policy-audit-{}", uuid::Uuid::now_v7()));
    let backend = StorageBackend::Disk(dir.clone());
    let state = AppState::init(backend.clone(), true).unwrap();
    let app = router(state.clone());
    let id = create(&app, "Durable rule").await;
    let baseline = latest_change(&state, &id, ALICE).await;
    let db = rusqlite::Connection::open(dir.join("relational.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER test_refuse_audit BEFORE UPDATE ON tenant_kv
          WHEN NEW.entry_key = 'audit'
          BEGIN SELECT RAISE(ABORT, 'audit write failed'); END;",
    )
    .unwrap();

    let (status, _) = post(
        &app,
        &format!("{POLICY}/UpdateRuleMode"),
        Some(BOB),
        json!({"id": id, "mode": "MODE_ASK"}),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(latest_change(&state, &id, ALICE).await, baseline);
    db.execute_batch("DROP TRIGGER test_refuse_audit").unwrap();
    drop(db);
    drop(app);
    drop(state);

    let reopened = AppState::init(backend.clone(), false).unwrap();
    assert_eq!(latest_change(&reopened, &id, ALICE).await, baseline);
    let app = router(reopened.clone());
    write(
        &app,
        "UpdateRuleMode",
        BOB,
        json!({"id": id, "mode": "MODE_ASK"}),
    )
    .await;
    let updated = latest_change(&reopened, &id, BOB).await;
    drop(app);
    drop(reopened);

    let reopened = AppState::init(backend, false).unwrap();
    assert_eq!(latest_change(&reopened, &id, BOB).await, updated);
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn receipts_do_not_freeze_packs_by_org_and_org_packs_roll_back_atomically() {
    let dir = std::env::temp_dir().join(format!("grdr-policy-org-atomic-{}", uuid::Uuid::now_v7()));
    let backend = StorageBackend::Disk(dir.clone());
    let state = AppState::init(backend.clone(), true).unwrap();
    let app = router(state.clone());

    let receipt = state
        .evaluate_and_record(
            grdr_model::DecideInput {
                session_id: Some("sess-no-fork-1".into()),
                device_id: Some("dev-no-fork-1".into()),
                device_name: Some("dev-no-fork".into()),
                agent_name: "claude-code".into(),
                action_class: grdr_model::ActionClass::FileRead,
                control_point: None,
                target: "/Users/dev/.ssh/id_rsa".into(),
                summary: None,
            },
            ALICE,
        )
        .await
        .unwrap();
    let hit_rule_id = receipt.rule_id.clone().expect("matching essentials rule");
    {
        let guard = state.inner.read().await;
        assert!(
            guard.packs_by_org.is_empty(),
            "processing receipts must not fork packs_by_org"
        );
        let hits = guard
            .packs_with_hits_for(state.org_id().as_str())
            .iter()
            .flat_map(|pack| &pack.rules)
            .find(|rule| rule.id == hit_rule_id)
            .expect("rule present")
            .hits;
        assert!(hits >= 1, "rule hit counters must still track hits");
    }

    let id = create(&app, "Atomic org pack rule").await;
    let baseline = latest_change(&state, &id, ALICE).await;
    let db = rusqlite::Connection::open(dir.join("relational.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER test_refuse_packs_by_org BEFORE UPDATE ON tenant_kv
          WHEN NEW.entry_key = 'packs_by_org'
          BEGIN SELECT RAISE(ABORT, 'packs_by_org write failed'); END;",
    )
    .unwrap();

    let (status, _) = post(
        &app,
        &format!("{POLICY}/UpdateRuleMode"),
        Some(BOB),
        json!({"id": id, "mode": "MODE_ASK"}),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(latest_change(&state, &id, ALICE).await, baseline);
    db.execute_batch("DROP TRIGGER test_refuse_packs_by_org")
        .unwrap();
    drop(db);
    drop(app);
    drop(state);

    let reopened = AppState::init(backend, false).unwrap();
    assert_eq!(
        latest_change(&reopened, &id, ALICE).await,
        baseline,
        "audit entry and packs_by_org must roll back atomically on failure"
    );
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn deleting_rule_persists_pruned_rule_hits_and_rolls_back_on_failure() {
    let dir = std::env::temp_dir().join(format!("grdr-rule-hits-delete-{}", uuid::Uuid::now_v7()));
    let backend = StorageBackend::Disk(dir.clone());
    let state = AppState::init(backend.clone(), true).unwrap();
    let app = router(state.clone());
    let id = create(&app, "Plaintext hit rule").await;

    let receipt = state
        .evaluate_and_record(
            grdr_model::DecideInput {
                session_id: Some("sess-hit-delete-1".into()),
                device_id: Some("dev-hit-delete-1".into()),
                device_name: Some("dev-hit-delete".into()),
                agent_name: "claude-code".into(),
                action_class: grdr_model::ActionClass::NetRequest,
                control_point: None,
                target: "http://plain.example/ping".into(),
                summary: None,
            },
            ALICE,
        )
        .await
        .unwrap();
    assert_eq!(receipt.rule_id.as_deref(), Some(id.as_str()));
    let baseline = latest_change(&state, &id, ALICE).await;
    {
        let guard = state.inner.read().await;
        assert_eq!(
            guard
                .rule_hits_by_org
                .get(state.org_id().as_str())
                .and_then(|hits| hits.get(&id))
                .map(|counters| counters.hits),
            Some(1)
        );
    }

    let (st_pc, created_pc) = rest_post(
        &app,
        "/v1/policy-changes",
        ALICE,
        "idem-rule-hits-del-1",
        json!({
            "title": "Remove hit-tracked custom rule",
            "operations": [{"kind": "delete_rule", "rule_id": id}]
        }),
    )
    .await;
    assert_eq!(st_pc, StatusCode::OK, "{created_pc}");
    let change_id = created_pc["change"]["id"].as_str().unwrap().to_owned();

    let (st_apply, applied_pc) = rest_post(
        &app,
        &format!("/v1/policy-changes/{change_id}:apply"),
        ALICE,
        "idem-rule-hits-del-2",
        json!({}),
    )
    .await;
    assert_eq!(st_apply, StatusCode::OK, "{applied_pc}");
    assert_eq!(applied_pc["change"]["state"], "AWAITING_APPROVAL");

    let db = rusqlite::Connection::open(dir.join("relational.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER test_refuse_rule_hits_insert BEFORE INSERT ON tenant_kv
          WHEN NEW.entry_key = 'rule_hits_by_org'
          BEGIN SELECT RAISE(ABORT, 'rule_hits_by_org insert failed'); END;
         CREATE TRIGGER test_refuse_rule_hits_update BEFORE UPDATE ON tenant_kv
          WHEN NEW.entry_key = 'rule_hits_by_org'
          BEGIN SELECT RAISE(ABORT, 'rule_hits_by_org update failed'); END;",
    )
    .unwrap();

    let (status, _) = rest_post(
        &app,
        &format!("/v1/policy-changes/{change_id}:approve"),
        CAROL,
        "idem-rule-hits-del-fail",
        json!({"note": "should roll back"}),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(latest_change(&state, &id, ALICE).await, baseline);
    {
        let guard = state.inner.read().await;
        assert_eq!(
            guard
                .rule_hits_by_org
                .get(state.org_id().as_str())
                .and_then(|hits| hits.get(&id))
                .map(|counters| counters.hits),
            Some(1),
            "persistence failure must roll back rule_hits_by_org in memory"
        );
    }

    db.execute_batch(
        "DROP TRIGGER test_refuse_rule_hits_insert;
         DROP TRIGGER test_refuse_rule_hits_update;",
    )
    .unwrap();
    drop(db);

    let (st_app, approved_pc) = rest_post(
        &app,
        &format!("/v1/policy-changes/{change_id}:approve"),
        CAROL,
        "idem-rule-hits-del-ok",
        json!({"note": "step-up delete approved"}),
    )
    .await;
    assert_eq!(st_app, StatusCode::OK, "{approved_pc}");
    assert_eq!(approved_pc["change"]["state"], "APPLIED");
    {
        let guard = state.inner.read().await;
        assert!(
            guard
                .rule_hits_by_org
                .get(state.org_id().as_str())
                .and_then(|hits| hits.get(&id))
                .is_none(),
            "deleting rule must prune rule_hits_by_org in memory"
        );
    }
    drop(app);
    drop(state);

    let reopened = AppState::init(backend, false).unwrap();
    let guard = reopened.inner.read().await;
    assert!(
        guard
            .rule_hits_by_org
            .get(reopened.org_id().as_str())
            .and_then(|hits| hits.get(&id))
            .is_none(),
        "reloading from disk must not resurrect deleted rule hit counters"
    );
    drop(guard);
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}
