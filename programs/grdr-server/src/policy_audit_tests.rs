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

use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
use crate::routes::build_router_with_security;
use crate::store::policy_ops::CODE_POLICY_SUBJECT_REQUIRED;
use crate::store::{AppState, StorageBackend};

const POLICY: &str = "/grdr.api.policy.v1alpha1.PolicyService";
const ALICE: &str = "alice";
const BOB: &str = "bob";

fn router(state: AppState) -> Router {
    let scopes = vec![
        "policy:write".into(),
        "audit:read".into(),
        "overview:read".into(),
        "audit:export".into(),
    ];
    let principal_tokens = [(ALICE, ALICE), (BOB, BOB), ("empty", " ")]
        .into_iter()
        .map(|(token, principal)| {
            (
                token.into(),
                PrincipalIdentity {
                    principal_id: principal.into(),
                    tenant_id: "org-default".into(),
                    plane: AuthPlane::Console,
                    scopes: scopes.clone(),
                    assurance: ConfirmAssertion::ConfirmedIntent,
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

async fn post(app: &Router, path: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut req = Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1")
        .header("x-grdr-confirm", "confirmed");
    if let Some(token) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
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
    let entry = data.audit.first().unwrap();
    let change = entry.policy_change.as_ref().unwrap();
    let pack = data
        .packs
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

    write(&app, "UpdateRule", BOB, json!({
        "id": id, "actor": "display-name", "mode": "MODE_ASK",
        "matcher": {"actionClasses": ["ACTION_CLASS_NET_REQUEST"], "targetPrefixes": ["http://internal/"]}
    })).await;
    let updated = latest_change(&state, &id, BOB).await;
    let change = updated.policy_change.as_ref().unwrap();
    let before = change.before.as_ref().unwrap();
    let after = change.after.as_ref().unwrap();
    assert_eq!(before.mode, Mode::Watch);
    assert_eq!(after.mode, Mode::Ask);
    assert_eq!(before.matcher.target_prefixes, ["http://"]);
    assert_eq!(after.matcher.target_prefixes, ["http://internal/"]);
    assert_ne!(
        initial.policy_change.unwrap().revision_digest,
        change.revision_digest
    );

    write(
        &app,
        "UpdateRuleMode",
        ALICE,
        json!({
            "id": id, "actor": BOB, "mode": "MODE_WATCH",
        }),
    )
    .await;
    let mode_edit = latest_change(&state, &id, ALICE).await;
    assert_eq!(
        mode_edit.policy_change.unwrap().after.unwrap().mode,
        Mode::Watch
    );

    write(&app, "DeleteRule", BOB, json!({"id": id})).await;
    let removed = latest_change(&state, &id, BOB).await;
    let deletion = removed.policy_change.as_ref().unwrap();
    assert_eq!(deletion.before.as_ref().unwrap().id, id);
    assert!(deletion.after.is_none());

    let (status, reply) = post(
        &app,
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
        Some(ALICE),
        json!({"filter": format!("target = \"{id}\" AND kind : \"policy.rule.\"")}),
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
        json!({"filter": format!("target = \"{id}\" AND kind = \"policy.rule.deleted\"")}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let history: ListAuditEventsResponse = serde_json::from_value(reply).unwrap();
    assert_eq!(history.entries.len(), 1);
    assert_eq!(history.entries.first().unwrap().actor, BOB);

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

    for method in ["UpdateRule", "UpdateRuleMode", "DeleteRule"] {
        for (token, expected_code) in [
            (None, CODE_UNAUTHORIZED),
            (Some("empty"), CODE_POLICY_SUBJECT_REQUIRED),
        ] {
            let (status, reply) = post(
                &app,
                &format!("{POLICY}/{method}"),
                token,
                json!({"id": id, "mode": "MODE_ASK", "actor": BOB}),
            )
            .await;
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
        &format!("{POLICY}/DeleteRule"),
        Some(BOB),
        json!({"id": id}),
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
    write(&app, "DeleteRule", BOB, json!({"id": id})).await;
    let deletion = latest_change(&reopened, &id, BOB).await;
    drop(app);
    drop(reopened);

    let reopened = AppState::init(backend, false).unwrap();
    assert_eq!(latest_change(&reopened, &id, BOB).await, deletion);
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}
