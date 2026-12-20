// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::store::{AppState, StorageBackend};

use super::tests::{send_req, test_security};

const DRY_RUN_PATH: &str = "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateDryRun";

fn app() -> Router {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    crate::routes::build_console_router_with_security(state, None, test_security())
}

async fn propose_blocking_draft_marker(app: &Router) -> String {
    let (status, created) = send_req(
        app,
        "POST",
        "/v1/policy-changes",
        "human-admin",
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

    assert_eq!(status, StatusCode::NOT_FOUND);
}
