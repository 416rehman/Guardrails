// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use grdr_model::{ActionAttempt, ActionClass, ControlPoint, DecisionReceipt, Mode, Verdict};

use crate::routes;
use crate::store::{AppState, StorageBackend};

pub(super) const CANARY: &str = "CANARY-a7c3";
pub(super) const ACTIVITY: &str = "/grdr.api.activity.v1alpha1.ActivityService/";
pub(super) const VIEWS: &str = "/grdr.api.activity.v1alpha1.SavedViewService/";

async fn post<Req: Serialize>(app: &Router, path: &str, req: &Req) -> (StatusCode, Value) {
    post_as(app, "test-console-token", path, req).await
}

pub(super) async fn post_as<Req: Serialize>(
    app: &Router,
    token: &str,
    path: &str,
    req: &Req,
) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("connect-protocol-version", "1")
                .body(Body::from(serde_json::to_vec(req).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

pub(super) fn grdr_code(body: &Value) -> &str {
    body["details"][0]["debug"]["metadata"]["code"]
        .as_str()
        .unwrap_or_default()
}

async fn seeded() -> (AppState, Router) {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    seed(&state).await;
    let app = routes::build_router(state.clone(), None);
    (state, app)
}

/// 24 receipts over the last ten minutes across three sessions, every one carrying `CANARY` in
/// its captured fields.
pub(super) async fn seed(state: &AppState) {
    let now = Timestamp::now().as_millisecond();
    {
        let mut data = state.inner.write().await;
        for i in 0..24_i64 {
            let (verdict, would_be) = match i % 6 {
                0 => (Verdict::Deny, None),
                1 => (Verdict::StepUp, None),
                2 => (Verdict::Allow, Some(Verdict::Deny)),
                _ => (Verdict::Allow, None),
            };
            let at = Timestamp::from_millisecond(now - 600_000 + i * 1_000).unwrap();
            let session = format!("ses_{}", i % 3);
            let attempt: ActionAttempt = serde_json::from_value(json!({
                "id": format!("att_{i:03}"),
                "session_id": session,
                "device_id": "dev_1",
                "device_name": "build-01",
                "agent_name": "claude-code",
                "action_class": "file.read",
                "control_point": "hook",
                "target": format!("/home/{CANARY}/.aws/credentials"),
                "summary": format!("read {CANARY}"),
                "timestamp": at,
                "user_id": format!("usr_{CANARY}"),
                "turn_index": u32::try_from(i).unwrap(),
            }))
            .unwrap();
            data.attempts.push(attempt);
            data.receipts.push(DecisionReceipt {
                receipt_id: format!("rcp_{i:03}"),
                attempt_id: format!("att_{i:03}"),
                session_id: session,
                device_id: "dev_1".into(),
                agent_name: "claude-code".into(),
                action_class: ActionClass::FileRead,
                control_point: ControlPoint::Hook,
                target: format!("/home/{CANARY}/.aws/credentials"),
                verdict,
                would_be,
                rule_id: Some("cred-read".into()),
                pack_id: Some("essentials".into()),
                mode_applied: Some(Mode::Block),
                grant_id: None,
                reason: format!("matched {CANARY}"),
                next_step: String::new(),
                receipt_digest: String::new(),
                decided_at: at,
                key_id: None,
                signature: None,
                signature_verified: None,
                claimed_session_id: None,
                root_session_id: None,
            });
        }
    }
}

#[tokio::test]
async fn person_and_content_group_bys_are_refused_with_their_codes() {
    let (_, app) = seeded().await;
    for (field, code) in [
        ("user_id", "GRDR-ACTIVITY-0003"),
        ("target", "GRDR-ACTIVITY-0004"),
    ] {
        let (status, body) = post(
            &app,
            &format!("{ACTIVITY}AggregateEvents"),
            &json!({ "group_by": [field] }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(grdr_code(&body), code, "{body}");
    }
}

#[tokio::test]
async fn reads_answer_with_coverage_and_never_return_captured_content() {
    let (_, app) = seeded().await;
    let window = json!({ "relativeWindow": { "seconds": 3600 } });
    let reads = [
        ("SearchEvents", json!({ "lens": window })),
        (
            "AggregateEvents",
            json!({ "lens": window, "group_by": ["verdict", "watch_hit"] }),
        ),
        (
            "GetFacetCounts",
            json!({ "lens": window, "facets": ["verdict", "agent_name"] }),
        ),
        (
            "CompareEvents",
            json!({ "selection": { "filter": "verdict = deny" }, "baseline": {} }),
        ),
        ("ListEventPatterns", json!({ "lens": window })),
        (
            "SuggestValues",
            json!({ "lens": window, "field": "agent_name" }),
        ),
        ("GetSessionSummary", json!({ "id": "ses_0" })),
        ("ListSessionEvents", json!({ "id": "ses_0" })),
        ("GetEvent", json!({ "id": "att_000" })),
        ("GetActivitySchema", json!({})),
    ];
    for (method, req) in reads {
        let (status, body) = post(&app, &format!("{ACTIVITY}{method}"), &req).await;
        assert_eq!(status, StatusCode::OK, "{method}: {body}");
        let text = body.to_string().replace(&format!("usr_{CANARY}"), "usr");
        assert!(
            !text.contains(CANARY),
            "{method} leaked captured content: {text}"
        );
        if method != "GetActivitySchema" && method != "GetEvent" {
            assert!(
                body.get("coverage").is_some(),
                "{method} has no coverage: {body}"
            );
        }
    }
    let (_, totals) = post(
        &app,
        &format!("{ACTIVITY}AggregateEvents"),
        &json!({ "lens": window, "group_by": ["verdict"] }),
    )
    .await;
    let deny = totals["totals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"][0] == "deny")
        .unwrap();
    let deny_val = deny["values"][0]["value"].as_u64().or_else(|| {
        deny["values"][0]["value"]
            .as_str()
            .and_then(|s| s.parse().ok())
    });
    assert_eq!(deny_val, Some(4), "{totals}");
}

#[tokio::test]
async fn content_needs_a_grant() {
    let (_, app) = seeded().await;
    let (status, body) = post(
        &app,
        &format!("{ACTIVITY}GetEvent"),
        &json!({ "id": "att_000", "include_content": true }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(grdr_code(&body), "GRDR-ACTIVITY-0010");
}

#[tokio::test]
async fn list_sessions_with_a_lens_keeps_matching_sessions_and_counts_them() {
    let (_, app) = seeded().await;
    let (status, body) = post(
        &app,
        "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
        &json!({ "page_size": 10, "lens": { "filter": "verdict = deny" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let counts = body["matchCounts"]
        .as_array()
        .or_else(|| body["match_counts"].as_array())
        .cloned()
        .unwrap_or_default();
    assert!(!counts.is_empty(), "{body}");
    let total: u64 = counts
        .iter()
        .map(|c| {
            c["matchCount"]
                .as_u64()
                .or_else(|| c["matchCount"].as_str().and_then(|s| s.parse().ok()))
                .or_else(|| c["match_count"].as_u64())
                .or_else(|| c["match_count"].as_str().and_then(|s| s.parse().ok()))
                .unwrap_or(0)
        })
        .sum();
    assert_eq!(total, 4, "{body}");
    assert!(body.get("coverage").is_some(), "{body}");
}

#[tokio::test]
async fn saved_views_are_validated_owned_and_removable() {
    let (_, app) = seeded().await;
    let (status, body) = post(
        &app,
        &format!("{VIEWS}CreateSavedView"),
        &json!({ "view": { "name": "", "route_id": "activity" } }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = post(
        &app,
        &format!("{VIEWS}CreateSavedView"),
        &json!({ "view": {
            "name": "Blocks",
            "route_id": "activity",
            "search": "?filter=verdict%3Ddeny",
            "visibility": "private",
            "owner": "someone-else",
        } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["view"]["id"].as_str().unwrap().to_owned();
    assert_ne!(body["view"]["owner"], "someone-else");
    let (_, listed) = post(
        &app,
        &format!("{VIEWS}ListSavedViews"),
        &json!({ "route_id": "activity" }),
    )
    .await;
    assert_eq!(
        listed["views"].as_array().map(Vec::len),
        Some(1),
        "{listed}"
    );
    let (status, _) = post(
        &app,
        &format!("{VIEWS}DeleteSavedView"),
        &json!({ "id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &app,
        &format!("{VIEWS}DeleteSavedView"),
        &json!({ "id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
