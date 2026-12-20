// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures_util::{Stream, StreamExt};
use tower::ServiceExt;

use grdr_model::live_topic::LiveTopic;

use super::live::{LiveHub, LiveScope};
use super::{AppState, StorageBackend};
use crate::access::perm;
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};
use crate::rpc::live_sse::{live_event_stream, sse_response};

const ORG_A: &str = "org-a";
const ORG_B: &str = "org-b";
const FRAME_WAIT: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(150);

fn state_with(channel_capacity: usize, retention_window: usize) -> AppState {
    let mut state = AppState::init(StorageBackend::Memory, false).expect("init");
    let mut limits = state.limits.server.live_stream;
    limits.channel_capacity = channel_capacity;
    limits.retention_window = retention_window;
    state.live = Arc::new(LiveHub::new(limits).expect("live hub"));
    state
}

fn principal(org: &str, plane: AuthPlane) -> AuthContext {
    let roles = match plane {
        AuthPlane::Operator => vec!["platform-operator".into()],
        AuthPlane::Console | AuthPlane::Device => vec!["owner".into()],
    };
    AuthContext {
        principal_id: format!("acc_{org}"),
        tenant_id: org.into(),
        plane,
        kind: PrincipalKind::Person,
        roles,
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    }
}

fn policy_event(state: &AppState, org: &str, summary: &str) {
    state.emit_live(
        org,
        perm::POLICY_READ,
        LiveTopic::PolicyChanged,
        summary.into(),
        None,
    );
}

fn org_stream(
    state: &AppState,
    org: &str,
    last_seen: Option<String>,
) -> impl Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin {
    let stream = live_event_stream(
        state.clone(),
        principal(org, AuthPlane::Console),
        LiveScope::Organisation(org.into()),
        last_seen,
    );
    sse_response(state, stream).into_body().into_data_stream()
}

async fn frame(
    stream: &mut (impl Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin),
) -> String {
    let bytes = tokio::time::timeout(FRAME_WAIT, stream.next())
        .await
        .expect("a frame arrives")
        .expect("the stream is open")
        .expect("the frame reads");
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

async fn nothing_more(
    stream: &mut (impl Stream<Item = Result<axum::body::Bytes, axum::Error>> + Unpin),
) {
    assert!(
        tokio::time::timeout(QUIET, stream.next()).await.is_err(),
        "no further frame is expected"
    );
}

#[tokio::test]
async fn a_reconnecting_client_receives_the_events_after_its_cursor_in_order() {
    let state = state_with(64, 64);
    for n in 1..=4 {
        policy_event(&state, ORG_A, &format!("change {n}"));
    }
    let mut stream = org_stream(&state, ORG_A, Some(state.live.cursor(1)));
    for n in 2..=4 {
        let text = frame(&mut stream).await;
        assert!(
            text.contains(&format!("id: {}", state.live.cursor(n))),
            "{text}"
        );
        assert!(text.contains(&format!("change {n}")), "{text}");
    }
    nothing_more(&mut stream).await;
    policy_event(&state, ORG_A, "change 5");
    assert!(frame(&mut stream).await.contains("change 5"));
}

#[tokio::test]
async fn a_cursor_older_than_the_window_gets_a_resync_then_follows_the_stream() {
    let state = state_with(16, 16);
    for n in 1..=40 {
        policy_event(&state, ORG_A, &format!("change {n}"));
    }
    let mut stream = org_stream(&state, ORG_A, Some(state.live.cursor(2)));
    let text = frame(&mut stream).await;
    assert!(text.contains("\"topic\":\"resync\""), "{text}");
    assert!(
        text.contains(&format!("id: {}", state.live.cursor(40))),
        "{text}"
    );
    nothing_more(&mut stream).await;
    policy_event(&state, ORG_A, "change 41");
    assert!(frame(&mut stream).await.contains("change 41"));
}

#[tokio::test]
async fn a_cursor_from_another_run_of_the_server_gets_a_resync() {
    let state = state_with(64, 64);
    policy_event(&state, ORG_A, "change 1");
    for stale in ["1-1", "not-a-cursor", "9999-0"] {
        let mut stream = org_stream(&state, ORG_A, Some(stale.into()));
        let text = frame(&mut stream).await;
        assert!(text.contains("\"topic\":\"resync\""), "{stale}: {text}");
    }
}

#[tokio::test]
async fn a_subscriber_that_falls_behind_is_told_to_resync() {
    let state = state_with(16, 64);
    let mut slow = org_stream(&state, ORG_A, None);
    for n in 1..=40 {
        policy_event(&state, ORG_A, &format!("change {n}"));
    }
    let text = frame(&mut slow).await;
    assert!(text.contains("\"topic\":\"resync\""), "{text}");
    assert!(
        text.contains(&format!("id: {}", state.live.cursor(40))),
        "{text}"
    );
    nothing_more(&mut slow).await;
    policy_event(&state, ORG_A, "change 41");
    assert!(frame(&mut slow).await.contains("change 41"));
}

#[tokio::test]
async fn each_organisation_sees_only_its_own_events_live_and_on_replay() {
    let state = state_with(64, 64);
    let mut live_a = org_stream(&state, ORG_A, None);
    let mut live_b = org_stream(&state, ORG_B, None);
    policy_event(&state, ORG_A, "a policy change");
    policy_event(&state, ORG_B, "b policy change");
    policy_event(&state, ORG_A, "a second change");

    let first = frame(&mut live_a).await;
    assert!(
        first.contains("a policy change") && first.contains(ORG_A),
        "{first}"
    );
    assert!(frame(&mut live_a).await.contains("a second change"));
    nothing_more(&mut live_a).await;
    let only_b = frame(&mut live_b).await;
    assert!(only_b.contains("b policy change"), "{only_b}");
    nothing_more(&mut live_b).await;

    let mut replay = org_stream(&state, ORG_A, Some(state.live.cursor(0)));
    let replayed = [frame(&mut replay).await, frame(&mut replay).await].join("\n");
    assert!(replayed.contains("a policy change") && replayed.contains("a second change"));
    assert!(!replayed.contains("b policy change"));
    nothing_more(&mut replay).await;
}

#[tokio::test]
async fn an_event_the_principal_may_not_read_is_not_delivered() {
    let state = state_with(64, 64);
    let mut stream = org_stream(&state, ORG_A, None);
    state.emit_live(
        "org-a",
        "no.such.permission",
        LiveTopic::PolicyChanged,
        "hidden".into(),
        None,
    );
    policy_event(&state, ORG_A, "visible");
    let text = frame(&mut stream).await;
    assert!(
        text.contains("visible") && !text.contains("hidden"),
        "{text}"
    );
}

#[tokio::test]
async fn operator_events_stay_on_the_operator_stream() {
    let state = state_with(64, 64);
    let mut operator = sse_response(
        &state,
        live_event_stream(
            state.clone(),
            principal("operator-realm", AuthPlane::Operator),
            LiveScope::Operator,
            None,
        ),
    )
    .into_body()
    .into_data_stream();
    let mut organisation = org_stream(&state, ORG_A, None);
    state.emit_operator_live(LiveTopic::OperatorStateUpdated, "config applied".into());
    policy_event(&state, ORG_A, "tenant change");
    assert!(frame(&mut operator).await.contains("config applied"));
    nothing_more(&mut operator).await;
    assert!(frame(&mut organisation).await.contains("tenant change"));
    nothing_more(&mut organisation).await;
}

#[test]
fn a_ticket_belongs_to_the_organisation_and_plane_that_requested_it() {
    let state = state_with(64, 64);
    let issued = state
        .live
        .issue_ticket(principal(ORG_A, AuthPlane::Console))
        .expect("ticket");
    assert!(
        state
            .live
            .consume_ticket(&issued.ticket, AuthPlane::Operator)
            .is_none()
    );

    let issued = state
        .live
        .issue_ticket(principal(ORG_A, AuthPlane::Console))
        .expect("ticket");
    let grant = state
        .live
        .consume_ticket(&issued.ticket, AuthPlane::Console)
        .expect("grant");
    assert_eq!(grant.scope, LiveScope::Organisation(ORG_A.into()));
    assert_eq!(grant.auth.tenant_id, ORG_A);
    assert!(
        state
            .live
            .consume_ticket(&issued.ticket, AuthPlane::Console)
            .is_none()
    );
}

#[test]
fn a_device_principal_cannot_obtain_a_ticket() {
    let state = state_with(64, 64);
    assert!(
        state
            .live
            .issue_ticket(principal(ORG_A, AuthPlane::Device))
            .is_err()
    );
}

#[tokio::test]
async fn the_stream_endpoint_refuses_a_request_without_a_valid_ticket_before_subscribing() {
    let state = state_with(64, 64);
    let router = crate::routes::build_router(state.clone(), None);
    let path = "/grdr.api.overview.v1alpha1.OverviewService/LiveEvents";
    for uri in [path.to_owned(), format!("{path}?ticket=forged")] {
        let response = router
            .clone()
            .oneshot(Request::get(&uri).body(Body::empty()).expect("request"))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
    }
    assert_eq!(state.live.subscriber_count(), 0);

    let issued = state
        .live
        .issue_ticket(principal(ORG_A, AuthPlane::Console))
        .expect("ticket");
    let uri = format!("{path}?ticket={}", issued.ticket);
    let opened = router
        .clone()
        .oneshot(Request::get(&uri).body(Body::empty()).expect("request"))
        .await
        .expect("response");
    assert_eq!(opened.status(), StatusCode::OK);
    let reused = router
        .oneshot(Request::get(&uri).body(Body::empty()).expect("request"))
        .await
        .expect("response");
    assert_eq!(reused.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn operator_principal_without_deployment_read_receives_no_operator_events() {
    let state = state_with(64, 64);
    let mut unauthorized = principal("operator-realm", AuthPlane::Operator);
    unauthorized.roles = vec!["owner".into()];
    let mut stream = sse_response(
        &state,
        live_event_stream(state.clone(), unauthorized, LiveScope::Operator, None),
    )
    .into_body()
    .into_data_stream();
    state.emit_operator_live(LiveTopic::OperatorStateUpdated, "secret-op-state".into());
    nothing_more(&mut stream).await;
}

#[test]
fn ticket_caps_and_eviction_are_isolated_per_org_and_plane() {
    let state = state_with(64, 64);
    let mut limits = state.limits.server.live_stream;
    limits.max_outstanding_tickets = 2;
    let hub = LiveHub::new(limits).expect("live hub");

    let a1 = hub
        .issue_ticket(principal(ORG_A, AuthPlane::Console))
        .expect("a1");
    let a2 = hub
        .issue_ticket(principal(ORG_A, AuthPlane::Console))
        .expect("a2");
    let op1 = hub
        .issue_ticket(principal("operator-realm", AuthPlane::Operator))
        .expect("op1");
    let b1 = hub
        .issue_ticket(principal(ORG_B, AuthPlane::Console))
        .expect("b1");
    let b2 = hub
        .issue_ticket(principal(ORG_B, AuthPlane::Console))
        .expect("b2");
    let b3 = hub
        .issue_ticket(principal(ORG_B, AuthPlane::Console))
        .expect("b3");
    let b4 = hub
        .issue_ticket(principal(ORG_B, AuthPlane::Console))
        .expect("b4");

    assert!(
        hub.consume_ticket(&a1.ticket, AuthPlane::Operator)
            .is_none()
    );
    assert!(
        hub.consume_ticket(&op1.ticket, AuthPlane::Console)
            .is_none()
    );
    assert!(hub.consume_ticket(&b1.ticket, AuthPlane::Console).is_none());
    assert!(hub.consume_ticket(&b2.ticket, AuthPlane::Console).is_none());
    assert!(hub.consume_ticket(&b3.ticket, AuthPlane::Console).is_some());
    assert!(hub.consume_ticket(&b4.ticket, AuthPlane::Console).is_some());
    assert!(hub.consume_ticket(&a1.ticket, AuthPlane::Console).is_some());
    assert!(hub.consume_ticket(&a2.ticket, AuthPlane::Console).is_some());
    assert!(
        hub.consume_ticket(&op1.ticket, AuthPlane::Operator)
            .is_some()
    );
}

#[tokio::test]
async fn bursting_one_org_does_not_lag_another_org_or_operator() {
    let state = state_with(4, 4);
    let mut live_a = org_stream(&state, ORG_A, None);
    let mut live_b = org_stream(&state, ORG_B, None);
    let mut operator = sse_response(
        &state,
        live_event_stream(
            state.clone(),
            principal("operator-realm", AuthPlane::Operator),
            LiveScope::Operator,
            None,
        ),
    )
    .into_body()
    .into_data_stream();

    for n in 1..=20 {
        policy_event(&state, ORG_A, &format!("burst {n}"));
    }
    policy_event(&state, ORG_B, "steady b");
    state.emit_operator_live(LiveTopic::OperatorStateUpdated, "steady operator".into());

    assert!(frame(&mut live_a).await.contains("\"topic\":\"resync\""));
    let b_frame = frame(&mut live_b).await;
    assert!(
        b_frame.contains("steady b") && !b_frame.contains("resync"),
        "{b_frame}"
    );
    let op_frame = frame(&mut operator).await;
    assert!(
        op_frame.contains("steady operator") && !op_frame.contains("resync"),
        "{op_frame}"
    );
}

#[test]
fn dead_org_channels_are_cleaned_up_on_publish() {
    let state = state_with(16, 16);
    let sub_a = state
        .live
        .subscribe(&LiveScope::Organisation(ORG_A.into()), None);
    assert_eq!(state.live.org_channel_count(), 1);
    assert_eq!(state.live.subscriber_count(), 1);
    drop(sub_a);
    policy_event(&state, ORG_A, "after close");
    assert_eq!(state.live.org_channel_count(), 0);
    assert_eq!(state.live.subscriber_count(), 0);

    let sub_b = state
        .live
        .subscribe(&LiveScope::Organisation(ORG_B.into()), None);
    drop(sub_b);
    let _sub_a = state
        .live
        .subscribe(&LiveScope::Organisation(ORG_A.into()), None);
    assert_eq!(state.live.org_channel_count(), 1);
    assert_eq!(state.live.subscriber_count(), 1);
}

#[test]
fn epoch_is_random_hex_and_tickets_are_stored_hashed() {
    let state = state_with(16, 16);
    let other = LiveHub::new(state.limits.server.live_stream).expect("other hub");
    assert_eq!(state.live.epoch().len(), 32);
    assert!(state.live.epoch().bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(state.live.epoch(), other.epoch());

    let console_ticket = state
        .live
        .issue_ticket(principal(ORG_A, AuthPlane::Console))
        .expect("console ticket");
    let operator_ticket = state
        .live
        .issue_ticket(principal("operator-realm", AuthPlane::Operator))
        .expect("operator ticket");
    for raw in [&console_ticket.ticket, &operator_ticket.ticket] {
        assert!(!state.live.has_raw_ticket(raw));
        assert!(state.live.has_hashed_ticket(raw));
    }
}

#[tokio::test]
async fn sse_and_issue_live_ticket_prevent_caching_and_idempotency_replay() {
    let state = state_with(16, 16);
    let sse = sse_response(
        &state,
        live_event_stream(
            state.clone(),
            principal(ORG_A, AuthPlane::Console),
            LiveScope::Organisation(ORG_A.into()),
            None,
        ),
    );
    assert_eq!(sse.headers()[axum::http::header::CACHE_CONTROL], "no-store");
    assert_eq!(sse.headers()["x-accel-buffering"], "no");

    let console_router = crate::routes::build_console_router_with_security(
        state.clone(),
        None,
        crate::auth::ServerSecurityConfig {
            api_token: Some("console-tok-test-value-123456".into()),
            ..Default::default()
        },
    );
    let operator_router = crate::routes::build_operator_router_with_security(
        state,
        None,
        crate::auth::ServerSecurityConfig {
            operator_token: Some("operator-tok-test-value-123456".into()),
            ..Default::default()
        },
    );

    for (router, path, token) in [
        (
            console_router,
            crate::rpc::contract::CONSOLE_ISSUE_LIVE_TICKET_PATH,
            "console-tok-test-value-123456",
        ),
        (
            operator_router,
            crate::rpc::contract::OPERATOR_ISSUE_LIVE_TICKET_PATH,
            "operator-tok-test-value-123456",
        ),
    ] {
        let mut issued = Vec::new();
        for _ in 0..2 {
            let response = router
                .clone()
                .oneshot(
                    Request::post(path)
                        .header(axum::http::header::CONTENT_TYPE, "application/json")
                        .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
                        .header(crate::rpc::contract::IDEMPOTENCY_KEY_HEADER, "same-key-1")
                        .body(Body::from("{}"))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            assert_eq!(
                response.headers()[axum::http::header::CACHE_CONTROL],
                "no-store",
                "{path}"
            );
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .expect("body");
            let json: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
            issued.push(json["ticket"].as_str().expect("ticket").to_owned());
        }
        assert_ne!(issued[0], issued[1], "{path} must not replay tickets");
    }
}
