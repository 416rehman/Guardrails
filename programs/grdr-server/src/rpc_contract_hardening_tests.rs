// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Negative and invariant tests of the descriptor contract: the access trail never evicts the
//! admin trail and works on a standby, `If-Match` holds under concurrent writers and across
//! organisations, conditional retries replay, and cancelled operations stay cancelled.

use super::*;

use grdr_ports::JobState;
use grdr_proto::common::find_method;

const USERS_LIST: &str = "/grdr.api.tenancy.v1alpha1.UserService/ListUsers";

fn scratch_dir(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("grdr-rpc-{name}-{}", uuid::Uuid::new_v4()))
}

pub(super) fn admin_kinds(state: &AppState) -> Vec<String> {
    let store = state.inner.try_read().unwrap();
    state
        .audit_snapshot(&store)
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .collect()
}

#[tokio::test]
async fn sensitive_reads_never_push_an_admin_record_out_of_the_audit_trail() {
    let (state, app) = app();
    let job = enqueue(&state, ALPHA_TENANT, "evidence");
    let cancelled = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/CancelOperation"),
        json!({"name": format!("operations/{job}")}),
        &[],
    )
    .await;
    assert_eq!(cancelled.status, StatusCode::OK, "{}", cancelled.body);
    assert!(admin_kinds(&state).contains(&"operation.cancelled".to_owned()));

    let reads = crate::store::MAX_RETAINED_EVENTS + 20;
    for _ in 0..reads {
        let listed = call(&app, ALPHA_TOK, USERS_LIST, json!({}), &[]).await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    }
    assert_eq!(access_records(&state, ALPHA_TENANT).len(), reads);
    assert!(
        admin_kinds(&state).contains(&"operation.cancelled".to_owned()),
        "the cancellation's audit.admin record outlives any number of reads"
    );
}

#[tokio::test]
async fn a_standby_replica_serves_sensitive_reads_with_their_access_record() {
    let dir = scratch_dir("standby");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), false).unwrap();
    state.storage.as_ref().unwrap().force_standby_for_test();
    let app = app_with(state.clone(), 1024 * 1024);

    let listed = call(&app, ALPHA_TOK, USERS_LIST, json!({}), &[]).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].method, "UserService/ListUsers");

    drop(app);
    drop(state);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mcp_sensitive_reads_record_the_agent_channel_and_the_user() {
    let (state, _app) = app();
    let auth = crate::auth::AuthContext {
        principal_id: "user@alpha.example".into(),
        tenant_id: ALPHA_TENANT.into(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["auditor".to_owned()],
        token_scopes: Some(vec!["mcp:api-read".into(), "account.read".into()]),
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    };
    let spec = find_method(USERS_LIST).unwrap();
    crate::routes::mcp_server::read_dispatch::execute_allowlisted_read_method(
        &state,
        &auth,
        spec,
        &json!({}),
    )
    .await
    .unwrap();
    let records = access_records(&state, ALPHA_TENANT);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].channel, AccessChannel::Mcp);
    assert_eq!(records[0].principal, "user@alpha.example");
}

#[tokio::test]
async fn two_writers_with_one_etag_never_both_succeed() {
    let (_state, app) = app();
    let read = call(&app, ALPHA_TOK, PRIVACY_GET, json!({}), &[]).await;
    let etag = read.body["revision"]["etag"].as_str().unwrap().to_owned();
    let write = |risk: bool| {
        let (app, etag) = (app.clone(), etag.clone());
        async move {
            call(
                &app,
                ALPHA_TOK,
                PRIVACY_UPDATE,
                json!({"userRiskScoring": risk}),
                &[(header::IF_MATCH.as_str(), &etag)],
            )
            .await
        }
    };
    let (first, second) = tokio::join!(write(true), write(false));
    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{} / {}",
        first.body,
        second.body
    );
    let loser = if first.status == StatusCode::CONFLICT {
        &first
    } else {
        &second
    };
    assert_eq!(reason(loser), "ETAG_MISMATCH");
}

#[tokio::test]
async fn an_etag_belongs_to_its_organisation_and_survives_another_organisations_write() {
    let (_state, app) = app();
    let beta = beta_app();
    let alpha = call(&app, ALPHA_TOK, PRIVACY_GET, json!({}), &[]).await;
    let alpha_etag = alpha.body["revision"]["etag"].as_str().unwrap().to_owned();

    let borrowed = call(
        &beta,
        BETA_TOK,
        PRIVACY_UPDATE,
        json!({"userRiskScoring": false}),
        &[(header::IF_MATCH.as_str(), &alpha_etag)],
    )
    .await;
    assert_eq!(reason(&borrowed), "ETAG_MISMATCH", "{}", borrowed.body);

    let beta_write = call(
        &beta,
        BETA_TOK,
        PRIVACY_UPDATE,
        json!({"userRiskScoring": false}),
        &[],
    )
    .await;
    assert_eq!(beta_write.status, StatusCode::OK, "{}", beta_write.body);
    let alpha_write = call(
        &app,
        ALPHA_TOK,
        PRIVACY_UPDATE,
        json!({"userRiskScoring": false}),
        &[(header::IF_MATCH.as_str(), &alpha_etag)],
    )
    .await;
    assert_eq!(
        alpha_write.status,
        StatusCode::OK,
        "another organisation's write leaves this etag current: {}",
        alpha_write.body
    );
}

#[tokio::test]
async fn a_retried_conditional_change_replays_its_first_response() {
    let (_state, app) = app();
    let read = call(&app, ALPHA_TOK, PRIVACY_GET, json!({}), &[]).await;
    let etag = read.body["revision"]["etag"].as_str().unwrap().to_owned();
    let key = uuid::Uuid::new_v4().to_string();
    let headers = [
        (header::IF_MATCH.as_str(), etag.as_str()),
        ("idempotency-key", key.as_str()),
    ];
    let body = json!({"userRiskScoring": false});
    let first = call(&app, ALPHA_TOK, PRIVACY_UPDATE, body.clone(), &headers).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let retry = call(&app, ALPHA_TOK, PRIVACY_UPDATE, body, &headers).await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.body);
    assert_eq!(retry.headers["idempotent-replay"], "true");
    assert_eq!(retry.body, first.body);
}

#[tokio::test]
async fn an_idempotency_key_is_bounded() {
    let (_state, app) = app();
    let long = "k".repeat(129);
    let refused = call(
        &app,
        ALPHA_TOK,
        PRIVACY_UPDATE,
        json!({"userRiskScoring": false}),
        &[("idempotency-key", &long)],
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(reason(&refused), "IDEMPOTENCY_KEY_INVALID");
}

#[tokio::test]
async fn a_cancelled_job_is_never_claimed_and_deliveries_are_never_cancelled() {
    let (state, app) = app();
    let queued = enqueue(&state, ALPHA_TENANT, "never-runs");
    let cancelled = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/CancelOperation"),
        json!({"name": format!("operations/{queued}")}),
        &[],
    )
    .await;
    assert_eq!(cancelled.status, StatusCode::OK, "{}", cancelled.body);
    let ctx = SingleCtx::new(OrgId::new(ALPHA_TENANT).unwrap());
    let claimed = state
        .kv
        .jobs_journal()
        .claim(&ctx, &[], "worker", i64::MAX / 2, 1_000)
        .unwrap();
    assert!(claimed.is_none(), "no worker picks up a cancelled job");
    let read = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/GetOperation"),
        json!({"name": queued}),
        &[],
    )
    .await;
    assert_eq!(read.body["operation"]["state"], "OPERATION_STATE_CANCELLED");

    let delivery = enqueue_kind(&state, ALPHA_TENANT, "siem", "outbox.deliver.siem");
    let refused = call(
        &app,
        ALPHA_TOK,
        &format!("{OPS}/CancelOperation"),
        json!({"name": delivery}),
        &[],
    )
    .await;
    assert_eq!(reason(&refused), "OPERATION_NOT_CANCELLABLE");
    let job = state
        .kv
        .jobs_journal()
        .get_job(&grdr_ports::TenantCtx::Single(ctx), &delivery)
        .unwrap()
        .unwrap();
    assert_eq!(job.state, JobState::Queued);
}

#[tokio::test]
async fn open_waits_are_capped_per_principal() {
    let mut state = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut limits = (*state.limits).clone();
    limits.server.rpc.operation_waits_per_principal = 1;
    state.limits = Arc::new(limits);
    let job = enqueue(&state, ALPHA_TENANT, "slow");
    let app = app_with(state, 1024 * 1024);
    let wait = format!("{OPS}/WaitOperation");
    let held = {
        let (app, wait, job) = (app.clone(), wait.clone(), job.clone());
        tokio::spawn(async move {
            call(
                &app,
                ALPHA_TOK,
                &wait,
                json!({"name": job, "timeoutMs": 1500}),
                &[],
            )
            .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let refused = call(
        &app,
        ALPHA_TOK,
        &wait,
        json!({"name": job, "timeoutMs": 10}),
        &[],
    )
    .await;
    assert_eq!(reason(&refused), "TOO_MANY_OPERATION_WAITS");
    assert_eq!(held.await.unwrap().status, StatusCode::OK);
    let again = call(
        &app,
        ALPHA_TOK,
        &wait,
        json!({"name": job, "timeoutMs": 10}),
        &[],
    )
    .await;
    assert_eq!(
        again.status,
        StatusCode::OK,
        "a finished wait frees its slot"
    );
}
