// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Replicas laid out the way the `ha` and `distributed` profiles deploy them: each with its own
//! state directory, so leases stay on the replica that issued them, sharing only the ledger.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use grdr_crypto::SigningKeypair;
use grdr_identity::jwt_keys::TokenKeyRing;
use grdr_ports::TokenUseRepo;
use grdr_rel_sqlite::SqliteRelationalStore;
use jiff::Timestamp;
use uuid::Uuid;

use crate::federation::FederationState;
use crate::federation::ledger::TokenUseLedger;
use crate::federation::mcp_access::ResourceTokenError;
use crate::routes;
use crate::store::{AppState, StorageBackend};

use super::ledger_tests::{TempDirGuard, make_jag, setup_tenant_fixtures};
use super::tests::{send_json, test_security_config};

const MCP_RESOURCE: &str = "https://mcp.vendor.example/api";

struct Replica {
    fed: FederationState,
    app: axum::Router,
}

fn replica(state_dir: &Path, ledger_db: &Path) -> Replica {
    fs::create_dir_all(state_dir).expect("mkdir state dir");
    let state =
        AppState::init(StorageBackend::Disk(state_dir.to_path_buf()), false).expect("init disk");
    let mut fed = FederationState::try_new(
        state.clone(),
        FederationState::TEST_PUBLIC_URL.to_owned(),
        None,
    )
    .expect("federation state");
    let shared: Arc<dyn TokenUseRepo + Send + Sync> =
        Arc::new(SqliteRelationalStore::open(ledger_db).expect("open shared ledger"));
    fed.ledger = TokenUseLedger::with_ports(shared, state.kv.jobs_port(), &state.limits);
    let app = routes::build_console_router_with_federation(
        state,
        None,
        test_security_config(),
        fed.clone(),
    );
    Replica { fed, app }
}

async fn issue_access_token(issuer: &Replica, idp_ring: &TokenKeyRing, jti: &str) -> String {
    let now_sec = Timestamp::now().as_second();
    let jag = make_jag(
        idp_ring,
        FederationState::TEST_PUBLIC_URL,
        jti,
        "agi_rep_1",
        now_sec,
    );
    let (status, body) = send_json(
        &issuer.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": jag,
            "resource": MCP_RESOURCE
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body["access_token"]
        .as_str()
        .expect("access token")
        .to_owned()
}

async fn revoke_on(replica: &Replica, scope: &str, target_id: &str) -> serde_json::Value {
    let (status, body) = send_json(
        &replica.app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RevokeLease",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({ "scope": scope, "target_id": target_id })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    body
}

async fn session_of(replica: &Replica, access_token_count: usize) -> String {
    let rt = replica.fed.runtime.read().await;
    let leases = &rt.tenant("org-default").expect("tenant").leases;
    assert_eq!(leases.len(), access_token_count);
    leases
        .last()
        .map(|lease| lease.session_id.clone())
        .expect("lease")
}

#[tokio::test]
async fn a_revocation_on_one_replica_refuses_a_token_whose_lease_lives_on_another() {
    let dir = std::env::temp_dir().join(format!("grdr-fed-ha-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).expect("mkdir");
    let _guard = TempDirGuard(dir.clone());
    let ledger_db = dir.join("shared-ledger.db");
    let issuing = replica(&dir.join("replica-b"), &ledger_db);
    let revoking = replica(&dir.join("replica-a"), &ledger_db);

    let idp_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("idp")));
    let ssf_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ssf")));
    setup_tenant_fixtures(&issuing.app, &issuing.fed, &idp_ring, &ssf_ring).await;
    let resources = vec![MCP_RESOURCE.to_owned()];

    let by_session = issue_access_token(&issuing, &idp_ring, "jag-ha-session").await;
    let session_id = session_of(&issuing, 1).await;
    assert!(
        issuing
            .fed
            .verify_resource_token(&by_session, &resources)
            .await
            .is_ok()
    );

    // Replica A has never seen the lease: it revokes nothing locally but records the session.
    let body = revoke_on(&revoking, "session", &session_id).await;
    assert_eq!(body["revoked_leases"], 0);
    assert_eq!(
        issuing
            .fed
            .verify_resource_token(&by_session, &resources)
            .await
            .unwrap_err(),
        ResourceTokenError::Revoked
    );
    let (txn_status, _) = send_json(
        &issuing.app,
        "POST",
        "/oauth2/transaction-token",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "subject_token": by_session,
            "audience": MCP_RESOURCE,
            "purpose": "mcp:read",
            "tctx": {},
            "rctx": {}
        })),
    )
    .await;
    assert_eq!(txn_status, StatusCode::FORBIDDEN);

    // A token from another session stays valid until its sponsor is revoked on replica A.
    let by_sponsor = issue_access_token(&issuing, &idp_ring, "jag-ha-sponsor").await;
    assert_ne!(session_of(&issuing, 2).await, session_id);
    assert!(
        issuing
            .fed
            .verify_resource_token(&by_sponsor, &resources)
            .await
            .is_ok()
    );
    revoke_on(&revoking, "principal", "usr_alice").await;
    assert_eq!(
        issuing
            .fed
            .verify_resource_token(&by_sponsor, &resources)
            .await
            .unwrap_err(),
        ResourceTokenError::Revoked
    );
}

/// A replica whose clock runs behind still finds a consumed record after the pruner, on a
/// correct clock, has passed the token's expiry.
#[tokio::test]
async fn a_lagging_replica_still_refuses_a_replay_after_pruning() {
    let state = AppState::init(StorageBackend::Memory, false).expect("memory");
    let ledger = TokenUseLedger::with_ports(
        state.kv.token_use_repo(),
        state.kv.jobs_port(),
        &state.limits,
    );
    let skew = ledger.max_skew_secs();
    assert!(skew > 5);
    let (org, iss) = ("org-default", "https://idp.example.test");
    let exp = Timestamp::now().as_second().saturating_add(30);

    ledger
        .consume_id_jag(
            org,
            "agi_rep_1",
            iss,
            "jag-skew",
            exp,
            exp.saturating_sub(10),
        )
        .await
        .expect("first use");
    ledger
        .prune_expired_once(exp.saturating_add(5).saturating_mul(1_000))
        .expect("prune")
        .expect("prune lease");

    // The lagging replica still sees the assertion as unexpired, so it must find the record.
    let lagging_now = exp.saturating_sub(1);
    let replay = ledger
        .consume_id_jag(org, "agi_rep_1", iss, "jag-skew", exp, lagging_now)
        .await
        .expect_err("replay on a lagging clock");
    assert_eq!(replay.into_response().status(), StatusCode::FORBIDDEN);

    // Past the skew allowance the record is pruned like any other.
    ledger
        .prune_expired_once(exp.saturating_add(skew).saturating_mul(1_000))
        .expect("prune")
        .expect("prune lease");
    ledger
        .consume_id_jag(org, "agi_rep_1", iss, "jag-skew", exp, lagging_now)
        .await
        .expect("record pruned after the skew allowance");
}
