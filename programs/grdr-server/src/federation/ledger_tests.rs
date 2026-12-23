// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use grdr_crypto::SigningKeypair;
use grdr_identity::jwt_keys::TokenKeyRing;
use grdr_identity::standards_adapters::{
    ID_JAG_TYP_V06, IdJagClaims, SecurityEventKind, SetSubjectIdentifier,
    build_security_event_token,
};
use grdr_ports::{LeaseAcquireOutcome, LeaseState, OrgId, SingleCtx, TokenUseKind};
use grdr_rel_sqlite::SqliteRelationalStore;
use jiff::Timestamp;
use tokio::sync::Barrier;
use uuid::Uuid;

use crate::federation::FederationState;
use crate::federation::idp_connection::issue_credential_for_test;
use crate::federation::ledger::{TOKEN_USE_PRUNE_LEASE, TokenUseLedger};
use crate::federation::ledger_revocation::{AccessTokenCheck, TokenBinding};
use crate::federation::mcp_access::ResourceTokenError;
use crate::federation::types::FEDERATION_STATE_FILENAME;
use crate::routes;
use crate::store::{AppState, StorageBackend};

use super::runtime::test_limits;
use super::tests::{dpop_header, send_json, test_security_config};

pub(super) struct TempDirGuard(pub(super) PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_disk_federation(dir: &Path) -> (AppState, FederationState, axum::Router) {
    let state = AppState::init(StorageBackend::Disk(dir.to_path_buf()), false).expect("init disk");
    let (fed, app) = federation_replica(&state);
    (state, fed, app)
}

/// A second server instance on the same store: its own federation runtime and router, sharing
/// only what the store shares, the way replicas share one database.
pub(super) fn federation_replica(state: &AppState) -> (FederationState, axum::Router) {
    let fed = FederationState::try_new(
        state.clone(),
        FederationState::TEST_PUBLIC_URL.to_owned(),
        test_limits(),
    )
    .expect("federation state");
    let app = routes::build_console_router_with_federation(
        state.clone(),
        None,
        test_security_config(),
        fed.clone(),
    );
    (fed, app)
}

pub(super) fn make_jag(
    idp_ring: &TokenKeyRing,
    issuer: &str,
    jti: &str,
    agi_id: &str,
    now_sec: i64,
) -> String {
    let claims = IdJagClaims {
        iss: "https://idp.example.test".into(),
        sub: "usr_alice".into(),
        aud: issuer.to_owned(),
        resource: "https://mcp.vendor.example/api".into(),
        client_id: "cli_replica_test".into(),
        jti: jti.into(),
        iat: now_sec,
        exp: now_sec.saturating_add(300),
        scope: "mcp:read".into(),
        spiffe_id: Some(format!("spiffe://org-default/agi/{agi_id}")),
    };
    idp_ring
        .sign_jwt(ID_JAG_TYP_V06, &claims)
        .expect("sign jag")
}

fn make_set(
    ssf_ring: &TokenKeyRing,
    issuer: &str,
    jti: &str,
    subject: &str,
    now: Timestamp,
) -> String {
    let mut set_tok = build_security_event_token(
        "https://idp.example.test",
        issuer,
        jti,
        SecurityEventKind::CaepAssuranceLevelChange,
        &SetSubjectIdentifier {
            format: "iss_sub".into(),
            iss: Some("https://idp.example.test".into()),
            sub: subject.into(),
        },
        Some("AL3"),
        now,
    );
    set_tok.iat = now.as_second();
    ssf_ring
        .sign_jwt("secevent+jwt", &set_tok)
        .expect("sign set")
}

pub(super) async fn setup_tenant_fixtures(
    app: &axum::Router,
    fed: &FederationState,
    idp_ring: &TokenKeyRing,
    ssf_ring: &TokenKeyRing,
) {
    let credential = issue_credential_for_test(&fed.app, "org-default").await;
    let (st_scim, _) = send_json(
        app,
        "POST",
        "/scim/v2/Users",
        Some(credential.as_str()),
        &[],
        Some(serde_json::json!({
            "externalId": "usr_alice",
            "userName": "alice@default.test",
            "displayName": "Alice"
        })),
    )
    .await;
    assert_eq!(st_scim, StatusCode::CREATED);

    let (st_inst, _) = send_json(
        app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "local_agi_id": "agi_rep_1",
            "org_id": "org-default",
            "aid_id": "aid_rep",
            "display_name": "Replica Agent",
            "sponsor_id": "usr_alice",
            "assurance_level": "AL3"
        })),
    )
    .await;
    assert_eq!(st_inst, StatusCode::OK);
    let _ = fed.runtime.read().await;

    let (st_idp, _) = send_json(
        app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "kind": "idp_jag",
            "jwk": idp_ring.active_jwk(),
            "issuer_url": "https://idp.example.test"
        })),
    )
    .await;
    assert_eq!(st_idp, StatusCode::OK);

    let (st_ssf, _) = send_json(
        app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "kind": "ssf_transmitter",
            "jwk": ssf_ring.active_jwk(),
            "issuer_url": "https://idp.example.test"
        })),
    )
    .await;
    assert_eq!(st_ssf, StatusCode::OK);
}

#[tokio::test]
async fn cross_replica_one_time_tokens_revocations_restart_and_pruning() {
    let dir = std::env::temp_dir().join(format!("grdr-fed-repl-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).expect("mkdir");
    let _guard = TempDirGuard(dir.clone());

    let idp_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("idp")));
    let ssf_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ssf")));
    let dpop_kp = SigningKeypair::generate().expect("dpop");
    let issuer = FederationState::TEST_PUBLIC_URL.to_owned();
    let tok = Some("console-secret");
    let now = Timestamp::now();
    let now_sec = now.as_second();

    let (store, fed_a, app_a) = open_disk_federation(&dir);
    setup_tenant_fixtures(&app_a, &fed_a, &idp_ring, &ssf_ring).await;

    // Both replicas share one state directory here, so B loads this lease from A's snapshot.
    // ledger_ha_tests covers replicas with their own state directories, as ha deploys them.
    let preboot_jag = make_jag(&idp_ring, &issuer, "jag-preboot", "agi_rep_1", now_sec);
    let (st_pre, pre_body) = send_json(
        &app_a,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": preboot_jag,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_pre, StatusCode::OK);
    let pre_jwt = pre_body["access_token"]
        .as_str()
        .expect("pre jwt")
        .to_owned();

    let (fed_b, app_b) = federation_replica(&store);
    assert_ne!(fed_a.ledger.holder_id(), fed_b.ledger.holder_id());

    let mcp_res = vec!["https://mcp.vendor.example/api".to_owned()];
    assert!(
        fed_b
            .verify_resource_token(&pre_jwt, &mcp_res)
            .await
            .is_ok()
    );

    // ID-JAG assertion consumed on replica A is refused on replica B.
    let cross_jag = make_jag(&idp_ring, &issuer, "jag-cross-1", "agi_rep_1", now_sec);
    let (st_jag_a, _) = send_json(
        &app_a,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": cross_jag,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_jag_a, StatusCode::OK);
    let (st_jag_b, _) = send_json(
        &app_b,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": cross_jag,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_jag_b, StatusCode::FORBIDDEN);

    // DPoP proof consumed on replica A is refused on replica B even with a fresh ID-JAG.
    let tok_url = format!("{issuer}/oauth2/token");
    let dpop_cross = dpop_header(&dpop_kp, "POST", &tok_url, None, "dpop-cross-1");
    let jag_dpop_a = make_jag(&idp_ring, &issuer, "jag-cross-dpop-a", "agi_rep_1", now_sec);
    let jag_dpop_b = make_jag(&idp_ring, &issuer, "jag-cross-dpop-b", "agi_rep_1", now_sec);
    let (st_dpop_a, _) = send_json(
        &app_a,
        "POST",
        "/oauth2/token",
        None,
        &[("DPoP", &dpop_cross)],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": jag_dpop_a,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_dpop_a, StatusCode::OK);
    let (st_dpop_b, _) = send_json(
        &app_b,
        "POST",
        "/oauth2/token",
        None,
        &[("DPoP", &dpop_cross)],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": jag_dpop_b,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_dpop_b, StatusCode::UNAUTHORIZED);

    // SSF SET consumed on replica A is refused on replica B.
    let ssf_jwt = make_set(&ssf_ring, &issuer, "set-cross-1", "agi_rep_1", now);
    let (st_ssf_a, _) = send_json(
        &app_a,
        "POST",
        "/ssf/events",
        tok,
        &[],
        Some(serde_json::json!({ "set": ssf_jwt })),
    )
    .await;
    assert_eq!(st_ssf_a, StatusCode::OK);
    let (st_ssf_b, _) = send_json(
        &app_b,
        "POST",
        "/ssf/events",
        tok,
        &[],
        Some(serde_json::json!({ "set": ssf_jwt })),
    )
    .await;
    assert_eq!(st_ssf_b, StatusCode::FORBIDDEN);

    // JTI revoked on replica A is refused on replica B immediately.
    let (st_rev_a, _) = send_json(
        &app_a,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RevokeLease",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({ "scope": "instance", "target_id": "agi_rep_1" })),
    )
    .await;
    assert_eq!(st_rev_a, StatusCode::OK);
    assert_eq!(
        fed_b
            .verify_resource_token(&pre_jwt, &mcp_res)
            .await
            .unwrap_err(),
        ResourceTokenError::Revoked
    );
    let (st_txn_b, _) = send_json(
        &app_b,
        "POST",
        "/oauth2/transaction-token",
        tok,
        &[],
        Some(serde_json::json!({
            "subject_token": pre_jwt,
            "audience": "https://mcp.vendor.example/api",
            "purpose": "mcp:read",
            "tctx": {},
            "rctx": {}
        })),
    )
    .await;
    assert_eq!(st_txn_b, StatusCode::FORBIDDEN);

    // The snapshot holds tenants only; used and revoked ids live in the ledger.
    let sealed = fs::read_to_string(dir.join(FEDERATION_STATE_FILENAME)).expect("snapshot");
    let snap_key = fed_a.runtime.read().await.snapshot_key.clone();
    let plain = grdr_crypto::open_token(
        &snap_key,
        super::persist::SNAPSHOT_DOMAIN,
        b"snapshot",
        sealed.trim(),
    )
    .expect("open snapshot");
    let snap_json: serde_json::Value = serde_json::from_slice(&plain).expect("parse snapshot");
    let snap_obj = snap_json.as_object().expect("snapshot object");
    assert!(snap_obj.contains_key("tenants"));
    assert_eq!(snap_obj.len(), 1);

    // Restart server against the same persistent store: consumed IDs and revocations persist.
    drop(app_a);
    drop(fed_a);
    drop(app_b);
    drop(fed_b);
    drop(store);

    let (st_c, fed_c, app_c) = open_disk_federation(&dir);
    assert_eq!(
        fed_c
            .verify_resource_token(&pre_jwt, &mcp_res)
            .await
            .unwrap_err(),
        ResourceTokenError::Revoked
    );
    let (st_jag_c, _) = send_json(
        &app_c,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": cross_jag,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_jag_c, StatusCode::FORBIDDEN);
    let (st_ssf_c, _) = send_json(
        &app_c,
        "POST",
        "/ssf/events",
        tok,
        &[],
        Some(serde_json::json!({ "set": ssf_jwt })),
    )
    .await;
    assert_eq!(st_ssf_c, StatusCode::FORBIDDEN);
    let jag_dpop_c = make_jag(&idp_ring, &issuer, "jag-cross-dpop-c", "agi_rep_1", now_sec);
    let (st_dpop_c, _) = send_json(
        &app_c,
        "POST",
        "/oauth2/token",
        None,
        &[("DPoP", &dpop_cross)],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": jag_dpop_c,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_dpop_c, StatusCode::UNAUTHORIZED);

    // Lease-held expiry pruning skips on contention and deletes expired rows after expiry.
    let prune_ctx = SingleCtx::new(OrgId::new("org-default").expect("org"));
    fed_c
        .ledger
        .repo()
        .consume_token_use(
            &prune_ctx,
            TokenUseKind::IdJag,
            "short-lived-prune-test",
            now_sec.saturating_add(5),
            now_sec,
        )
        .expect("seed short");
    fed_c
        .ledger
        .repo()
        .consume_token_use(
            &prune_ctx,
            TokenUseKind::IdJag,
            "long-lived-prune-test",
            now_sec.saturating_add(3_600),
            now_sec,
        )
        .expect("seed long");

    let expired_ms = now_sec.saturating_add(20).saturating_mul(1_000);
    let lease_outcome = st_c
        .kv
        .jobs_port()
        .acquire_lease(
            TOKEN_USE_PRUNE_LEASE,
            "contending-replica",
            expired_ms,
            30_000,
        )
        .expect("acquire lease");
    let fence = match lease_outcome {
        LeaseAcquireOutcome::Acquired(rec) => match rec.state {
            LeaseState::Held { fence, .. } => fence,
            other => panic!("unexpected lease state: {other:?}"),
        },
        LeaseAcquireOutcome::Contended { .. } => panic!("expected uncontended lease"),
    };
    assert_eq!(
        fed_c
            .ledger
            .prune_expired_once(expired_ms)
            .expect("contended skip"),
        None
    );
    st_c.kv
        .jobs_port()
        .release_lease(TOKEN_USE_PRUNE_LEASE, "contending-replica", fence)
        .expect("release lease");

    let pruned = fed_c
        .ledger
        .prune_expired_once(expired_ms)
        .expect("prune after release")
        .expect("lease acquired");
    assert!(pruned >= 1);
    assert!(
        !fed_c
            .ledger
            .repo()
            .is_token_use_active(
                &prune_ctx,
                TokenUseKind::IdJag,
                "short-lived-prune-test",
                now_sec,
            )
            .expect("check short gone")
    );
    assert!(
        fed_c
            .ledger
            .repo()
            .is_token_use_active(
                &prune_ctx,
                TokenUseKind::IdJag,
                "long-lived-prune-test",
                now_sec.saturating_add(20),
            )
            .expect("check long kept")
    );
}

/// Two ledgers on separate connections to one database file, each with its own rate limiter,
/// stand for two server processes sharing a database.
#[tokio::test]
async fn two_store_handles_on_one_database_share_token_uses_and_revocations() {
    let dir = std::env::temp_dir().join(format!("grdr-fed-handles-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).expect("mkdir");
    let _guard = TempDirGuard(dir.clone());
    let file = dir.join("token-ledger.db");
    let app = AppState::init(StorageBackend::Memory, false).expect("memory");
    let ledger_on_own_connection = || {
        let store = SqliteRelationalStore::open(&file).expect("open ledger database");
        TokenUseLedger::with_ports(Arc::new(store), app.kv.jobs_port(), &app.limits)
    };
    let (a, b) = (ledger_on_own_connection(), ledger_on_own_connection());
    let (org, iss) = ("org-default", "https://idp.example.test");
    let now = Timestamp::now().as_second();
    let exp = now.saturating_add(300);

    a.consume_id_jag(org, "agi_a", iss, "jag-handles", exp, now)
        .await
        .expect("first use");
    let replay = b
        .consume_id_jag(org, "agi_a", iss, "jag-handles", exp, now)
        .await
        .expect_err("replay through the other handle");
    assert_eq!(replay.into_response().status(), StatusCode::FORBIDDEN);

    a.revoke(org, &[("jti-handles".to_owned(), exp)], &[], now)
        .await
        .expect("revoke");
    let check = AccessTokenCheck {
        jti: "jti-handles",
        iat: now,
        binding: TokenBinding::default(),
    };
    assert!(
        b.is_access_token_revoked(org, &check, now)
            .await
            .expect("read")
    );

    let (first, second) = tokio::join!(
        a.consume_id_jag(org, "agi_a", iss, "jag-handles-race", exp, now),
        b.consume_id_jag(org, "agi_a", iss, "jag-handles-race", exp, now),
    );
    assert!(
        first.is_ok() != second.is_ok(),
        "exactly one handle may consume"
    );
}

#[tokio::test]
async fn concurrent_consume_from_async_tasks_yields_strictly_one_success() {
    let dir = std::env::temp_dir().join(format!("grdr-fed-conc-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).expect("mkdir");
    let _guard = TempDirGuard(dir.clone());

    let idp_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("idp")));
    let ssf_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ssf")));
    let dpop_kp = SigningKeypair::generate().expect("dpop");
    let issuer = FederationState::TEST_PUBLIC_URL.to_owned();
    let tok = Some("console-secret");
    let now = Timestamp::now();
    let now_sec = now.as_second();

    let (_st, fed, app) = open_disk_federation(&dir);
    setup_tenant_fixtures(&app, &fed, &idp_ring, &ssf_ring).await;

    // Concurrent ID-JAG consume over HTTP endpoints.
    let race_jag = make_jag(&idp_ring, &issuer, "jag-race-1", "agi_rep_1", now_sec);
    let jag_body = serde_json::json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": race_jag,
        "resource": "https://mcp.vendor.example/api"
    });
    let barrier = Arc::new(Barrier::new(2));
    let (r1, r2) = tokio::join!(
        async {
            barrier.wait().await;
            send_json(
                &app,
                "POST",
                "/oauth2/token",
                None,
                &[],
                Some(jag_body.clone()),
            )
            .await
        },
        async {
            barrier.wait().await;
            send_json(
                &app,
                "POST",
                "/oauth2/token",
                None,
                &[],
                Some(jag_body.clone()),
            )
            .await
        }
    );
    let jag_ok = [r1.0, r2.0]
        .into_iter()
        .filter(|s| *s == StatusCode::OK)
        .count();
    assert_eq!(jag_ok, 1);

    // Concurrent DPoP consume over HTTP endpoints using distinct fresh ID-JAGs.
    let tok_url = format!("{issuer}/oauth2/token");
    let dpop_race = dpop_header(&dpop_kp, "POST", &tok_url, None, "dpop-race-1");
    let dpop_jag_1 = make_jag(&idp_ring, &issuer, "jag-dp-race-1", "agi_rep_1", now_sec);
    let dpop_jag_2 = make_jag(&idp_ring, &issuer, "jag-dp-race-2", "agi_rep_1", now_sec);
    let dp_barrier = Arc::new(Barrier::new(2));
    let (d1, d2) = tokio::join!(
        async {
            dp_barrier.wait().await;
            send_json(
                &app,
                "POST",
                "/oauth2/token",
                None,
                &[("DPoP", &dpop_race)],
                Some(serde_json::json!({
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": dpop_jag_1,
                    "resource": "https://mcp.vendor.example/api"
                })),
            )
            .await
        },
        async {
            dp_barrier.wait().await;
            send_json(
                &app,
                "POST",
                "/oauth2/token",
                None,
                &[("DPoP", &dpop_race)],
                Some(serde_json::json!({
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": dpop_jag_2,
                    "resource": "https://mcp.vendor.example/api"
                })),
            )
            .await
        }
    );
    let dp_ok = [d1.0, d2.0]
        .into_iter()
        .filter(|s| *s == StatusCode::OK)
        .count();
    assert_eq!(dp_ok, 1);

    // Concurrent SSF consume over HTTP endpoints.
    let set_race = make_set(&ssf_ring, &issuer, "set-race-1", "agi_rep_1", now);
    let set_body = serde_json::json!({ "set": set_race });
    let ssf_barrier = Arc::new(Barrier::new(2));
    let (s1, s2) = tokio::join!(
        async {
            ssf_barrier.wait().await;
            send_json(
                &app,
                "POST",
                "/ssf/events",
                tok,
                &[],
                Some(set_body.clone()),
            )
            .await
        },
        async {
            ssf_barrier.wait().await;
            send_json(
                &app,
                "POST",
                "/ssf/events",
                tok,
                &[],
                Some(set_body.clone()),
            )
            .await
        }
    );
    let ssf_ok = [s1.0, s2.0]
        .into_iter()
        .filter(|s| *s == StatusCode::OK)
        .count();
    assert_eq!(ssf_ok, 1);

    // Direct async ledger consume race across tasks.
    let ledger_barrier = Arc::new(Barrier::new(2));
    let (l1, l2) = tokio::join!(
        async {
            ledger_barrier.wait().await;
            fed.ledger
                .consume_id_jag(
                    "org-default",
                    "agi_rep_1",
                    "https://idp.example.test",
                    "direct-race-jti",
                    now_sec.saturating_add(120),
                    now_sec,
                )
                .await
        },
        async {
            ledger_barrier.wait().await;
            fed.ledger
                .consume_id_jag(
                    "org-default",
                    "agi_rep_1",
                    "https://idp.example.test",
                    "direct-race-jti",
                    now_sec.saturating_add(120),
                    now_sec,
                )
                .await
        }
    );
    let ledger_ok = [l1.is_ok(), l2.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(ledger_ok, 1);
}

#[tokio::test]
async fn single_federation_state_per_server_wiring_and_no_prod_from_app() {
    let state = AppState::init(StorageBackend::Memory, false).expect("memory");
    let fed = FederationState::try_new(
        state.clone(),
        FederationState::TEST_PUBLIC_URL.to_owned(),
        test_limits(),
    )
    .expect("single fed");
    assert!(fed.ledger.holder_id().starts_with("fed-"));

    let fed_for_router = fed.clone();
    assert!(Arc::ptr_eq(&fed.runtime, &fed_for_router.runtime));
    let app = routes::build_console_router_with_federation(
        state,
        None,
        test_security_config(),
        fed_for_router,
    );

    let credential = issue_credential_for_test(&fed.app, "org-default").await;
    let (status, _) = send_json(
        &app,
        "POST",
        "/scim/v2/Users",
        Some(credential.as_str()),
        &[],
        Some(serde_json::json!({
            "externalId": "usr_single_1",
            "userName": "single@default.test",
            "displayName": "Single"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(
        fed.runtime
            .read()
            .await
            .tenant("org-default")
            .is_some_and(|t| {
                t.scim_users
                    .values()
                    .any(|user| user.external_id.as_deref() == Some("usr_single_1"))
            })
    );
}

#[tokio::test]
async fn consume_rejects_expired_window_without_clamping() {
    let state = AppState::init(StorageBackend::Memory, false).expect("memory");
    let ledger = TokenUseLedger::with_ports(
        state.kv.token_use_repo(),
        state.kv.jobs_port(),
        &state.limits,
    );
    let skew = ledger.max_skew_secs();
    let now = Timestamp::now().as_second();
    let ctx = SingleCtx::new(OrgId::new("org-default").expect("org"));
    let iss = "https://idp.example.test";

    for (jti, exp) in [
        ("jag-exp-boundary", now.saturating_sub(skew)),
        ("jag-exp-past", now.saturating_sub(skew).saturating_sub(10)),
    ] {
        let err = ledger
            .consume_id_jag("org-default", "agi_exp", iss, jti, exp, now)
            .await
            .expect_err("expired consume window must fail closed at port boundary");
        assert_eq!(
            err.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let key = crate::federation::ledger::composite_digest("id_jag", &["org-default", iss, jti])
            .expect("digest");
        assert!(
            !ledger
                .repo()
                .is_token_use_active(
                    &ctx,
                    TokenUseKind::IdJag,
                    &key,
                    now.saturating_sub(skew).saturating_sub(20)
                )
                .expect("repo query")
        );
    }
}
