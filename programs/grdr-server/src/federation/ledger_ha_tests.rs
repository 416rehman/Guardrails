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
use crate::federation::idp_connection::issue_credential_for_test;
use crate::federation::ledger::TokenUseLedger;
use crate::federation::ledger_revocation::{RevokedTarget, RevokedTargetKind};
use crate::federation::mcp_access::ResourceTokenError;
use crate::routes;
use crate::store::{AppState, StorageBackend};

use super::ledger_tests::{TempDirGuard, setup_tenant_fixtures};
use super::runtime::test_limits;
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
        test_limits(),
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
    issue_access_token_for(
        issuer,
        idp_ring,
        jti,
        "agi_rep_1",
        "usr_alice",
        MCP_RESOURCE,
    )
    .await
}

async fn issue_access_token_for(
    issuer: &Replica,
    idp_ring: &TokenKeyRing,
    jti: &str,
    agi_id: &str,
    sponsor_id: &str,
    resource: &str,
) -> String {
    let (status, body) =
        send_id_jag_grant(issuer, idp_ring, jti, agi_id, sponsor_id, resource).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["access_token"]
        .as_str()
        .expect("access token")
        .to_owned()
}

async fn ha_pair(dir: &Path, ledger_db: &Path) -> (Replica, Replica) {
    let issuing = replica(&dir.join("replica-b"), ledger_db);
    let revoking = replica(&dir.join("replica-a"), ledger_db);
    revoking.fed.runtime.write().await.key_ring =
        TokenKeyRing::from_active(Arc::new(issuing.fed.app.signing_key.clone()));
    (issuing, revoking)
}

async fn post_txn_token(app: &axum::Router, subject_token: &str, audience: &str) -> StatusCode {
    send_json(
        app,
        "POST",
        "/oauth2/transaction-token",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "subject_token": subject_token,
            "audience": audience,
            "purpose": "mcp:read",
            "tctx": {},
            "rctx": {}
        })),
    )
    .await
    .0
}

async fn send_id_jag_grant(
    issuer: &Replica,
    idp_ring: &TokenKeyRing,
    jti: &str,
    agi_id: &str,
    sponsor_id: &str,
    resource: &str,
) -> (StatusCode, serde_json::Value) {
    send_id_jag_grant_with(
        issuer, idp_ring, jti, agi_id, sponsor_id, resource, None, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_id_jag_grant_with(
    issuer: &Replica,
    idp_ring: &TokenKeyRing,
    jti: &str,
    agi_id: &str,
    sponsor_id: &str,
    resource: &str,
    device_id: Option<&str>,
    session_id: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let now_sec = Timestamp::now().as_second();
    let claims = grdr_identity::standards_adapters::IdJagClaims {
        iss: "https://idp.example.test".into(),
        sub: sponsor_id.to_owned(),
        aud: FederationState::TEST_PUBLIC_URL.to_owned(),
        resource: resource.to_owned(),
        client_id: "cli_replica_test".into(),
        jti: jti.to_owned(),
        iat: now_sec,
        exp: now_sec.saturating_add(300),
        scope: "mcp:read".into(),
        spiffe_id: Some(format!("spiffe://org-default/agi/{agi_id}")),
    };
    let jag = idp_ring
        .sign_jwt(grdr_identity::standards_adapters::ID_JAG_TYP_V06, &claims)
        .expect("sign jag");
    let mut payload = serde_json::json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "assertion": jag,
        "resource": resource
    });
    if let Some(dev_id) = device_id {
        payload["device_id"] = serde_json::json!(dev_id);
    }
    if let Some(ses_id) = session_id {
        payload["session_id"] = serde_json::json!(ses_id);
    }
    send_json(
        &issuer.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(payload),
    )
    .await
}

async fn authorize_device_code(replica: &Replica, client_id: &str, user_sub: &str) -> String {
    let (dc_st, dc_body) = send_json(
        &replica.app,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({ "client_id": client_id, "scope": "mcp:invoke" })),
    )
    .await;
    assert_eq!(dc_st, StatusCode::OK, "{dc_body}");
    let device_code = dc_body["device_code"]
        .as_str()
        .expect("device_code")
        .to_owned();
    let user_code = dc_body["user_code"].as_str().expect("user_code").to_owned();
    let (auth_st, auth_body) = send_json(
        &replica.app,
        "POST",
        "/oauth2/device_authorize",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "user_code": user_code,
            "os_username": "alice_local",
            "idp_subject": user_sub,
            "approve": true
        })),
    )
    .await;
    assert_eq!(auth_st, StatusCode::OK, "{auth_body}");
    device_code
}

async fn register_instance_on(replica: &Replica, agi_id: &str, sponsor_id: &str) {
    let (status, body) = send_json(
        &replica.app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "local_agi_id": agi_id,
            "org_id": "org-default",
            "aid_id": "aid_rep",
            "sponsor_id": sponsor_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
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
    let (issuing, revoking) = ha_pair(&dir, &ledger_db).await;

    let idp_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("idp")));
    let ssf_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ssf")));
    setup_tenant_fixtures(&issuing.app, &issuing.fed, &idp_ring, &ssf_ring).await;
    setup_tenant_fixtures(&revoking.app, &revoking.fed, &idp_ring, &ssf_ring).await;
    let resources = vec![MCP_RESOURCE.to_owned()];

    let by_session = issue_access_token(&issuing, &idp_ring, "jag-ha-session").await;
    let session_id = session_of(&issuing, 1).await;
    assert_eq!(
        post_txn_token(&revoking.app, &by_session, MCP_RESOURCE).await,
        StatusCode::OK
    );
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
    assert_eq!(
        revoking
            .fed
            .verify_resource_token(&by_session, &resources)
            .await
            .unwrap_err(),
        ResourceTokenError::Revoked
    );
    assert_eq!(
        post_txn_token(&issuing.app, &by_session, MCP_RESOURCE).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_txn_token(&revoking.app, &by_session, MCP_RESOURCE).await,
        StatusCode::FORBIDDEN
    );

    // A token from another session stays valid until its sponsor is revoked on replica A.
    let by_sponsor = issue_access_token(&issuing, &idp_ring, "jag-ha-sponsor").await;
    assert_ne!(session_of(&issuing, 2).await, session_id);
    assert_eq!(
        post_txn_token(&revoking.app, &by_sponsor, MCP_RESOURCE).await,
        StatusCode::OK
    );
    assert!(
        issuing
            .fed
            .verify_resource_token(&by_sponsor, &resources)
            .await
            .is_ok()
    );
    let sp_body = revoke_on(&revoking, "principal", "usr_alice").await;
    assert_eq!(sp_body["revoked_leases"], 0);
    assert_eq!(
        issuing
            .fed
            .verify_resource_token(&by_sponsor, &resources)
            .await
            .unwrap_err(),
        ResourceTokenError::Revoked
    );
    assert_eq!(
        revoking
            .fed
            .verify_resource_token(&by_sponsor, &resources)
            .await
            .unwrap_err(),
        ResourceTokenError::Revoked
    );
    assert_eq!(
        post_txn_token(&revoking.app, &by_sponsor, MCP_RESOURCE).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn cross_replica_device_session_and_id_jag_sponsor_revocations() {
    use grdr_identity::standards_adapters::{
        SecurityEventKind, SetSubjectIdentifier, build_security_event_token,
    };

    let dir = std::env::temp_dir().join(format!("grdr-fed-ha-dev-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).expect("mkdir");
    let _guard = TempDirGuard(dir.clone());
    let ledger_db = dir.join("shared-ledger.db");
    let (issuing, revoking) = ha_pair(&dir, &ledger_db).await;

    let idp_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("idp")));
    let ssf_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ssf")));
    setup_tenant_fixtures(&issuing.app, &issuing.fed, &idp_ring, &ssf_ring).await;
    setup_tenant_fixtures(&revoking.app, &revoking.fed, &idp_ring, &ssf_ring).await;
    for (agi_id, sponsor_id) in [
        ("agi_dev_1", "usr_dev1"),
        ("agi_dev_2", "usr_dev2"),
        ("agi_ses_caep", "usr_ses_caep"),
        ("agi_mismatch", "usr_alice_inst"),
        ("agi_mismatch_local", "usr_bob_inst"),
    ] {
        register_instance_on(&issuing, agi_id, sponsor_id).await;
        register_instance_on(&revoking, agi_id, sponsor_id).await;
    }
    let resources = vec![MCP_RESOURCE.to_owned()];

    // Issue device-bound and device-less tokens on issuing; revoking holds zero leases.
    let (st_d1, d1_body) = send_id_jag_grant_with(
        &issuing,
        &idp_ring,
        "jag-dev-1",
        "agi_dev_1",
        "usr_dev1",
        MCP_RESOURCE,
        Some("dev_ha_1"),
        None,
    )
    .await;
    assert_eq!(st_d1, StatusCode::OK, "{d1_body}");
    let tok_dev_1 = d1_body["access_token"].as_str().expect("tok").to_owned();

    let (st_nod1, nod1_body) = send_id_jag_grant(
        &issuing,
        &idp_ring,
        "jag-no-dev-1",
        "agi_dev_1",
        "usr_dev1",
        MCP_RESOURCE,
    )
    .await;
    assert_eq!(st_nod1, StatusCode::OK, "{nod1_body}");
    let tok_jag_no_dev = nod1_body["access_token"].as_str().expect("tok").to_owned();

    let dc_dev_2 = authorize_device_code(&issuing, "cli_dev_2", "dev2@default.test").await;
    let (st_d2, d2_body) = send_json(
        &issuing.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_dev_2",
            "device_code": dc_dev_2,
            "instance_agi_id": "agi_dev_2",
            "device_id": "dev_ha_2"
        })),
    )
    .await;
    assert_eq!(st_d2, StatusCode::OK, "{d2_body}");
    let tok_dev_2 = d2_body["access_token"].as_str().expect("tok").to_owned();

    let dc_no_dev = authorize_device_code(&issuing, "cli_no_dev", "nodev@default.test").await;
    let (st_ndc, ndc_body) = send_json(
        &issuing.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_no_dev",
            "device_code": dc_no_dev,
            "instance_agi_id": "agi_dev_2"
        })),
    )
    .await;
    assert_eq!(st_ndc, StatusCode::OK, "{ndc_body}");
    let tok_dc_no_dev = ndc_body["access_token"].as_str().expect("tok").to_owned();

    {
        let rt = issuing.fed.runtime.read().await;
        let leases = &rt.tenant("org-default").expect("tenant").leases;
        assert_eq!(leases[1].device_id, None);
        assert_eq!(leases[3].device_id, None);
    }

    // Revoking "dev_local" must not block tokens or grants that omitted device_id.
    revoke_on(&revoking, "device", "dev_local").await;
    assert_eq!(
        post_txn_token(&revoking.app, &tok_jag_no_dev, MCP_RESOURCE).await,
        StatusCode::OK
    );
    assert_eq!(
        post_txn_token(&revoking.app, &tok_dc_no_dev, MCP_RESOURCE).await,
        StatusCode::OK
    );
    let (st_after_sentinel, _) = send_id_jag_grant(
        &issuing,
        &idp_ring,
        "jag-after-dev-local",
        "agi_dev_1",
        "usr_dev1",
        MCP_RESOURCE,
    )
    .await;
    assert_eq!(st_after_sentinel, StatusCode::OK);

    // Revoking dev_ha_1 on replica A blocks existing tokens and fresh mints on both replicas.
    assert_eq!(
        post_txn_token(&revoking.app, &tok_dev_1, MCP_RESOURCE).await,
        StatusCode::OK
    );
    let dev_rev = revoke_on(&revoking, "device", "dev_ha_1").await;
    assert_eq!(dev_rev["revoked_leases"], 0);
    for replica in [&revoking, &issuing] {
        assert_eq!(
            post_txn_token(&replica.app, &tok_dev_1, MCP_RESOURCE).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            replica
                .fed
                .verify_resource_token(&tok_dev_1, &resources)
                .await
                .unwrap_err(),
            ResourceTokenError::Revoked
        );
        let (mint_st, _) = send_id_jag_grant_with(
            replica,
            &idp_ring,
            &format!("jag-rev-dev-{}", Uuid::now_v7().simple()),
            "agi_dev_1",
            "usr_dev1",
            MCP_RESOURCE,
            Some("dev_ha_1"),
            None,
        )
        .await;
        assert_eq!(mint_st, StatusCode::FORBIDDEN);
    }
    let dc_blocked = authorize_device_code(&issuing, "cli_dev_blk", "devblk@default.test").await;
    let (dc_blk_st, _) = send_json(
        &issuing.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_dev_blk",
            "device_code": dc_blocked,
            "instance_agi_id": "agi_dev_1",
            "device_id": "dev_ha_1"
        })),
    )
    .await;
    assert_eq!(dc_blk_st, StatusCode::FORBIDDEN);

    // CAEP session-revoked for dev_ha_2 on replica A refuses tok_dev_2 on both replicas.
    let now = Timestamp::now();
    let mut dev_caep = build_security_event_token(
        "https://idp.example.test",
        FederationState::TEST_PUBLIC_URL,
        "set-ha-dev-2",
        SecurityEventKind::CaepSessionRevoked,
        &SetSubjectIdentifier {
            format: "iss_sub".into(),
            iss: Some("https://idp.example.test".into()),
            sub: "dev_ha_2".into(),
        },
        None,
        now,
    );
    dev_caep.iat = now.as_second();
    let dev_set = ssf_ring
        .sign_jwt("secevent+jwt", &dev_caep)
        .expect("sign set");
    let (ssf_st, _) = send_json(
        &revoking.app,
        "POST",
        "/ssf/events",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({ "set": dev_set })),
    )
    .await;
    assert_eq!(ssf_st, StatusCode::OK);
    assert_eq!(
        post_txn_token(&revoking.app, &tok_dev_2, MCP_RESOURCE).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_txn_token(&issuing.app, &tok_dev_2, MCP_RESOURCE).await,
        StatusCode::FORBIDDEN
    );

    // ID-JAG with jag_claims.sub != inst.sponsor.sponsor_id binds instance sponsor_id.
    let (st_mm, mm_body) = send_id_jag_grant(
        &issuing,
        &idp_ring,
        "jag-mismatch-1",
        "agi_mismatch",
        "idp-alice@example.test",
        MCP_RESOURCE,
    )
    .await;
    assert_eq!(st_mm, StatusCode::OK, "{mm_body}");
    let tok_mm = mm_body["access_token"].as_str().expect("tok").to_owned();
    let mm_jti = mm_body["jti"].as_str().expect("jti").to_owned();
    {
        let rt = issuing.fed.runtime.read().await;
        let lease = rt
            .tenant("org-default")
            .expect("tenant")
            .leases
            .iter()
            .find(|l| l.jti == mm_jti)
            .expect("mismatch lease");
        assert_eq!(lease.sponsor_id, "usr_alice_inst");
        assert_eq!(lease.device_id, None);
    }
    assert_eq!(
        post_txn_token(&revoking.app, &tok_mm, MCP_RESOURCE).await,
        StatusCode::OK
    );
    let sp_rev = revoke_on(&revoking, "principal", "usr_alice_inst").await;
    assert_eq!(sp_rev["revoked_leases"], 0);
    for replica in [&revoking, &issuing] {
        assert_eq!(
            post_txn_token(&replica.app, &tok_mm, MCP_RESOURCE).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            replica
                .fed
                .verify_resource_token(&tok_mm, &resources)
                .await
                .unwrap_err(),
            ResourceTokenError::Revoked
        );
    }
    let (st_mml, _) = send_id_jag_grant(
        &issuing,
        &idp_ring,
        "jag-mismatch-local",
        "agi_mismatch_local",
        "idp-bob@example.test",
        MCP_RESOURCE,
    )
    .await;
    assert_eq!(st_mml, StatusCode::OK);
    let local_sp_rev = revoke_on(&issuing, "principal", "usr_bob_inst").await;
    assert_eq!(local_sp_rev["revoked_leases"], 1);

    // CAEP session-revoked for a session_id on replica A refuses transaction-token on replica A.
    let (st_sc, sc_body) = send_id_jag_grant(
        &issuing,
        &idp_ring,
        "jag-caep-ses",
        "agi_ses_caep",
        "usr_ses_caep",
        MCP_RESOURCE,
    )
    .await;
    assert_eq!(st_sc, StatusCode::OK, "{sc_body}");
    let tok_sc = sc_body["access_token"].as_str().expect("tok").to_owned();
    let sc_jti = sc_body["jti"].as_str().expect("jti").to_owned();
    let sc_ses = {
        let rt = issuing.fed.runtime.read().await;
        rt.tenant("org-default")
            .expect("tenant")
            .leases
            .iter()
            .find(|l| l.jti == sc_jti)
            .expect("lease")
            .session_id
            .clone()
    };
    let mut ses_caep = build_security_event_token(
        "https://idp.example.test",
        FederationState::TEST_PUBLIC_URL,
        "set-ha-ses-caep",
        SecurityEventKind::CaepSessionRevoked,
        &SetSubjectIdentifier {
            format: "iss_sub".into(),
            iss: Some("https://idp.example.test".into()),
            sub: sc_ses.clone(),
        },
        None,
        now,
    );
    ses_caep.iat = now.as_second();
    let ses_set = ssf_ring
        .sign_jwt("secevent+jwt", &ses_caep)
        .expect("sign set");
    let (ses_ssf_st, _) = send_json(
        &revoking.app,
        "POST",
        "/ssf/events",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({ "set": ses_set })),
    )
    .await;
    assert_eq!(ses_ssf_st, StatusCode::OK);
    assert_eq!(
        post_txn_token(&revoking.app, &tok_sc, MCP_RESOURCE).await,
        StatusCode::FORBIDDEN
    );
    let (st_reuse_ses, _) = send_id_jag_grant_with(
        &issuing,
        &idp_ring,
        "jag-reuse-rev-ses",
        "agi_ses_caep",
        "usr_ses_caep",
        MCP_RESOURCE,
        None,
        Some(&sc_ses),
    )
    .await;
    assert_eq!(st_reuse_ses, StatusCode::FORBIDDEN);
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

/// A replica whose clock runs behind still sees a revoked token id after the pruner, on a
/// normal clock, has passed the token's expiry.
#[tokio::test]
async fn a_lagging_replica_still_refuses_a_revoked_jti_after_pruning() {
    use crate::federation::ledger_revocation::{AccessTokenCheck, TokenBinding};

    let state = AppState::init(StorageBackend::Memory, false).expect("memory");
    let ledger = TokenUseLedger::with_ports(
        state.kv.token_use_repo(),
        state.kv.jobs_port(),
        &state.limits,
    );
    let skew = ledger.max_skew_secs();
    assert!(skew > 5);
    let org = "org-default";
    let exp = Timestamp::now().as_second().saturating_add(30);

    ledger
        .revoke(
            org,
            &[("jti-skew".to_owned(), exp)],
            &[],
            exp.saturating_sub(10),
        )
        .await
        .expect("record revocation");
    ledger
        .prune_expired_once(exp.saturating_add(5).saturating_mul(1_000))
        .expect("prune")
        .expect("prune lease");

    let lagging_now = exp.saturating_sub(1);
    let check = AccessTokenCheck {
        jti: "jti-skew",
        iat: exp.saturating_sub(20),
        binding: TokenBinding::default(),
    };
    assert!(
        ledger
            .is_access_token_revoked(org, &check, lagging_now)
            .await
            .expect("revoked jti must survive normal-clock pruning during skew window")
    );

    ledger
        .prune_expired_once(exp.saturating_add(skew).saturating_mul(1_000))
        .expect("prune")
        .expect("prune lease");
    assert!(
        !ledger
            .is_access_token_revoked(org, &check, lagging_now)
            .await
            .expect("revoked jti pruned past skew window")
    );
}

#[tokio::test]
async fn a_revoked_sponsor_or_instance_cannot_mint_fresh_tokens_on_another_replica_after_skew_window()
 {
    let dir = std::env::temp_dir().join(format!("grdr-fed-ha-mint-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).expect("mkdir");
    let _guard = TempDirGuard(dir.clone());
    let ledger_db = dir.join("shared-ledger.db");
    let issuing = replica(&dir.join("replica-b"), &ledger_db);
    let revoking = replica(&dir.join("replica-a"), &ledger_db);

    let idp_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("idp")));
    let ssf_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ssf")));
    setup_tenant_fixtures(&issuing.app, &issuing.fed, &idp_ring, &ssf_ring).await;
    register_instance_on(&issuing, "agi_rep_2", "usr_bob").await;
    register_instance_on(&issuing, "agi_rep_3", "usr_carol").await;
    register_instance_on(&issuing, "agi_control", "usr_control").await;

    // Mint a valid subject token and approve a device code on replica B before revocation.
    let subject_token = issue_access_token_for(
        &issuing,
        &idp_ring,
        "jag-pre-rev",
        "agi_rep_1",
        "usr_alice",
        FederationState::TEST_PUBLIC_URL,
    )
    .await;
    let (dc_st, dc_body) = send_json(
        &issuing.app,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({ "client_id": "cli_ha_dev", "scope": "mcp:invoke" })),
    )
    .await;
    assert_eq!(dc_st, StatusCode::OK, "{dc_body}");
    let device_code = dc_body["device_code"]
        .as_str()
        .expect("device_code")
        .to_owned();
    let user_code = dc_body["user_code"].as_str().expect("user_code").to_owned();
    let (auth_st, _) = send_json(
        &issuing.app,
        "POST",
        "/oauth2/device_authorize",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "user_code": user_code,
            "os_username": "bob_local",
            "idp_subject": "bob@default.test",
            "approve": true
        })),
    )
    .await;
    assert_eq!(auth_st, StatusCode::OK);

    // Provision and SCIM-delete usr_carol on replica A (replica B still sees agi_rep_3 Active).
    let credential = issue_credential_for_test(&revoking.fed.app, "org-default").await;
    let (scim_add, carol) = send_json(
        &revoking.app,
        "POST",
        "/scim/v2/Users",
        Some(credential.as_str()),
        &[],
        Some(serde_json::json!({
            "externalId": "usr_carol",
            "userName": "carol@default.test",
            "displayName": "Carol"
        })),
    )
    .await;
    assert_eq!(scim_add, StatusCode::CREATED);
    let carol_path = format!("/scim/v2/Users/{}", carol["id"].as_str().expect("carol id"));
    let (scim_del, _) = send_json(
        &revoking.app,
        "DELETE",
        &carol_path,
        Some(credential.as_str()),
        &[],
        None,
    )
    .await;
    assert_eq!(scim_del, StatusCode::NO_CONTENT);

    // Simulate sponsor and instance revocations recorded on replica A past the 60 s skew window.
    let now_sec = Timestamp::now().as_second();
    let past_revoked_at = now_sec
        .saturating_sub(revoking.fed.ledger.max_skew_secs())
        .saturating_sub(10);
    revoking
        .fed
        .ledger
        .revoke(
            "org-default",
            &[],
            &[
                RevokedTarget::new(RevokedTargetKind::Sponsor, "usr_alice"),
                RevokedTarget::new(RevokedTargetKind::Instance, "agi_rep_2"),
            ],
            past_revoked_at,
        )
        .await
        .expect("past target revocations");

    // Replica B refuses fresh ID-JAG grants for the deprovisioned sponsor, the past-skew
    // revoked sponsor, and the past-skew revoked instance.
    for (jti, agi_id, sponsor_id) in [
        ("jag-post-scim", "agi_rep_3", "usr_carol"),
        ("jag-post-skew-sponsor", "agi_rep_1", "usr_alice"),
        ("jag-post-skew-instance", "agi_rep_2", "usr_bob"),
    ] {
        let (status, _) =
            send_id_jag_grant(&issuing, &idp_ring, jti, agi_id, sponsor_id, MCP_RESOURCE).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "expected refusal for {jti}");
    }

    // Replica B also refuses token exchange, transaction token, and device-code grant for
    // the past-skew revoked targets even though its local snapshot still marks them Active.
    let (ex_st, _) = send_json(
        &issuing.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": subject_token,
            "resource": FederationState::TEST_PUBLIC_URL,
            "scope": "mcp:read"
        })),
    )
    .await;
    assert_eq!(ex_st, StatusCode::FORBIDDEN);

    let (txn_st, _) = send_json(
        &issuing.app,
        "POST",
        "/oauth2/transaction-token",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "subject_token": subject_token,
            "audience": MCP_RESOURCE,
            "purpose": "mcp:read",
            "tctx": {},
            "rctx": {}
        })),
    )
    .await;
    assert_eq!(txn_st, StatusCode::FORBIDDEN);

    let (dev_st, _) = send_json(
        &issuing.app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_ha_dev",
            "device_code": device_code,
            "instance_agi_id": "agi_rep_2"
        })),
    )
    .await;
    assert_eq!(dev_st, StatusCode::FORBIDDEN);

    // An unrelated active instance on replica B still mints tokens and passes /mcp.
    let ok_tok = issue_access_token_for(
        &issuing,
        &idp_ring,
        "jag-control-ok",
        "agi_control",
        "usr_control",
        MCP_RESOURCE,
    )
    .await;
    assert!(
        issuing
            .fed
            .verify_resource_token(&ok_tok, &[MCP_RESOURCE.to_owned()])
            .await
            .is_ok()
    );
}
