// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use grdr_crypto::SigningKeypair;
use grdr_wire::device_request::{
    CHECKIN_PATH, ENROL_DEVICE_PATH, INGEST_PATH, ROTATE_DEVICE_KEY_PATH, next_device_key_payload,
};
use serde_json::{Value, json};

use crate::auth::ServerSecurityConfig;
use crate::device_auth_tests::{TestEndpoint, deployment_key, post};
use crate::routes;
use crate::store::{AppState, StorageBackend};

fn routed_from_ip(mut req: Request<Body>, peer_ip: &str) -> Request<Body> {
    let proxy_addr: SocketAddr = "10.0.0.10:40000".parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(proxy_addr));
    req.headers_mut()
        .insert("x-forwarded-for", peer_ip.parse().unwrap());
    req
}

fn security_with_proxy() -> ServerSecurityConfig {
    ServerSecurityConfig {
        api_token: Some("test-console-token".into()),
        trusted_proxies: vec!["10.0.0.0/8".into()],
        ..Default::default()
    }
}

fn forged_body_for_path(path: &str, victim: &TestEndpoint) -> Value {
    match path {
        CHECKIN_PATH => victim.report("victim-host"),
        INGEST_PATH => json!({ "deviceId": victim.id, "attempts": [], "receipts": [] }),
        ROTATE_DEVICE_KEY_PATH => {
            let next_key = SigningKeypair::generate().unwrap();
            json!({
                "deviceId": victim.id,
                "newKey": {
                    "keyId": next_key.key_id(),
                    "publicKeyB64": next_key.public_key_b64(),
                    "purposes": ["DEVICE_REPORTED"],
                },
                "oldKeySignatureB64": "forged",
                "newKeySignatureB64": "forged",
            })
        }
        _ => json!({}),
    }
}

#[tokio::test]
async fn spoofed_device_proofs_charge_unauth_limiter_and_never_throttle_victim() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let app = routes::build_router_with_security(state.clone(), None, security_with_proxy());
    let victim = TestEndpoint::named(&state, "victim");
    victim.enrol(&app, &state, "victim-host").await;

    let unauth_limit = state
        .limits
        .server
        .rest
        .rate_limit_default_per_min
        .saturating_add(state.limits.server.rest.rate_limit_burst) as usize;
    let attacker_key = SigningKeypair::generate().unwrap();
    let spoofed = TestEndpoint::with_key(&state, attacker_key, victim.id.clone());

    for (ip_idx, path) in [CHECKIN_PATH, INGEST_PATH, ROTATE_DEVICE_KEY_PATH]
        .into_iter()
        .enumerate()
    {
        let attacker_ip = format!("198.51.100.{}", 10 + ip_idx);
        let body = forged_body_for_path(path, &victim);
        for _ in 0..unauth_limit {
            let req = routed_from_ip(spoofed.request(path, &body, None), &attacker_ip);
            let status = post(&app, req).await.0;
            assert!(
                matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN),
                "unexpected status {status} on {path}"
            );
        }
        let throttled = routed_from_ip(spoofed.request(path, &body, None), &attacker_ip);
        assert_eq!(
            post(&app, throttled).await.0,
            StatusCode::TOO_MANY_REQUESTS,
            "unauth limiter should block repeated spoofed requests on {path}"
        );
    }

    {
        let guard = state.inner.read().await;
        assert!(
            guard.audit.iter().all(|entry| entry.actor != "device"),
            "spoofed unauthenticated requests must never audit as device"
        );
        assert!(
            guard
                .audit
                .iter()
                .any(|entry| entry.actor == "unauthenticated")
        );
    }

    let victim_ip = "203.0.113.50";
    assert_eq!(
        post(
            &app,
            routed_from_ip(
                victim.request(CHECKIN_PATH, &victim.report("victim-host"), None),
                victim_ip
            )
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        post(
            &app,
            routed_from_ip(
                victim.request(
                    INGEST_PATH,
                    &json!({ "deviceId": victim.id, "attempts": [], "receipts": [] }),
                    None
                ),
                victim_ip
            )
        )
        .await
        .0,
        StatusCode::OK
    );

    let next_key = SigningKeypair::generate().unwrap();
    let new_info = grdr_model::TrustedKeyInfo::device_key(
        next_key.key_id().to_owned(),
        next_key.public_key_b64(),
    );
    let payload = next_device_key_payload(
        state.fleet_replies.deployment_id(),
        &victim.id,
        victim.key.key_id(),
        &new_info,
    )
    .unwrap();
    let rotate_body = json!({
        "deviceId": victim.id,
        "newKey": {
            "keyId": new_info.key_id,
            "publicKeyB64": new_info.public_key_b64,
            "purposes": ["DEVICE_REPORTED"],
        },
        "oldKeySignatureB64": victim.key.sign_bytes(grdr_wire::device_request::NEXT_DEVICE_KEY_DOMAIN, &payload),
        "newKeySignatureB64": next_key.sign_bytes(grdr_wire::device_request::NEXT_DEVICE_KEY_DOMAIN, &payload),
    });
    assert_eq!(
        post(
            &app,
            routed_from_ip(
                victim.request(ROTATE_DEVICE_KEY_PATH, &rotate_body, None),
                victim_ip
            )
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn invalid_enrol_preauth_charges_unauth_limiter_and_protects_victim() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let app = routes::build_router_with_security(state.clone(), None, security_with_proxy());
    let victim = TestEndpoint::named(&state, "enrol-victim");
    victim.enrol(&app, &state, "victim-enrol").await;

    let unauth_limit = state
        .limits
        .server
        .rest
        .rate_limit_default_per_min
        .saturating_add(state.limits.server.rest.rate_limit_burst) as usize;
    let valid_token = deployment_key(&state, 5).await.plaintext_token;
    let spoofed = TestEndpoint::with_key(
        &state,
        SigningKeypair::generate().unwrap(),
        victim.id.clone(),
    );

    for idx in 0..unauth_limit {
        let (token, body) = if idx % 2 == 0 {
            ("grdr_wk_bogus_token", victim.report("hijack"))
        } else {
            let mut claim_victim = spoofed.report("hijack");
            claim_victim["deviceId"] = json!(victim.id);
            (valid_token.as_str(), claim_victim)
        };
        let req = routed_from_ip(
            spoofed.request(ENROL_DEVICE_PATH, &body, Some(token)),
            "198.51.100.77",
        );
        assert_eq!(post(&app, req).await.0, StatusCode::FORBIDDEN);
    }

    let throttled = routed_from_ip(
        spoofed.request(
            ENROL_DEVICE_PATH,
            &victim.report("hijack"),
            Some(&valid_token),
        ),
        "198.51.100.77",
    );
    assert_eq!(post(&app, throttled).await.0, StatusCode::TOO_MANY_REQUESTS);

    {
        let guard = state.inner.read().await;
        assert!(guard.audit.iter().all(|entry| entry.actor != "device"));
    }

    let ok = routed_from_ip(
        victim.request(CHECKIN_PATH, &victim.report("victim-enrol"), None),
        "203.0.113.88",
    );
    assert_eq!(post(&app, ok).await.0, StatusCode::OK);
}

#[tokio::test]
async fn xff_walks_right_to_left_without_letting_malformed_prefix_throttle_proxy() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let app = routes::build_router_with_security(state.clone(), None, security_with_proxy());
    let unauth_limit = state
        .limits
        .server
        .rest
        .rate_limit_default_per_min
        .saturating_add(state.limits.server.rest.rate_limit_burst) as usize;
    let bogus = TestEndpoint::named(&state, "xff-bogus");

    for _ in 0..unauth_limit {
        let req = routed_from_ip(
            bogus.request(CHECKIN_PATH, &bogus.report("x"), None),
            "not-an-ip, 203.0.113.9, 10.0.0.2",
        );
        assert_eq!(post(&app, req).await.0, StatusCode::NOT_FOUND);
    }

    let blocked_client = routed_from_ip(
        bogus.request(CHECKIN_PATH, &bogus.report("x"), None),
        "203.0.113.9",
    );
    assert_eq!(
        post(&app, blocked_client).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    let other_client_same_proxy = routed_from_ip(
        bogus.request(CHECKIN_PATH, &bogus.report("x"), None),
        "203.0.113.10",
    );
    assert_eq!(
        post(&app, other_client_same_proxy).await.0,
        StatusCode::NOT_FOUND
    );

    for _ in 0..unauth_limit {
        let req = routed_from_ip(
            bogus.request(CHECKIN_PATH, &bogus.report("x"), None),
            "definitely-malformed",
        );
        assert_eq!(post(&app, req).await.0, StatusCode::NOT_FOUND);
    }
    let blocked_proxy = routed_from_ip(
        bogus.request(CHECKIN_PATH, &bogus.report("x"), None),
        "another-malformed-hop",
    );
    assert_eq!(
        post(&app, blocked_proxy).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn valid_enrol_token_with_missing_or_mismatched_key_never_claims_nonce_or_device_audit() {
    let state = AppState::init(StorageBackend::Memory, false).unwrap();
    let app = routes::build_router_with_security(state.clone(), None, security_with_proxy());
    let valid_token = deployment_key(&state, 5).await.plaintext_token;
    let candidate = TestEndpoint::named(&state, "h2-unenrolled");
    let wrong_key = SigningKeypair::generate().unwrap();

    let missing_key_body = json!({
        "deviceId": candidate.id,
        "hostname": "bad-body-host",
    });
    assert_eq!(
        post(
            &app,
            routed_from_ip(
                candidate.request(ENROL_DEVICE_PATH, &missing_key_body, Some(&valid_token)),
                "198.51.100.91"
            )
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    let mut mismatched_key_body = candidate.report("bad-key-host");
    mismatched_key_body["devicePublicKey"] = json!({
        "keyId": wrong_key.key_id(),
        "publicKeyB64": wrong_key.public_key_b64(),
        "purposes": ["DEVICE_REPORTED"],
    });
    assert_eq!(
        post(
            &app,
            routed_from_ip(
                candidate.request(ENROL_DEVICE_PATH, &mismatched_key_body, Some(&valid_token)),
                "198.51.100.91"
            )
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    let mut mismatched_id_body = candidate.report("bad-id-host");
    mismatched_id_body["deviceId"] = json!("dev-different-target");
    assert_eq!(
        post(
            &app,
            routed_from_ip(
                candidate.request(ENROL_DEVICE_PATH, &mismatched_id_body, Some(&valid_token)),
                "198.51.100.91"
            )
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    assert!(
        state
            .kv
            .get::<std::collections::BTreeMap<String, i64>>("device_nonces", &candidate.id)
            .unwrap()
            .is_none(),
        "pre-auth rejection must not burn device_nonces"
    );
    let guard = state.inner.read().await;
    assert!(guard.audit.iter().all(|entry| entry.actor != "device"));
    assert!(
        state
            .deployment_keys()
            .unwrap()
            .iter()
            .all(|key| key.used_count == 0)
    );
}
