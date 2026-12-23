// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::net::SocketAddr;

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use grdr_crypto::SigningKeypair;
use grdr_model::SigningKeypairExt as _;
use grdr_uplink::auth::{
    FleetTrustAnchor, RequestKind, ResponseVerifier, Rfc9421RequestHeaders, SignedResponse,
};
use grdr_wire::device_request::{
    CHECKIN_PATH, DEVICE_NOT_ENROLLED, ENROL_DEVICE_PATH, INGEST_PATH, ROTATE_DEVICE_KEY_PATH,
    next_device_key_payload,
};
use grdr_wire::fleet_response::{
    HEADER_CONTENT_DIGEST, HEADER_RESPONSE_CERT, HEADER_SERVER_TIME, HEADER_SIGNATURE,
    HEADER_SIGNATURE_INPUT, ResponseKeyCertificate,
};
use jiff::Timestamp;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::ServerSecurityConfig;
use crate::device_auth_tests::{HOST, TestEndpoint, deployment_key, post, request_with_proof};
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
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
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
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router_with_security(state.clone(), None, security_with_proxy());
    let victim = TestEndpoint::named(&state, "enrol-victim");
    victim.enrol(&app, &state, "victim-enrol").await;

    let unauth_limit = state
        .limits
        .server
        .rest
        .rate_limit_default_per_min
        .saturating_add(state.limits.server.rest.rate_limit_burst) as usize;
    let valid_token = deployment_key(&state, 5).await.plaintext_token.clone();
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
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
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
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router_with_security(state.clone(), None, security_with_proxy());
    let valid_token = deployment_key(&state, 5).await.plaintext_token.clone();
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
            .deployment_keys(crate::auth::DEFAULT_TENANT)
            .unwrap()
            .iter()
            .all(|key| key.used_count == 0)
    );
}

fn verify_signed_reply_headers(
    verifier: &mut ResponseVerifier,
    request: &Rfc9421RequestHeaders,
    headers: &HeaderMap,
    body: &[u8],
    now_s: i64,
) {
    let hdr = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .expect(name)
            .to_owned()
    };
    let cert_b64 = hdr(HEADER_RESPONSE_CERT);
    let response_cert = ResponseKeyCertificate::from_header_b64(&cert_b64).expect("response cert");
    let server_time_unix_s: i64 = hdr(HEADER_SERVER_TIME).parse().expect("server time");
    verifier
        .verify_response(
            request,
            &SignedResponse {
                content_digest: &hdr(HEADER_CONTENT_DIGEST),
                signature_input: &hdr(HEADER_SIGNATURE_INPUT),
                signature: &hdr(HEADER_SIGNATURE),
                response_cert: Some(&response_cert),
                server_time_unix_s,
                body,
            },
            now_s,
            1_000,
        )
        .expect("signed server response must verify against pinned fleet anchor");
}

#[tokio::test]
async fn unenrolled_signed_checkin_returns_signed_404_that_verifies_for_enrolment() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router_with_security(state.clone(), None, security_with_proxy());
    let valid_token = deployment_key(&state, 5).await.plaintext_token.clone();
    let candidate = TestEndpoint::named(&state, "signed-404-candidate");

    let mut fleet_public_keys = BTreeMap::new();
    for key in state.trusted_keys() {
        fleet_public_keys.insert(key.key_id, key.public_key_b64);
    }
    let anchor = FleetTrustAnchor {
        deployment_id: state.fleet_replies.deployment_id().to_owned(),
        fleet_public_keys,
        deployment_root: grdr_uplink::deployment_root::DeploymentRootPin::Unpinned,
    };
    let now_s = Timestamp::now().as_second();
    let mut verifier = ResponseVerifier::new(anchor, now_s, 1_000);

    // Signed transport check-in before enrolment must return signed 404 DEVICE_NOT_ENROLLED.
    let report = candidate.report("candidate-host");
    let report_bytes = serde_json::to_vec(&report).unwrap();
    let checkin_hdrs = candidate.headers(CHECKIN_PATH, &report_bytes);
    let resp = app
        .clone()
        .oneshot(routed_from_ip(
            request_with_proof(CHECKIN_PATH, report_bytes.clone(), &checkin_hdrs, None),
            "198.51.100.77",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp_headers = resp.headers().clone();
    let resp_body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let parsed: Value = serde_json::from_slice(&resp_body).unwrap();
    assert_eq!(parsed["code"], "not_found");
    assert_eq!(
        parsed["details"][0]["debug"]["metadata"]["code"],
        DEVICE_NOT_ENROLLED
    );
    assert_eq!(parsed["details"][1]["debug"]["code"], DEVICE_NOT_ENROLLED);
    verify_signed_reply_headers(
        &mut verifier,
        &checkin_hdrs,
        &resp_headers,
        &resp_body,
        now_s,
    );
    assert!(
        state
            .kv
            .get::<BTreeMap<String, i64>>("device_nonces", &candidate.id)
            .unwrap()
            .is_none(),
        "404 not_enrolled response must not burn device_nonces"
    );

    // Unsigned or tampered proof must fail 401 without signing headers.
    let mut bad_hdrs = candidate.headers(CHECKIN_PATH, &report_bytes);
    bad_hdrs.signature = "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:".into();
    let bad_resp = app
        .clone()
        .oneshot(routed_from_ip(
            request_with_proof(CHECKIN_PATH, report_bytes.clone(), &bad_hdrs, None),
            "198.51.100.78",
        ))
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);
    assert!(!bad_resp.headers().contains_key(HEADER_SIGNATURE));
    assert!(!bad_resp.headers().contains_key(HEADER_RESPONSE_CERT));

    // Following up on ENROL_DEVICE_PATH with a fresh nonce enrols the device cleanly.
    let enrol_nonce = grdr_wire::generate_nonce().unwrap();
    let enrol_hdrs = candidate
        .signer
        .sign_enrolment(
            &format!("https://{HOST}{ENROL_DEVICE_PATH}"),
            &report_bytes,
            Timestamp::now().as_second(),
            &enrol_nonce,
            &valid_token,
        )
        .unwrap();
    let enrol_resp = app
        .clone()
        .oneshot(routed_from_ip(
            request_with_proof(
                ENROL_DEVICE_PATH,
                report_bytes,
                &enrol_hdrs,
                Some(&valid_token),
            ),
            "198.51.100.77",
        ))
        .await
        .unwrap();
    assert_eq!(enrol_resp.status(), StatusCode::OK);
    let enrol_headers = enrol_resp.headers().clone();
    let enrol_body = to_bytes(enrol_resp.into_body(), usize::MAX).await.unwrap();
    verify_signed_reply_headers(
        &mut verifier,
        &enrol_hdrs,
        &enrol_headers,
        &enrol_body,
        now_s,
    );

    // Once revoked + ReenrolmentAllowed, replacement device check-in also receives signed 404.
    let replacement = TestEndpoint::with_key(
        &state,
        SigningKeypair::generate().unwrap(),
        candidate.id.clone(),
    );
    let rep_key = replacement
        .key
        .public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED);
    state
        .revoke_endpoint(crate::auth::DEFAULT_TENANT, &candidate.id)
        .await
        .unwrap();
    state
        .allow_endpoint_reenrolment(crate::auth::DEFAULT_TENANT, &candidate.id, &rep_key)
        .await
        .unwrap();
    let rep_report = replacement.report("candidate-host-2");
    let rep_bytes = serde_json::to_vec(&rep_report).unwrap();
    let rep_hdrs = replacement
        .signer
        .sign_request(
            "POST",
            &format!("https://{HOST}{CHECKIN_PATH}"),
            &rep_bytes,
            RequestKind::CheckIn,
            Timestamp::now().as_second(),
            Some(&grdr_wire::generate_nonce().unwrap()),
        )
        .unwrap();
    let rep_resp = app
        .clone()
        .oneshot(routed_from_ip(
            request_with_proof(CHECKIN_PATH, rep_bytes, &rep_hdrs, None),
            "198.51.100.79",
        ))
        .await
        .unwrap();
    assert_eq!(rep_resp.status(), StatusCode::NOT_FOUND);
    let rep_headers = rep_resp.headers().clone();
    let rep_body = to_bytes(rep_resp.into_body(), usize::MAX).await.unwrap();
    verify_signed_reply_headers(&mut verifier, &rep_hdrs, &rep_headers, &rep_body, now_s);

    let guard = state.inner.read().await;
    assert!(
        guard.audit.iter().all(|entry| {
            !(entry.kind == "device.checkin_denied" && entry.target == candidate.id)
        })
    );
}

#[tokio::test]
async fn enrol_preauth_rejects_excess_json_depth_without_consuming_token() {
    let state = AppState::init(StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = routes::build_router_with_security(state.clone(), None, security_with_proxy());
    let candidate = TestEndpoint::named(&state, "deep-enrol-candidate");
    let key = deployment_key(&state, 1).await;
    let max_depth = state.limits.server.rest.json_max_depth;
    let over_depth = format!(
        "{{\"deviceId\":\"{}\",\"devicePublicKey\":{}\"x\":1{}}}",
        candidate.id,
        "{".repeat(max_depth),
        "}".repeat(max_depth)
    )
    .into_bytes();

    let bad_hdrs = candidate
        .signer
        .sign_enrolment(
            &format!("https://{HOST}{ENROL_DEVICE_PATH}"),
            &over_depth,
            Timestamp::now().as_second(),
            &grdr_wire::generate_nonce().unwrap(),
            &key.plaintext_token,
        )
        .unwrap();
    let (bad_status, bad_body) = post(
        &app,
        routed_from_ip(
            request_with_proof(
                ENROL_DEVICE_PATH,
                over_depth,
                &bad_hdrs,
                Some(&key.plaintext_token),
            ),
            "198.51.100.91",
        ),
    )
    .await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST, "{bad_body}");
    assert_eq!(bad_body["code"], "invalid_argument");
    assert_eq!(
        bad_body["details"][0]["debug"]["reason"],
        "INVALID_JSON_PAYLOAD"
    );

    let (ok_status, ok_body) = post(
        &app,
        routed_from_ip(
            candidate.request(
                ENROL_DEVICE_PATH,
                &candidate.report("deep-enrol-host"),
                Some(&key.plaintext_token),
            ),
            "198.51.100.92",
        ),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK, "{ok_body}");
}
