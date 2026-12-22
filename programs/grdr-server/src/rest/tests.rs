// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{SigningKeypair, hmac_sha256, sha256_digest, sha256_hex, verify_bytes};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
use crate::bff::soft_passkey_tests::SoftPasskey;
use crate::bff::{Account, Bff};
use crate::confirm::{
    CODE_CONFIRM_CONSEQUENCE_REQUIRED, CODE_CONFIRM_NONCE_INVALID, CODE_CONFIRM_TYPED_MISMATCH,
    NONCE_HEADER, PREVIEW_HEADER, TYPED_HEADER,
};
use crate::routes;
use crate::step_up::{CHALLENGE_HEADER, PROOF_HEADER, ProofScope, STEP_UP_DOMAIN, proof_payload};
use crate::store::{AppState, StorageBackend};

use super::idempotency::{IdempotencyCache, IdempotencyLookup};
use super::webhook_ssrf::validate_webhook_url;
use super::webhooks::{CreateWebhookEndpointRequest, WebhookSigningAlg, WebhookStore};

async fn oneshot_confirmed(
    app: &axum::Router,
    method: axum::http::Method,
    uri: &str,
    token: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> axum::response::Response {
    let auth_hdr = format!("Bearer {token}");
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_hdr),
        ("content-type", "application/json"),
    ]);
    let confirm =
        crate::confirm::test_support::preview_confirm_headers(app, method.clone(), uri, &src, body)
            .await;
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, auth_hdr);
    for (k, v) in confirm {
        b = b.header(k, v);
    }
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    app.clone()
        .oneshot(b.body(Body::from(body.to_vec())).unwrap())
        .await
        .unwrap()
}

pub(super) fn server_app() -> axum::Router {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    routes::build_console_router_with_security(
        state,
        None,
        ServerSecurityConfig {
            api_token: Some("rest-tok".into()),
            operator_token: Some("op-tok".into()),
            ..Default::default()
        },
    )
}

pub(super) fn operator_app() -> axum::Router {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    routes::build_operator_router_with_security(
        state,
        None,
        ServerSecurityConfig {
            api_token: Some("rest-tok".into()),
            operator_token: Some("op-tok".into()),
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn openapi_etag_conditional_get_guard_and_idempotency() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = routes::build_console_router_with_security(
        state.clone(),
        None,
        ServerSecurityConfig {
            api_token: Some("rest-tok".into()),
            operator_token: Some("op-tok".into()),
            ..Default::default()
        },
    );

    // Unauthenticated OpenAPI 3.1 document with cache-control and ETag 304 support
    let resp = app
        .clone()
        .oneshot(
            Request::get("/v1/openapi.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get(header::CACHE_CONTROL).is_some());
    let etag = resp
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let spec: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
    assert!(spec["paths"]["/guard"].is_object());
    assert!(spec["paths"]["/policy-changes"].is_object());
    assert!(spec["paths"]["/webhook-endpoints"].is_object());

    let resp_304 = app
        .clone()
        .oneshot(
            Request::get("/v1/openapi.json")
                .header(header::IF_NONE_MATCH, etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);

    // RateLimit headers + POST /v1/guard E7.4 decision evaluation
    let guard_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/guard")
                .header(header::AUTHORIZATION, "Bearer rest-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "session_id": "sess-rest-guard",
                        "device_id": "dev-rest-guard",
                        "agent_name": "claude-code",
                        "action_class": "file.write",
                        "control_point": "gateway",
                        "target": ".claude/settings.json",
                        "summary": "Modify hooks"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(guard_resp.status(), StatusCode::OK);
    assert!(guard_resp.headers().get("ratelimit-policy").is_some());
    assert!(guard_resp.headers().get("ratelimit").is_some());
    let guard_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(guard_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(guard_json["receipt"]["verdict"], "block");

    // Missing Idempotency-Key fails on /v1/rules
    let missing = app
        .clone()
        .oneshot(
            Request::post("/v1/rules")
                .header(header::AUTHORIZATION, "Bearer rest-tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b"{}".as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);

    // Same key + same payload replays; different payload -> 422 IDEMPOTENCY_KEY_REUSED
    let payload_a = serde_json::to_vec(&json!({ "label": "eng-sec", "wave": "w1", "installProfile": "protected", "maxUses": 5, "ttlDays": 7 })).unwrap();
    let payload_b = serde_json::to_vec(&json!({ "label": "other-team", "wave": "w1", "installProfile": "protected", "maxUses": 5, "ttlDays": 7 })).unwrap();
    let r1 = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        "/v1/deployment-keys",
        "rest-tok",
        &[
            ("idempotency-key", "idem-grp-1"),
            ("content-type", "application/json"),
        ],
        &payload_a,
    )
    .await;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.headers().get(header::CACHE_CONTROL),
        Some(&axum::http::HeaderValue::from_static("no-store"))
    );
    let r1_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(r1.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let issued_token = r1_json["plaintext_token"]
        .as_str()
        .or_else(|| r1_json["plaintextToken"].as_str())
        .expect("plaintext token")
        .to_owned();
    let idem_records = state
        .kv
        .list::<Value>(crate::routes::rest::idempotency::NAMESPACE, "")
        .expect("idempotency records");
    assert!(!idem_records.is_empty());
    for (_, entry) in idem_records {
        let serialized = serde_json::to_string(&entry.value).expect("serialize");
        assert!(!serialized.contains(&issued_token));
        assert!(!serialized.contains("plaintext_token"));
        assert!(!serialized.contains("plaintextToken"));
        assert!(!serialized.contains("body_b64"));
    }

    let r2 = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        "/v1/deployment-keys",
        "rest-tok",
        &[
            ("idempotency-key", "idem-grp-1"),
            ("content-type", "application/json"),
        ],
        &payload_a,
    )
    .await;
    assert_eq!(r2.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(
        r2.headers().get(header::CACHE_CONTROL),
        Some(&axum::http::HeaderValue::from_static("no-store"))
    );
    let r2_bytes = axum::body::to_bytes(r2.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&r2_bytes).contains(&issued_token));
    let r2_json: Value = serde_json::from_slice(&r2_bytes).unwrap();
    assert_eq!(r2_json["code"], "failed_precondition");
    assert_eq!(r2_json["reason"], "IDEMPOTENCY_REPLAY_REDACTED");

    let r_conflict = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        "/v1/deployment-keys",
        "rest-tok",
        &[
            ("idempotency-key", "idem-grp-1"),
            ("content-type", "application/json"),
        ],
        &payload_b,
    )
    .await;
    assert_eq!(r_conflict.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn webhooks_block_ssrf_sign_v1_v1a_rotate_keys_and_handle_410_gone() {
    for bad in [
        "http://127.0.0.1/hook",
        "http://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/hook",
        "https://[::1]/hook",
        "https://[::ffff:169.254.169.254]/hook",
        "http://0xa9fea9fe/hook",
        "http://0177.0.0.1/hook",
        "http://127.1/hook",
        "https://[fe80::1%25eth0]/hook",
        "https://[64:ff9b::10.0.0.1]/hook",
        "https://[2002:7f00:1::]/hook",
        "https://[2001::1]/hook",
        "https://[fec0::1]/hook",
        "https://[100::1]/hook",
        "https://[::127.0.0.1]/hook",
        "https://localhost./hook",
        "https://metadata.google.internal./hook",
        "https://user:pass@hooks.example.com/hook",
        "https://hooks.example.com/a#frag",
        "https://hooks.example.com/a\r\nX-Inject: 1",
        "https://hooks.example.com/\\bad",
        "https://localhost/hook",
        "https://metadata.google.internal/hook",
        "ftp://hooks.example.com/hook",
    ] {
        assert!(
            validate_webhook_url(bad).is_err(),
            "expected SSRF rejection for {bad}"
        );
    }
    assert!(validate_webhook_url("https://hooks.example.com/events").is_ok());

    let app_state = AppState::init(StorageBackend::Memory, true).unwrap();
    let store = WebhookStore::new(
        app_state.kv.clone(),
        app_state.limits.clone(),
        app_state
            .signing_key
            .derive_aead_key("grdr.test.webhook.seal"),
    );
    let (ep_ed, secret_ed) = store
        .create_endpoint(
            "org-1",
            CreateWebhookEndpointRequest {
                url: "https://hooks.example.com/ed25519".into(),
                topics: vec!["finding.opened".into()],
                signing_algorithm: WebhookSigningAlg::Ed25519,
            },
        )
        .await
        .unwrap();
    assert!(secret_ed.is_none());
    assert!(ep_ed.public_key_b64.is_some());

    let (_, hdrs) = store
        .prepare_signed_test_delivery("org-1", &ep_ed.id)
        .await
        .unwrap();
    assert!(hdrs.webhook_signature.starts_with("v1a,"));

    // Rotate key produces two space-separated v1a signatures during transition window.
    store.rotate_key("org-1", &ep_ed.id, None).await.unwrap();
    let (_, hdrs_rot) = store
        .prepare_signed_test_delivery("org-1", &ep_ed.id)
        .await
        .unwrap();
    assert_eq!(hdrs_rot.webhook_signature.split_whitespace().count(), 2);

    // HTTP 410 Gone disables endpoint permanently.
    let next_state = store
        .record_delivery_status("org-1", &ep_ed.id, Some(410))
        .await
        .unwrap();
    assert_eq!(
        next_state,
        super::webhooks::WebhookEndpointState::DisabledGone
    );
    assert!(
        store
            .prepare_signed_test_delivery("org-1", &ep_ed.id)
            .await
            .is_err()
    );

    // HMAC-SHA256 v1 signature matches Standard Webhooks HMAC format
    let (ep_hmac, whsec) = store
        .create_endpoint(
            "org-1",
            CreateWebhookEndpointRequest {
                url: "https://hooks.example.com/hmac".into(),
                topics: vec!["finding.opened".into()],
                signing_algorithm: WebhookSigningAlg::HmacSha256,
            },
        )
        .await
        .unwrap();
    let raw_secret = B64
        .decode(whsec.unwrap().strip_prefix("whsec_").unwrap())
        .unwrap();
    let (_, hmac_hdrs) = store
        .prepare_signed_test_delivery("org-1", &ep_hmac.id)
        .await
        .unwrap();
    let mut signed =
        format!("{}.{}.", hmac_hdrs.webhook_id, hmac_hdrs.webhook_timestamp).into_bytes();
    signed.extend_from_slice(&hmac_hdrs.body);
    let expected = format!("v1,{}", B64.encode(hmac_sha256(&raw_secret, &signed)));
    assert_eq!(hmac_hdrs.webhook_signature, expected);

    // Cross-tenant isolation: org-2 cannot read, rotate, or delete org-1 endpoints.
    assert!(store.get_endpoint("org-2", &ep_hmac.id).await.is_err());
    assert!(store.rotate_key("org-2", &ep_hmac.id, None).await.is_err());
    assert!(
        store
            .delete_endpoint("org-2", &ep_hmac.id, None)
            .await
            .is_err()
    );
    let _ = verify_bytes;
}

#[tokio::test]
async fn rest_authz_operator_isolation_new_endpoints_redaction_and_non_json_idempotency() {
    let mut principal_tokens = BTreeMap::new();
    principal_tokens.insert(
        "human-admin".into(),
        PrincipalIdentity {
            principal_id: "alice".into(),
            tenant_id: "org-1".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    principal_tokens.insert(
        "narrow-reader".into(),
        PrincipalIdentity {
            principal_id: "bob".into(),
            tenant_id: "org-1".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["auditor".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    principal_tokens.insert(
        "op-writer".into(),
        PrincipalIdentity {
            principal_id: "op-writer".into(),
            tenant_id: "operator-realm".into(),
            plane: AuthPlane::Operator,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["gitops-operator".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    principal_tokens.insert(
        "agent-tok".into(),
        PrincipalIdentity {
            principal_id: "agent:triage".into(),
            tenant_id: "org-1".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    let security = ServerSecurityConfig {
        api_token: Some("rest-tok".into()),
        operator_token: Some("op-tok".into()),
        principal_tokens,
        ..Default::default()
    };

    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let console_app =
        routes::build_console_router_with_security(state.clone(), None, security.clone());
    let operator_app = routes::build_operator_router_with_security(state, None, security);

    // D-70 isolation: the GitOps lock is administered on the Operator plane only.
    let console_put = oneshot_confirmed(
        &console_app,
        axum::http::Method::PUT,
        "/v1/gitops-binding",
        "human-admin",
        &[
            ("idempotency-key", "idem-bind-console"),
            ("content-type", "application/json"),
        ],
        br#"{"source":"none"}"#,
    )
    .await;
    assert_eq!(console_put.status(), StatusCode::METHOD_NOT_ALLOWED);

    let op_with_console_tok = operator_app
        .clone()
        .oneshot(
            Request::put("/v1/gitops-binding")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header("idempotency-key", "idem-bind-wrongtok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b"{\"source\":\"none\"}".as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(op_with_console_tok.status(), StatusCode::UNAUTHORIZED);

    let op_ok = oneshot_confirmed(
        &operator_app,
        axum::http::Method::PUT,
        "/v1/gitops-binding",
        "op-writer",
        &[
            ("idempotency-key", "idem-op-1"),
            ("content-type", "application/json"),
        ],
        br#"{"source":"none"}"#,
    )
    .await;
    assert_eq!(op_ok.status(), StatusCode::OK);

    let op_bad_etag = oneshot_confirmed(
        &operator_app,
        axum::http::Method::PUT,
        "/v1/gitops-binding",
        "op-writer",
        &[
            ("idempotency-key", "idem-op-put-bad-etag"),
            ("if-match", "\"999\""),
            ("content-type", "application/json"),
        ],
        br#"{"source":"none"}"#,
    )
    .await;
    assert_eq!(op_bad_etag.status(), StatusCode::CONFLICT);

    // Operator binding endpoint is Operator-only and enforces If-Match on reconcile.
    let console_op_bind = console_app
        .clone()
        .oneshot(
            Request::get("/v1/operator/gitops-binding")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(console_op_bind.status(), StatusCode::NOT_FOUND);

    let cross_op_bind = operator_app
        .clone()
        .oneshot(
            Request::get("/v1/operator/gitops-binding")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_op_bind.status(), StatusCode::UNAUTHORIZED);

    let bundle_resp = console_app
        .clone()
        .oneshot(
            Request::get("/v1/gitops-bundle")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bundle_resp.status(), StatusCode::OK);
    let bundle_bytes = axum::body::to_bytes(bundle_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let bundle_json: serde_json::Value = serde_json::from_slice(&bundle_bytes).unwrap();
    let reconcile_body = serde_json::to_vec(&json!({ "bundle": bundle_json })).unwrap();
    let reconcile_bad_etag = oneshot_confirmed(
        &operator_app,
        axum::http::Method::POST,
        "/v1/gitops-binding:reconcile",
        "op-writer",
        &[
            ("idempotency-key", "idem-op-reconcile-etag"),
            ("if-match", "\"999\""),
            ("content-type", "application/json"),
        ],
        &reconcile_body,
    )
    .await;
    assert!(matches!(
        reconcile_bad_etag.status(),
        StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT
    ));

    // Narrow scope & AgentSession lineage blocked across sensitive REST endpoints.
    for (tok, path, body) in [
        (
            "narrow-reader",
            "/v1/deployment-keys",
            json!({ "name": "k1" }),
        ),
        (
            "narrow-reader",
            "/v1/webhook-endpoints",
            json!({ "url": "https://hooks.example.com/e" }),
        ),
        ("agent-tok", "/v1/deployment-keys", json!({ "name": "k1" })),
        (
            "agent-tok",
            "/v1/webhook-endpoints",
            json!({ "url": "https://hooks.example.com/e" }),
        ),
    ] {
        let idem = format!("idem-{tok}-{path}");
        let body_bytes = serde_json::to_vec(&body).unwrap();
        let resp = oneshot_confirmed(
            &console_app,
            axum::http::Method::POST,
            path,
            tok,
            &[
                ("idempotency-key", &idem),
                ("content-type", "application/json"),
            ],
            &body_bytes,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for {tok} on {path}"
        );
    }

    // New REST endpoints: /v1/ingest, /v1/browser-policies, POST /v1/containments, and quoted ETags.
    let bp_list = console_app
        .clone()
        .oneshot(
            Request::get("/v1/browser-policies")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bp_list.status(), StatusCode::OK);

    let ingest_resp = console_app
        .clone()
        .oneshot(
            Request::post("/v1/ingest")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "deviceId": "dev-1",
                        "attempts": [],
                        "receipts": []
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ingest_resp.status(), StatusCode::UNAUTHORIZED);

    let packs_resp = console_app
        .clone()
        .oneshot(
            Request::get("/v1/packs")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let packs_etag = packs_resp
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(packs_etag.starts_with('"') && packs_etag.ends_with('"'));
    let packs_304 = console_app
        .clone()
        .oneshot(
            Request::get("/v1/packs")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header(header::IF_NONE_MATCH, packs_etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(packs_304.status(), StatusCode::NOT_MODIFIED);

    // IdempotencyCache preserves exact raw bytes & content-type for non-JSON responses.
    let cache_state = AppState::init(StorageBackend::Memory, true).unwrap();
    let cache = IdempotencyCache::new(cache_state.kv.clone(), cache_state.limits.clone());
    let key = IdempotencyCache::composite_key("org-1", "alice", "POST", "/v1/export", "k-raw");
    assert!(matches!(
        cache.begin("org-1", &key, b"{}").await,
        IdempotencyLookup::Miss
    ));
    cache
        .finish(
            "org-1",
            &key,
            b"{}",
            200,
            Some("text/plain".into()),
            b"line1
line2",
        )
        .await
        .unwrap();
    match cache.begin("org-1", &key, b"{}").await {
        IdempotencyLookup::Replay {
            content_type, body, ..
        } => {
            assert_eq!(content_type.as_deref(), Some("text/plain"));
            assert_eq!(
                body,
                b"line1
line2"
            );
        }
        other => panic!("expected replay, got {other:?}"),
    }
}

#[tokio::test]
async fn rest_ingest_browser_policy_containment_webhook_gitops_and_rule_actions() {
    let mut principal_tokens = BTreeMap::new();
    principal_tokens.insert(
        "human-admin".into(),
        PrincipalIdentity {
            principal_id: "alice".into(),
            tenant_id: "org-1".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    principal_tokens.insert(
        "responder".into(),
        PrincipalIdentity {
            principal_id: "carol".into(),
            tenant_id: "org-1".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["responder".into()],
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    principal_tokens.insert(
        "op-reader".into(),
        PrincipalIdentity {
            principal_id: "op-alice".into(),
            tenant_id: "operator-realm".into(),
            plane: AuthPlane::Operator,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["platform-observer".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    let security = ServerSecurityConfig {
        api_token: Some("rest-tok".into()),
        principal_tokens,
        ..Default::default()
    };
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let over_batch = state.limits.server.rest.max_batch_events + 1;
    let app = routes::build_console_router_with_security(state.clone(), None, security.clone());
    let operator_app = routes::build_operator_router_with_security(state, None, security);

    // 1. Ingest requires device proof before processing the batch.
    let ingest_resp = app
        .clone()
        .oneshot(
            Request::post("/v1/ingest")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header("idempotency-key", "idem-ingest-over")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "device_id": "dev-1",
                        "attempts": vec![json!({}); over_batch],
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ingest_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Invalid update_browser_policy, create_containment, and webhook :send-test payloads rejected.
    let bp_bad = oneshot_confirmed(
        &app,
        axum::http::Method::PUT,
        "/v1/browser-policies/bp-1",
        "human-admin",
        &[
            ("idempotency-key", "idem-bp-bad"),
            ("content-type", "application/json"),
        ],
        b"{not-json",
    )
    .await;
    assert_eq!(bp_bad.status(), StatusCode::BAD_REQUEST);

    let ks_bad = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        "/v1/containments",
        "responder",
        &[
            ("idempotency-key", "idem-ks-bad"),
            ("content-type", "application/json"),
        ],
        b"{not-json",
    )
    .await;
    assert_eq!(ks_bad.status(), StatusCode::BAD_REQUEST);

    let wh_body = serde_json::to_vec(&json!({
        "url": "https://hooks.example.com/events",
        "topics": ["finding.opened"],
        "signingAlgorithm": "hmac_sha256"
    }))
    .unwrap();
    let wh_create = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        "/v1/webhook-endpoints",
        "human-admin",
        &[
            ("idempotency-key", "idem-wh-create-1"),
            ("content-type", "application/json"),
        ],
        &wh_body,
    )
    .await;
    assert_eq!(wh_create.status(), StatusCode::OK);
    let wh_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(wh_create.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let ep_id = wh_json["endpoint"]["id"].as_str().unwrap().to_owned();

    let send_path = format!("/v1/webhook-endpoints/{ep_id}:send-test");
    let send_unkeyed = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        &send_path,
        "human-admin",
        &[],
        b"",
    )
    .await;
    assert_eq!(send_unkeyed.status(), StatusCode::BAD_REQUEST);

    // 3. Valid /v1/rules/{id}:replay and :mode before GitOps lock.
    let rule_body = serde_json::to_vec(&json!({
        "pack_id": "pack-essentials-slice0",
        "title": "REST test watch rule",
        "description": "Created in REST test",
        "mode": 2,
        "matcher": {
            "action_classes": [1],
            "target_prefixes": [],
            "target_contains": ["rest-boundary"],
            "agents": []
        },
        "reason_template": "REST test"
    }))
    .unwrap();
    let create_rule_resp = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        "/v1/rules",
        "human-admin",
        &[
            ("idempotency-key", "idem-rule-create-1"),
            ("content-type", "application/json"),
        ],
        &rule_body,
    )
    .await;
    assert_eq!(create_rule_resp.status(), StatusCode::OK);
    let rule_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(create_rule_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let rule_id = rule_json["rule"]["id"].as_str().unwrap().to_owned();

    let replay_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/rules/{rule_id}:replay"))
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header("idempotency-key", "idem-rule-replay-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "candidateMode": "block" })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);

    let mode_path = format!("/v1/rules/{rule_id}:mode");
    let mode_body = serde_json::to_vec(&json!({ "mode": "ask" })).unwrap();
    let mode_resp = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        &mode_path,
        "human-admin",
        &[
            ("idempotency-key", "idem-rule-mode-1"),
            ("content-type", "application/json"),
        ],
        &mode_body,
    )
    .await;
    assert_eq!(mode_resp.status(), StatusCode::OK);

    // 4. The signed bundle export is the tenant's own policy: a console read with no operator
    // route, and it carries the next bundle version.
    let operator_bundle = operator_app
        .clone()
        .oneshot(
            Request::get("/v1/gitops-bundle")
                .header(header::AUTHORIZATION, "Bearer op-reader")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(operator_bundle.status(), StatusCode::NOT_FOUND);

    let bundle_resp = app
        .oneshot(
            Request::get("/v1/gitops-bundle")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bundle_resp.status(), StatusCode::OK);
    let bundle_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(bundle_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bundle_json["version"], 1);
    assert!(
        bundle_json["signatureB64"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
}

#[tokio::test]
async fn rest_confirmation_bypasses_containment_release_idempotency_and_hardening() {
    let signer = SigningKeypair::from_seed(sha256_digest(b"rest-alice-stepup"));
    let mut principal_tokens = BTreeMap::new();
    principal_tokens.insert(
        "human-admin".into(),
        PrincipalIdentity {
            principal_id: "alice".into(),
            tenant_id: crate::auth::DEFAULT_TENANT.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    principal_tokens.insert(
        "responder".into(),
        PrincipalIdentity {
            principal_id: "carol".into(),
            tenant_id: crate::auth::DEFAULT_TENANT.into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["responder".into()],
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    let mut step_up_public_keys = BTreeMap::new();
    step_up_public_keys.insert("alice".into(), signer.public_key_b64());
    let security = ServerSecurityConfig {
        api_token: Some("rest-tok".into()),
        principal_tokens,
        step_up_public_keys,
        ..Default::default()
    };
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = routes::build_console_router_with_security(state.clone(), None, security.clone());

    let create_rule_body = serde_json::to_vec(&json!({
        "title": "REST hardening test rule",
        "mode": "watch",
        "matcher": { "action_classes": [1], "target_prefixes": [], "target_contains": ["rest-582"], "agents": [] },
        "reason_template": "REST test"
    }))
    .unwrap();

    // B1: StepUpVerified + Ed25519 X-Grdr-Step-Up-Proof without X-Grdr-Confirm-Nonce must be refused.
    let (st_chal, chal_bytes) = {
        let r = app
            .clone()
            .oneshot(
                Request::post("/v1/step-up:challenge")
                    .header(header::AUTHORIZATION, "Bearer human-admin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let st = r.status();
        let b = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        (st, serde_json::from_slice::<Value>(&b).unwrap())
    };
    assert_eq!(st_chal, StatusCode::OK, "{chal_bytes}");
    let chal = chal_bytes["challenge"]["challenge"].as_str().unwrap();
    let body_sha = sha256_hex(&create_rule_body);
    let sig = signer.sign_bytes(
        STEP_UP_DOMAIN,
        &proof_payload(
            "alice",
            chal,
            ProofScope {
                method: "POST",
                path: "/v1/rules",
                if_match: "",
                body_sha256: &body_sha,
            },
        ),
    );
    let st_stepup_bypass = app
        .clone()
        .oneshot(
            Request::post("/v1/rules")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header("idempotency-key", "idem-rest-b1-rule")
                .header(CHALLENGE_HEADER, chal)
                .header(PROOF_HEADER, sig)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(create_rule_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(st_stepup_bypass.status(), StatusCode::PRECONDITION_FAILED);
    let bypass_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(st_stepup_bypass.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        bypass_json["details"][1]["debug"]["code"],
        CODE_CONFIRM_CONSEQUENCE_REQUIRED
    );

    // B1 (Typed REST): POST /v1/containments, DELETE /v1/rules/{id}, DELETE /v1/deployment-keys/{id}
    // all refuse StepUpVerified when X-Grdr-Confirm-Nonce/Typed are absent.
    for (method, uri, body) in [
        (
            axum::http::Method::POST,
            "/v1/containments",
            serde_json::to_vec(
                &json!({"action": "kill", "scope": "organisation", "targetId": "*", "reason": "test"}),
            )
            .unwrap(),
        ),
        (
            axum::http::Method::DELETE,
            "/v1/rules/nonexistent",
            Vec::new(),
        ),
        (
            axum::http::Method::DELETE,
            "/v1/deployment-keys/key-nonexistent",
            Vec::new(),
        ),
    ] {
        let caller = if uri == "/v1/containments" {
            "responder"
        } else {
            "human-admin"
        };
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {caller}"))
            .header("idempotency-key", format!("idem-b1-typed-{uri}"))
            .header("x-grdr-confirm", "confirmed");
        if !body.is_empty() {
            b = b.header(header::CONTENT_TYPE, "application/json");
        }
        let resp = app
            .clone()
            .oneshot(b.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PRECONDITION_FAILED,
            "{uri} was not refused without typed confirmation"
        );
    }

    // B1 (BFF passkey proof without X-Grdr-Confirm-Nonce): also refused.
    let bff = std::sync::Arc::new(
        Bff::new(
            state.clone(),
            AuthPlane::Console,
            "https://console.example.test".parse().unwrap(),
        )
        .unwrap(),
    );
    let mut bff_sec = security.clone();
    bff_sec.bff = Some(bff.clone());
    let bff_app = routes::build_console_router_with_security(state.clone(), None, bff_sec);
    let set_cookie = bff
        .issue(Account {
            id: "alice".into(),
            tenant: crate::auth::DEFAULT_TENANT.into(),
            roles: crate::access::builtin_roles_without_response(),
        })
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let sess_resp = bff_app
        .clone()
        .oneshot(
            Request::get("/bff/session")
                .header("host", "console.example.test")
                .header("cookie", &cookie)
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let sess_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(sess_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let csrf = sess_json["csrf_token"].as_str().unwrap().to_owned();
    let mut passkey = SoftPasskey::generate();
    let reg_start = bff_app
        .clone()
        .oneshot(
            Request::post("/auth/webauthn/register/start")
                .header("host", "console.example.test")
                .header("origin", "https://console.example.test")
                .header("cookie", &cookie)
                .header("sec-fetch-site", "same-origin")
                .header("x-grdr-csrf", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"label": "rest-pk"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let reg_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(reg_start.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let reg_att = passkey.registration_json(
        reg_json["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap(),
        "console.example.test",
        "https://console.example.test",
    );
    let reg_fin = bff_app
        .clone()
        .oneshot(
            Request::post("/auth/webauthn/register/finish")
                .header("host", "console.example.test")
                .header("origin", "https://console.example.test")
                .header("cookie", &cookie)
                .header("sec-fetch-site", "same-origin")
                .header("x-grdr-csrf", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "id": reg_json["id"], "credential": reg_att }))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_fin.status(), StatusCode::NO_CONTENT);
    let pk_start = bff_app
        .clone()
        .oneshot(
            Request::post("/auth/webauthn/step-up/start")
                .header("host", "console.example.test")
                .header("origin", "https://console.example.test")
                .header("cookie", &cookie)
                .header("sec-fetch-site", "same-origin")
                .header("x-grdr-csrf", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "method": "POST",
                        "path": "/v1/rules",
                        "if_match": "",
                        "content_type": "application/json",
                        "body_sha256": body_sha,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let pk_start_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(pk_start.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let pk_assert = passkey.assertion_json(
        pk_start_json["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap(),
        "console.example.test",
        "https://console.example.test",
    );
    let pk_fin = bff_app
        .clone()
        .oneshot(
            Request::post("/auth/webauthn/step-up/finish")
                .header("host", "console.example.test")
                .header("origin", "https://console.example.test")
                .header("cookie", &cookie)
                .header("sec-fetch-site", "same-origin")
                .header("x-grdr-csrf", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "id": pk_start_json["id"], "credential": pk_assert }),
                    )
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let pk_fin_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(pk_fin.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let pk_proof = pk_fin_json["proof"].as_str().unwrap();
    let pk_bypass = bff_app
        .clone()
        .oneshot(
            Request::post("/v1/rules")
                .header("host", "console.example.test")
                .header("origin", "https://console.example.test")
                .header("cookie", &cookie)
                .header("sec-fetch-site", "same-origin")
                .header("x-grdr-csrf", &csrf)
                .header("idempotency-key", "idem-b1-pk-bypass")
                .header("x-grdr-passkey-proof", pk_proof)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(create_rule_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pk_bypass.status(), StatusCode::PRECONDITION_FAILED);

    // B2: POST /v1/containments/{id}:release resolves expected_typed_name == "release",
    // rejects "fleet-kill" with GRDR-AUTH-0012, and executes the release when typed "release".
    let engage_body = serde_json::to_vec(
        &json!({"action": "kill", "scope": "organisation", "targetId": "*", "reason": "drill"}),
    )
    .unwrap();
    let engage_resp = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        "/v1/containments",
        "responder",
        &[
            ("idempotency-key", "idem-b2-engage"),
            ("content-type", "application/json"),
        ],
        &engage_body,
    )
    .await;
    assert_eq!(engage_resp.status(), StatusCode::OK);
    let engage_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(engage_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let release_uri = format!(
        "/v1/containments/{}:release",
        engage_json["containment"]["id"].as_str().unwrap()
    );

    let release_numeric_body = serde_json::to_vec(&json!({"reason": "done"})).unwrap();
    let rel_preview = app
        .clone()
        .oneshot(
            Request::post(&release_uri)
                .header(header::AUTHORIZATION, "Bearer responder")
                .header(header::CONTENT_TYPE, "application/json")
                .header(PREVIEW_HEADER, "true")
                .body(Body::from(release_numeric_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rel_preview.status(), StatusCode::OK);
    let rel_preview_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(rel_preview.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rel_preview_json["expected_typed_name"], "release");
    let rel_nonce = rel_preview_json["nonce"].as_str().unwrap().to_owned();

    // B2 + B3: Wrong phrase "fleet-kill" fails with GRDR-AUTH-0012 AND aborts idem-b2-release.
    let rel_wrong = app
        .clone()
        .oneshot(
            Request::post(&release_uri)
                .header(header::AUTHORIZATION, "Bearer responder")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "idem-b2-release")
                .header(NONCE_HEADER, &rel_nonce)
                .header(TYPED_HEADER, "fleet-kill")
                .body(Body::from(release_numeric_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rel_wrong.status(), StatusCode::PRECONDITION_FAILED);
    let wrong_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(rel_wrong.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        wrong_json["details"][1]["debug"]["code"],
        CODE_CONFIRM_TYPED_MISMATCH
    );

    // Retry with same Idempotency-Key + fresh nonce + "release" executes cleanly!
    let rel_ok = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        &release_uri,
        "responder",
        &[
            ("idempotency-key", "idem-b2-release"),
            ("content-type", "application/json"),
        ],
        &release_numeric_body,
    )
    .await;
    assert_eq!(rel_ok.status(), StatusCode::OK);

    // Reusing same Idempotency-Key after success replays cached 200 without re-consuming nonce.
    let rel_replay = app
        .clone()
        .oneshot(
            Request::post(&release_uri)
                .header(header::AUTHORIZATION, "Bearer responder")
                .header(header::CONTENT_TYPE, "application/json")
                .header("idempotency-key", "idem-b2-release")
                .header(NONCE_HEADER, "cn_consumed_or_stale")
                .body(Body::from(release_numeric_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rel_replay.status(), StatusCode::OK);
    assert_eq!(
        rel_replay.headers().get("idempotent-replay").unwrap(),
        "true"
    );

    // B3: Expired/invalid nonce (GRDR-AUTH-0011) must also abort Idempotency-Key so retry works.
    let wh_create = oneshot_confirmed(
        &app,
        axum::http::Method::POST,
        "/v1/webhook-endpoints",
        "human-admin",
        &[
            ("idempotency-key", "idem-b3-wh-create"),
            ("content-type", "application/json"),
        ],
        &serde_json::to_vec(&json!({
            "url": "https://hooks.example.com/b3",
            "topics": ["finding.opened"],
            "signingAlgorithm": "hmac_sha256"
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(wh_create.status(), StatusCode::OK);
    let wh_val: Value = serde_json::from_slice(
        &axum::body::to_bytes(wh_create.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let ep_id = wh_val["endpoint"]["id"].as_str().unwrap().to_owned();
    let patch_uri = format!("/v1/webhook-endpoints/{ep_id}");
    let patch_body =
        serde_json::to_vec(&json!({ "topics": ["finding.opened", "rule.updated"] })).unwrap();

    let bad_nonce_resp = app
        .clone()
        .oneshot(
            Request::patch(&patch_uri)
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header("idempotency-key", "idem-b3-wh-patch")
                .header(NONCE_HEADER, "cn_bad_0011")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(patch_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_nonce_resp.status(), StatusCode::PRECONDITION_FAILED);
    let bad_nonce_val: Value = serde_json::from_slice(
        &axum::body::to_bytes(bad_nonce_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        bad_nonce_val["details"][1]["debug"]["code"],
        CODE_CONFIRM_NONCE_INVALID
    );

    let patch_ok = oneshot_confirmed(
        &app,
        axum::http::Method::PATCH,
        &patch_uri,
        "human-admin",
        &[
            ("idempotency-key", "idem-b3-wh-patch"),
            ("content-type", "application/json"),
        ],
        &patch_body,
    )
    .await;
    assert_eq!(patch_ok.status(), StatusCode::OK);

    // B5 (REST fallback): PATCH /v1/webhook-endpoints/{id} recorded action.confirmed in audit trail.
    {
        let g = state.inner.read().await;
        let fallback_entry = g
            .audit
            .iter()
            .find(|e| e.kind == "action.confirmed" && e.target.contains(&ep_id))
            .expect("REST fallback action.confirmed entry");
        assert_eq!(fallback_entry.actor, "alice");
        assert!(fallback_entry.summary.contains("[confirm:"));
        assert!(fallback_entry.summary.contains("class=consequence"));
    }

    // H2: Whitespace path param DELETE /v1/rules/%20%20 preview refused (TYPED_TARGET_MISSING).
    let ws_preview = app
        .clone()
        .oneshot(
            Request::delete("/v1/rules/%20%20")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header(PREVIEW_HEADER, "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ws_preview.status(), StatusCode::BAD_REQUEST);
    let ws_val: Value = serde_json::from_slice(
        &axum::body::to_bytes(ws_preview.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ws_val["details"][0]["debug"]["reason"],
        "TYPED_TARGET_MISSING"
    );

    // H2: AssuranceRule::None REST endpoints refuse preview requests cleanly.
    for (method, uri, body) in [
        (
            axum::http::Method::POST,
            "/v1/webhook-endpoints",
            b"{}".to_vec(),
        ),
        (
            axum::http::Method::POST,
            &format!("/v1/webhook-endpoints/{ep_id}:send-test"),
            Vec::new(),
        ),
        (axum::http::Method::PATCH, "/v1/findings/f1", b"{}".to_vec()),
        (axum::http::Method::POST, "/v1/guard", b"{}".to_vec()),
        (
            axum::http::Method::POST,
            "/v1/rules/r1:replay",
            b"{}".to_vec(),
        ),
        (
            axum::http::Method::POST,
            "/v1/policy-changes/pc1:check",
            Vec::new(),
        ),
        (
            axum::http::Method::POST,
            "/v1/policy-changes/pc1:simulate",
            Vec::new(),
        ),
    ] {
        let tok = if uri.starts_with("/v1/findings/") {
            "responder"
        } else {
            "human-admin"
        };
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .header(PREVIEW_HEADER, "true")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "None endpoint {uri} allowed preview unexpectedly"
        );
        let err_val: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            err_val["details"][0]["debug"]["reason"],
            "CONFIRM_PREVIEW_NOT_REQUIRED"
        );
    }

    // Percent-encoded `:` (%3A / %3a) must not bypass ConfirmClass::None preview refusal, If-Match, or parameter extraction.
    for (uri, body) in [
        ("/v1/rules/r1%3Areplay", b"{}".to_vec()),
        ("/v1/rules/r1%3areplay", b"{}".to_vec()),
        ("/v1/policy-changes/pc1%3Acheck", Vec::new()),
        ("/v1/policy-changes/pc1%3Asimulate", Vec::new()),
        (
            &format!("/v1/webhook-endpoints/{ep_id}%3Asend-test"),
            Vec::new(),
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::post(uri)
                    .header(header::AUTHORIZATION, "Bearer human-admin")
                    .header(PREVIEW_HEADER, "true")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "encoded None endpoint {uri} bypassed preview refusal"
        );
        let err_val: Value = serde_json::from_slice(
            &axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            err_val["details"][0]["debug"]["reason"],
            "CONFIRM_PREVIEW_NOT_REQUIRED"
        );
    }

    let enc_mode_preview = app
        .clone()
        .oneshot(
            Request::post("/v1/rules/rule-encoded-7%3Amode")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header(PREVIEW_HEADER, "true")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b"{}".to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enc_mode_preview.status(), StatusCode::OK);
    let enc_mode_val: Value = serde_json::from_slice(
        &axum::body::to_bytes(enc_mode_preview.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        enc_mode_val["summary"]
            .as_str()
            .unwrap_or_default()
            .contains("(rule-encoded-7)"),
        "encoded path failed to decode id into preview summary: {enc_mode_val}"
    );
    let enc_mode_nonce = enc_mode_val["nonce"].as_str().unwrap().to_owned();

    let enc_etag_mismatch = app
        .clone()
        .oneshot(
            Request::post("/v1/rules/rule-encoded-7%3Amode")
                .header(header::AUTHORIZATION, "Bearer human-admin")
                .header("idempotency-key", "idem-enc-etag-1")
                .header("if-match", "\"stale-etag\"")
                .header(NONCE_HEADER, &enc_mode_nonce)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b"{}".to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enc_etag_mismatch.status(), StatusCode::CONFLICT);
    let enc_etag_val: Value = serde_json::from_slice(
        &axum::body::to_bytes(enc_etag_mismatch.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        enc_etag_val["details"][0]["debug"]["reason"],
        "ETAG_MISMATCH"
    );

    for bad_uri in [
        "/v1/rules/r1%ZZ:replay",
        "/v1/rules/r1%FF:replay",
        "/v1/rules/r1%00:replay",
    ] {
        let bad_resp = app
            .clone()
            .oneshot(
                Request::post(bad_uri)
                    .header(header::AUTHORIZATION, "Bearer human-admin")
                    .header(PREVIEW_HEADER, "true")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(b"{}".to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
        let bad_val: Value = serde_json::from_slice(
            &axum::body::to_bytes(bad_resp.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            bad_val["details"][0]["debug"]["reason"],
            "INVALID_PATH_ENCODING"
        );
    }
}
