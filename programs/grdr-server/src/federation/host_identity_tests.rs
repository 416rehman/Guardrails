// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::http::StatusCode;
use grdr_crypto::SigningKeypair;
use grdr_identity::jwt_keys::{JwtHeaderFields, keypair_to_jwk, sign_jwt_with_key};
use jiff::Timestamp;
use serde_json::{Value, json};

use super::FederationState;
use super::runtime::test_limits;
use super::tests::{send_json, test_security_config};
use crate::access::host_identity::ASSERTION_TOKEN_TYPE;
use crate::auth::DEFAULT_TENANT;
use crate::routes;
use crate::store::{AppState, StorageBackend};

const CONSOLE_TOKEN: &str = "console-secret";
const HOST: &str = "acme-edr";
const REGISTER: &str = "/grdr.api.identity.v1alpha1.IdentityService/RegisterHostTrust";
const LIST: &str = "/grdr.api.identity.v1alpha1.IdentityService/ListHostTrusts";
const WITHDRAW: &str = "/grdr.api.identity.v1alpha1.IdentityService/WithdrawHostTrust";
const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

struct Fixture {
    app: Router,
    state: AppState,
    host_key: SigningKeypair,
}

fn fixture() -> Fixture {
    let state = AppState::init(StorageBackend::Memory, false).expect("state");
    let federation = FederationState::try_new(
        state.clone(),
        FederationState::TEST_PUBLIC_URL.to_owned(),
        test_limits(),
    )
    .expect("federation");
    let app = routes::build_console_router_with_federation(
        state.clone(),
        None,
        test_security_config(),
        federation,
    );
    Fixture {
        app,
        state,
        host_key: SigningKeypair::generate().expect("host key"),
    }
}

impl Fixture {
    async fn register(&self, roles: &[&str], max_assertion_secs: Option<u32>) -> StatusCode {
        let mut body = json!({
            "host_id": HOST,
            "jwks": {"keys": [keypair_to_jwk(&self.host_key)]},
            "allowed_roles": roles,
        });
        if let Some(secs) = max_assertion_secs {
            body["max_assertion_secs"] = json!(secs);
        }
        send_json(
            &self.app,
            "POST",
            REGISTER,
            Some(CONSOLE_TOKEN),
            &[],
            Some(body),
        )
        .await
        .0
    }

    async fn exchange(&self, assertion: &str) -> (StatusCode, Value) {
        send_json(
            &self.app,
            "POST",
            "/oauth2/token",
            None,
            &[],
            Some(json!({
                "grant_type": TOKEN_EXCHANGE,
                "subject_token": assertion,
                "subject_token_type": ASSERTION_TOKEN_TYPE,
            })),
        )
        .await
    }

    async fn call(&self, path: &str, token: &str, body: Value) -> StatusCode {
        send_json(&self.app, "POST", path, Some(token), &[], Some(body))
            .await
            .0
    }
}

fn claims(role: &str, jti: &str) -> Value {
    let now = Timestamp::now().as_second();
    json!({
        "iss": HOST,
        "sub": "alice@partner.example",
        "aud": FederationState::TEST_PUBLIC_URL,
        "org": DEFAULT_TENANT,
        "role": role,
        "iat": now,
        "exp": now.saturating_add(120),
        "jti": jti,
    })
}

fn sign(key: &SigningKeypair, claims: &Value) -> String {
    let header = JwtHeaderFields {
        alg: "EdDSA".into(),
        typ: "JWT".into(),
        kid: Some(key.key_id().to_owned()),
        jwk: None,
    };
    sign_jwt_with_key(key, &header, claims).expect("sign assertion")
}

fn reason(body: &Value) -> String {
    body.to_string()
}

#[tokio::test]
async fn an_allowed_assertion_buys_a_session_that_does_exactly_what_its_role_allows() {
    let fx = fixture();
    assert_eq!(fx.register(&["auditor"], None).await, StatusCode::OK);
    let (status, body) = fx
        .exchange(&sign(&fx.host_key, &claims("auditor", "jti-1")))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sub"], "host:acme-edr:alice@partner.example");
    assert_eq!(body["token_type"], "Bearer");
    let token = body["access_token"].as_str().expect("token").to_owned();
    assert!(token.starts_with("grdr_hs_"));

    assert_eq!(fx.call(LIST, &token, json!({})).await, StatusCode::OK);
    assert_eq!(
        fx.call(WITHDRAW, &token, json!({"host_id": HOST})).await,
        StatusCode::FORBIDDEN,
        "an auditor may read host trusts but not change them"
    );

    let audit = fx.state.inner.read().await;
    let accepted = audit
        .audit
        .iter()
        .find(|entry| entry.kind == "identity.host_exchange.accepted")
        .expect("the exchange is audited");
    assert_eq!(accepted.actor, "host:acme-edr:alice@partner.example");
    assert!(accepted.summary.contains(HOST));
    assert!(!accepted.summary.contains(&token));
}

#[tokio::test]
async fn a_role_the_organisation_did_not_allow_is_refused() {
    let fx = fixture();
    assert_eq!(fx.register(&["auditor"], None).await, StatusCode::OK);
    let (status, body) = fx
        .exchange(&sign(&fx.host_key, &claims("owner", "jti-owner")))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(reason(&body).contains("HOST_ROLE_NOT_ALLOWED"), "{body}");
}

#[tokio::test]
async fn an_assertion_is_accepted_once() {
    let fx = fixture();
    assert_eq!(fx.register(&["auditor"], None).await, StatusCode::OK);
    let assertion = sign(&fx.host_key, &claims("auditor", "jti-once"));
    assert_eq!(fx.exchange(&assertion).await.0, StatusCode::OK);
    let (status, body) = fx.exchange(&assertion).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(reason(&body).contains("HOST_ASSERTION_REPLAYED"), "{body}");
}

#[tokio::test]
async fn an_expired_assertion_is_refused() {
    let fx = fixture();
    assert_eq!(fx.register(&["auditor"], None).await, StatusCode::OK);
    let mut stale = claims("auditor", "jti-stale");
    let past = Timestamp::now().as_second().saturating_sub(600);
    stale["iat"] = json!(past.saturating_sub(60));
    stale["exp"] = json!(past);
    let (status, body) = fx.exchange(&sign(&fx.host_key, &stale)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(reason(&body).contains("HOST_ASSERTION_EXPIRED"), "{body}");
}

#[tokio::test]
async fn an_assertion_may_not_outlive_what_the_organisation_set_for_the_host() {
    let fx = fixture();
    assert_eq!(fx.register(&["auditor"], Some(60)).await, StatusCode::OK);
    let (status, body) = fx
        .exchange(&sign(&fx.host_key, &claims("auditor", "jti-long")))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        reason(&body).contains("HOST_ASSERTION_TOO_LONG_LIVED"),
        "{body}"
    );
}

#[tokio::test]
async fn a_statement_the_host_key_did_not_sign_or_for_another_server_is_refused() {
    let fx = fixture();
    assert_eq!(fx.register(&["auditor"], None).await, StatusCode::OK);
    let impostor = SigningKeypair::generate().expect("impostor key");
    let forged = sign(&impostor, &claims("auditor", "jti-forged"));
    let (status, body) = fx.exchange(&forged).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(reason(&body).contains("HOST_ASSERTION_INVALID"), "{body}");

    let mut elsewhere = claims("auditor", "jti-aud");
    elsewhere["aud"] = json!("https://other.example.internal");
    let (status, body) = fx.exchange(&sign(&fx.host_key, &elsewhere)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(reason(&body).contains("HOST_ASSERTION_AUDIENCE"), "{body}");
}

#[tokio::test]
async fn a_host_is_trusted_only_by_the_organisation_that_registered_it() {
    let fx = fixture();
    assert_eq!(fx.register(&["auditor"], None).await, StatusCode::OK);
    let mut other_org = claims("auditor", "jti-org");
    other_org["org"] = json!("org-acme");
    let (status, body) = fx.exchange(&sign(&fx.host_key, &other_org)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(reason(&body).contains("HOST_NOT_TRUSTED"), "{body}");
}

#[tokio::test]
async fn withdrawing_the_trust_refuses_the_next_exchange_and_ends_issued_sessions() {
    let fx = fixture();
    assert_eq!(fx.register(&["auditor"], None).await, StatusCode::OK);
    let (_, body) = fx
        .exchange(&sign(&fx.host_key, &claims("auditor", "jti-live")))
        .await;
    let token = body["access_token"].as_str().expect("token").to_owned();
    assert_eq!(fx.call(LIST, &token, json!({})).await, StatusCode::OK);

    assert_eq!(
        fx.call(WITHDRAW, CONSOLE_TOKEN, json!({"host_id": HOST}))
            .await,
        StatusCode::OK
    );

    assert_eq!(
        fx.call(LIST, &token, json!({})).await,
        StatusCode::UNAUTHORIZED,
        "an issued session stops working with the trust"
    );
    let (status, body) = fx
        .exchange(&sign(&fx.host_key, &claims("auditor", "jti-after")))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(reason(&body).contains("HOST_NOT_TRUSTED"), "{body}");
}

#[tokio::test]
async fn a_trust_cannot_name_a_role_the_organisation_lacks_or_an_unbounded_lifetime() {
    let fx = fixture();
    assert_eq!(
        fx.register(&["no-such-role"], None).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(fx.register(&[], None).await, StatusCode::BAD_REQUEST);
    assert_eq!(
        fx.register(&["auditor"], Some(0)).await,
        StatusCode::BAD_REQUEST
    );
    let ceiling = fx.state.limits.server.federation.host_assertion_max_secs;
    assert_eq!(
        fx.register(&["auditor"], Some(ceiling.saturating_add(1)))
            .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        fx.register(&["auditor"], Some(ceiling)).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn keys_come_from_exactly_one_source() {
    let fx = fixture();
    let both = json!({
        "host_id": HOST,
        "jwks": {"keys": [keypair_to_jwk(&fx.host_key)]},
        "jwks_uri": "https://keys.partner.example/jwks.json",
        "allowed_roles": ["auditor"],
    });
    assert_eq!(
        fx.call(REGISTER, CONSOLE_TOKEN, both).await,
        StatusCode::BAD_REQUEST
    );
    let plain_http = json!({
        "host_id": HOST,
        "jwks_uri": "http://keys.partner.example/jwks.json",
        "allowed_roles": ["auditor"],
    });
    assert_eq!(
        fx.call(REGISTER, CONSOLE_TOKEN, plain_http).await,
        StatusCode::BAD_REQUEST
    );
}
