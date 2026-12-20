// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use grdr_crypto::{SigningKeypair, sha256_digest};
use grdr_identity::jwt_keys::TokenKeyRing;
use grdr_identity::standards_adapters::{
    ID_JAG_TYP_V06, IdJagClaims, SecurityEventKind, SetSubjectIdentifier,
    build_security_event_token,
};
use grdr_identity::token_exchange::{DpopPayload, sign_dpop_proof};
use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_model::{CreateDeploymentKeyRequest, IdentityMode};
use grdr_server_config::BootSettings;
use jiff::Timestamp;
use tower::ServiceExt as _;
use uuid::Uuid;

use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
use crate::federation::FederationState;
use crate::federation::runtime::test_limits;
use crate::routes;
use crate::store::{AppState, StorageBackend};

pub(super) fn test_security_config() -> ServerSecurityConfig {
    let mut sec = ServerSecurityConfig {
        api_token: Some("console-secret".into()),
        operator_token: Some("operator-secret".into()),
        ..Default::default()
    };
    sec.principal_tokens.insert(
        "ordinary-caller".into(),
        PrincipalIdentity {
            principal_id: "usr_bob".into(),
            tenant_id: "org-default".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["auditor".into(), "policy-author".into()],
            assurance: ConfirmAssertion::None,
        },
    );
    sec.principal_tokens.insert(
        "target-alice".into(),
        PrincipalIdentity {
            principal_id: "usr_alice".into(),
            tenant_id: "org-default".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["owner".into(), "auditor".into()],
            assurance: ConfirmAssertion::None,
        },
    );
    sec.principal_tokens.insert(
        "acme-admin".into(),
        PrincipalIdentity {
            principal_id: "usr_acme".into(),
            tenant_id: "org-acme".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["owner".into(), "auditor".into()],
            assurance: ConfirmAssertion::None,
        },
    );
    sec
}

fn acme_router() -> (axum::Router, FederationState) {
    let state = crate::store::organisation_tests::tenant_with_id("Acme", "usr_acme", "org-acme");
    let federation = FederationState::from_app(state.clone());
    let mut security = test_security_config();
    security.api_token = None;
    let router =
        routes::build_console_router_with_federation(state, None, security, federation.clone());
    (router, federation)
}

pub(super) async fn send_json(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(tok) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = if let Some(val) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&val).expect("serialize")))
            .expect("req")
    } else {
        builder.body(Body::empty()).expect("req")
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

pub(super) fn dpop_header(
    kp: &SigningKeypair,
    method: &str,
    url: &str,
    access_token: Option<&str>,
    jti: &str,
) -> String {
    let ath = access_token.map(|tok| B64_URL.encode(sha256_digest(tok.as_bytes())));
    sign_dpop_proof(
        kp,
        &DpopPayload {
            jti: jti.into(),
            htm: method.into(),
            htu: url.into(),
            iat: Timestamp::now().as_second(),
            ath,
        },
    )
    .expect("dpop proof")
}

#[tokio::test]
async fn server_federation_oidc_device_flow_token_exchange_dpop_and_id_jag() {
    let state = AppState::init(StorageBackend::Memory, true).expect("init");
    let boot = BootSettings::load(
        None,
        &|key| match key {
            "GRDR_PUBLIC_URL" => Some(FederationState::TEST_PUBLIC_URL.into()),
            "GRDR_SERVER_PROFILE" => Some("ha".into()),
            _ => None,
        },
        &crate::boot_config::verify_boot_file_trust,
    )
    .expect("boot settings")
    .resolve()
    .expect("boot configuration");
    let issuer = boot
        .public_origin("0.0.0.0:8787".parse().expect("listener address"))
        .expect("configured public URL");
    let fed =
        FederationState::try_new(state.clone(), issuer.clone(), test_limits()).expect("federation");
    let app = routes::build_console_router_with_federation(
        state.clone(),
        None,
        test_security_config(),
        fed,
    );
    let tok = Some("console-secret");

    let (st_disc, disc) = send_json(
        &app,
        "GET",
        "/.well-known/openid-configuration",
        None,
        &[("Host", "proxy.example.internal")],
        None,
    )
    .await;
    assert_eq!(st_disc, StatusCode::OK);
    assert_eq!(disc["issuer"], issuer);
    for (field, path) in [
        ("jwks_uri", "/.well-known/jwks.json"),
        ("token_endpoint", "/oauth2/token"),
        (
            "device_authorization_endpoint",
            "/oauth2/device_authorization",
        ),
    ] {
        assert_eq!(disc[field], format!("{issuer}{path}"));
    }

    let (st_jwks, jwks) = send_json(&app, "GET", "/.well-known/jwks.json", None, &[], None).await;
    assert_eq!(st_jwks, StatusCode::OK);
    assert_eq!(jwks["keys"][0]["kty"], "OKP");

    let (st_res, res_doc) = send_json(
        &app,
        "GET",
        "/.well-known/oauth-protected-resource",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(st_res, StatusCode::OK);
    assert_eq!(res_doc["authorization_servers"][0], issuer);

    for bad_res_q in [
        "/.well-known/oauth-protected-resource?resource=http%3A%2F%2F127.0.0.1.attacker.test%2Fmcp",
        "/.well-known/oauth-protected-resource?resource=https%3A%2F%2Fuser%40evil.test%2Fmcp",
        "/.well-known/oauth-protected-resource?resource=https%3A%2F%2F169.254.169.254%2Flatest",
        "/.well-known/oauth-protected-resource?resource=https%3A%2F%2Fevil.test%2F..%2Fsecret",
    ] {
        let (st_bad_res, _) = send_json(&app, "GET", bad_res_q, None, &[], None).await;
        assert_eq!(
            st_bad_res,
            StatusCode::BAD_REQUEST,
            "SSRF resource {bad_res_q}"
        );
    }
    let (st_loopback_res, _) = send_json(
        &app,
        "GET",
        "/.well-known/oauth-protected-resource?resource=http%3A%2F%2F127.0.0.1%3A8080%2Fmcp",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(st_loopback_res, StatusCode::OK);

    let (st_cimd, cimd) = send_json(&app, "GET", "/clients/mcp-broker", None, &[], None).await;
    assert_eq!(st_cimd, StatusCode::OK);
    assert!(
        cimd["client_id"]
            .as_str()
            .expect("cid")
            .starts_with("https://")
    );

    let (st_bad_scope, _) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({
            "client_id": "cli_test_1",
            "scope": "broker:lease admin:root"
        })),
    )
    .await;
    assert_eq!(st_bad_scope, StatusCode::BAD_REQUEST);

    let (st_dev, dev) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({
            "client_id": "cli_test_1",
            "scope": "broker:lease mcp:invoke identity:read"
        })),
    )
    .await;
    assert_eq!(st_dev, StatusCode::OK);
    let device_code = dev["device_code"].as_str().expect("device_code").to_owned();
    let user_code = dev["user_code"].as_str().expect("user_code").to_owned();
    assert!(device_code.starts_with("dvc_"));

    let (st_unauth, _) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorize",
        None,
        &[],
        Some(serde_json::json!({
            "user_code": user_code,
            "os_username": "alice_local",
            "idp_subject": "alice@acme.test"
        })),
    )
    .await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    let (st_read_only, _) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorize",
        Some("ordinary-caller"),
        &[],
        Some(serde_json::json!({
            "user_code": user_code,
            "os_username": "alice_local",
            "idp_subject": "alice@acme.test"
        })),
    )
    .await;
    assert_eq!(st_read_only, StatusCode::FORBIDDEN);

    let (st_authz, authz) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorize",
        tok,
        &[],
        Some(serde_json::json!({
            "user_code": user_code,
            "os_username": "alice_local",
            "idp_subject": "alice@acme.test",
            "approve": true
        })),
    )
    .await;
    assert_eq!(st_authz, StatusCode::OK);
    assert!(
        authz["org_pseudonym"]
            .as_str()
            .expect("pseud")
            .starts_with("prn_")
    );

    let dpop_kp = SigningKeypair::generate().expect("dpop kp");
    let wrong_kp = SigningKeypair::generate().expect("wrong kp");
    let token_url = format!("{issuer}/oauth2/token");

    let (st_cid_mismatch, _) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "wrong_client",
            "device_code": device_code
        })),
    )
    .await;
    assert_eq!(st_cid_mismatch, StatusCode::UNAUTHORIZED);

    let dpop1 = dpop_header(&dpop_kp, "POST", &token_url, None, "dpop_dev_1");
    let (st_tok1, tok1) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[("DPoP", &dpop1)],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_test_1",
            "device_code": device_code,
            "instance_agi_id": "agi_alice_1"
        })),
    )
    .await;
    assert_eq!(st_tok1, StatusCode::OK);
    assert_eq!(tok1["token_type"], "DPoP");
    let access_jwt = tok1["access_token"].as_str().expect("jwt").to_owned();
    let jwks: grdr_identity::jwt_keys::JwkSetDocument = serde_json::from_value(jwks).expect("JWKS");
    let claims: grdr_identity::token_exchange::GrdrAccessClaims =
        grdr_identity::jwt_keys::verify_jwt_with_jwks(&access_jwt, Some("at+jwt"), &jwks.keys)
            .expect("published JWKS verifies token");
    assert_eq!(claims.iss, issuer);
    assert_eq!(claims.aud, issuer);
    let (status, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        Some(&access_jwt),
        &[],
        Some(serde_json::json!({
            "kind": "workload_oidc", "issuer_url": "https://issuer.example.test"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (st_replay_dc, _) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_test_1",
            "device_code": device_code
        })),
    )
    .await;
    assert_eq!(st_replay_dc, StatusCode::NOT_FOUND);

    let (st_reg_alice, reg_alice) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        tok,
        &[],
        Some(serde_json::json!({
            "local_agi_id": "agi_alice_1",
            "org_id": "org-default",
            "sponsor_id": "usr_alice"
        })),
    )
    .await;
    assert_eq!(st_reg_alice, StatusCode::OK);
    assert_eq!(reg_alice["instance"]["lifecycle"], "active");

    let (st_no_dpop, _) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": access_jwt,
            "resource": issuer,
            "scope": "broker:lease"
        })),
    )
    .await;
    assert_eq!(st_no_dpop, StatusCode::UNAUTHORIZED);

    let dpop_wrong = dpop_header(
        &wrong_kp,
        "POST",
        &token_url,
        Some(&access_jwt),
        "dpop_bad_1",
    );
    let (st_wrong_dpop, _) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[("DPoP", &dpop_wrong)],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": access_jwt,
            "resource": issuer,
            "scope": "broker:lease"
        })),
    )
    .await;
    assert_eq!(st_wrong_dpop, StatusCode::UNAUTHORIZED);

    let dpop_no_ath = dpop_header(&dpop_kp, "POST", &token_url, None, "dpop_no_ath_1");
    let (st_no_ath, _) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[("DPoP", &dpop_no_ath)],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": access_jwt,
            "resource": issuer,
            "scope": "broker:lease"
        })),
    )
    .await;
    assert_eq!(st_no_ath, StatusCode::UNAUTHORIZED);

    let dpop_ex = dpop_header(&dpop_kp, "POST", &token_url, Some(&access_jwt), "dpop_ex_1");
    let (st_ex, ex) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[("DPoP", &dpop_ex)],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": access_jwt,
            "resource": issuer,
            "scope": "broker:lease"
        })),
    )
    .await;
    assert_eq!(st_ex, StatusCode::OK);
    assert_eq!(ex["scope"], "broker:lease");
    assert_eq!(ex["token_type"], "DPoP");

    let (st_txn_unauth, _) = send_json(
        &app,
        "POST",
        "/oauth2/transaction-token",
        None,
        &[],
        Some(serde_json::json!({
            "subject_token": access_jwt,
            "audience": "https://api.vendor.example/mcp",
            "purpose": "repo:read",
            "tctx": {},
            "rctx": {}
        })),
    )
    .await;
    assert_eq!(st_txn_unauth, StatusCode::UNAUTHORIZED);

    let txn_url = format!("{issuer}/oauth2/transaction-token");
    let dpop_txn = dpop_header(&dpop_kp, "POST", &txn_url, Some(&access_jwt), "dpop_txn_1");
    let (st_txn, txn) = send_json(
        &app,
        "POST",
        "/oauth2/transaction-token",
        tok,
        &[("DPoP", &dpop_txn)],
        Some(serde_json::json!({
            "subject_token": access_jwt,
            "audience": "https://api.vendor.example/mcp",
            "purpose": "repo:read",
            "tctx": {"action": "read"},
            "rctx": {"repo": "acme/web"}
        })),
    )
    .await;
    assert_eq!(st_txn, StatusCode::OK);
    assert_eq!(txn["token_type"], "txn_token");

    let idp_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("idp")));
    let now_sec = Timestamp::now().as_second();
    let jag_claims = IdJagClaims {
        iss: "https://idp.example.test".into(),
        sub: "usr_alice".into(),
        aud: issuer.clone(),
        resource: "https://mcp.vendor.example/api".into(),
        client_id: "cli_test_1".into(),
        jti: "jti_jag_1".into(),
        iat: now_sec,
        exp: now_sec + 300,
        scope: "mcp:invoke".into(),
        spiffe_id: Some("spiffe://org-default/agi/agi_alice_1".into()),
    };
    let jag_jwt = idp_ring
        .sign_jwt(ID_JAG_TYP_V06, &jag_claims)
        .expect("jag jwt");

    let (st_untrusted_jag, _) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": jag_jwt,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_untrusted_jag, StatusCode::FORBIDDEN);

    let (st_anchor, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        tok,
        &[],
        Some(serde_json::json!({
            "kind": "idp_jag",
            "jwk": idp_ring.active_jwk(),
            "issuer_url": "https://idp.example.test"
        })),
    )
    .await;
    assert_eq!(st_anchor, StatusCode::OK);

    let bad_aud_jag = idp_ring
        .sign_jwt(
            ID_JAG_TYP_V06,
            &IdJagClaims {
                aud: "https://evil.override.example".into(),
                jti: "jti_jag_bad_aud".into(),
                ..jag_claims.clone()
            },
        )
        .expect("bad aud");
    let (st_bad_aud, _) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": bad_aud_jag,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_bad_aud, StatusCode::FORBIDDEN);

    let (st_jag, jag_resp) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": jag_jwt,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_jag, StatusCode::OK);
    assert!(jag_resp["access_token"].as_str().is_some());

    let (st_jag_replay, _) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": jag_jwt,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_jag_replay, StatusCode::FORBIDDEN);

    let (st_disc_inst, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        tok,
        &[],
        Some(serde_json::json!({
            "local_agi_id": "agi_disc_1",
            "org_id": "org-default"
        })),
    )
    .await;
    assert_eq!(st_disc_inst, StatusCode::OK);

    for bad_iss_url in [
        "https://169.254.169.254/idp",
        "https://metadata.google.internal/idp",
        "https://user@idp.example.test",
    ] {
        let (st_ssrf_anchor, _) = send_json(
            &app,
            "POST",
            "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
            tok,
            &[],
            Some(serde_json::json!({
                "kind": "idp_jag",
                "jwk": idp_ring.active_jwk(),
                "issuer_url": bad_iss_url
            })),
        )
        .await;
        assert_eq!(st_ssrf_anchor, StatusCode::BAD_REQUEST);
    }

    let (acme, _) = acme_router();
    let (st_reg_acme_inst, _) = send_json(
        &acme,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        Some("acme-admin"),
        &[],
        Some(serde_json::json!({
            "local_agi_id": "agi_acme_1",
            "org_id": "org-acme",
            "sponsor_id": "usr_acme"
        })),
    )
    .await;
    assert_eq!(st_reg_acme_inst, StatusCode::OK);

    let acme_idp_ring =
        TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("acme idp")));
    let (st_acme_anchor, _) = send_json(
        &acme,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        Some("acme-admin"),
        &[],
        Some(serde_json::json!({
            "kind": "idp_jag",
            "jwk": acme_idp_ring.active_jwk(),
            "issuer_url": "https://idp.acme.test"
        })),
    )
    .await;
    assert_eq!(st_acme_anchor, StatusCode::OK);

    let cross_tenant_forgery_jag = idp_ring
        .sign_jwt(
            ID_JAG_TYP_V06,
            &IdJagClaims {
                jti: "jti_cross_forge_1".into(),
                spiffe_id: Some("spiffe://org-acme/agi/agi_acme_1".into()),
                ..jag_claims.clone()
            },
        )
        .expect("cross forgery");
    let (st_cross_forge, _) = send_json(
        &acme,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": cross_tenant_forgery_jag,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_cross_forge, StatusCode::FORBIDDEN);

    for (jti, spiffe_uri) in [
        ("jti_unknown_dom_1", "spiffe://org-ghost/agi/agi_1"),
        ("jti_non_agi_1", "spiffe://org-default/wl/gh/repo"),
        ("jti_unreg_inst_1", "spiffe://org-default/agi/agi_missing"),
        ("jti_disc_inst_1", "spiffe://org-default/agi/agi_disc_1"),
    ] {
        let bad_jag = idp_ring
            .sign_jwt(
                ID_JAG_TYP_V06,
                &IdJagClaims {
                    jti: jti.into(),
                    spiffe_id: Some(spiffe_uri.into()),
                    ..jag_claims.clone()
                },
            )
            .expect("bad jag");
        let (st_bad_jag, _) = send_json(
            &app,
            "POST",
            "/oauth2/token",
            None,
            &[],
            Some(serde_json::json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": bad_jag,
                "resource": "https://mcp.vendor.example/api"
            })),
        )
        .await;
        assert_eq!(
            st_bad_jag,
            StatusCode::FORBIDDEN,
            "ID-JAG {spiffe_uri} must fail"
        );
    }

    let valid_acme_jag = acme_idp_ring
        .sign_jwt(
            ID_JAG_TYP_V06,
            &IdJagClaims {
                iss: "https://idp.acme.test".into(),
                sub: "usr_acme".into(),
                jti: "jti_acme_ok_1".into(),
                spiffe_id: Some("spiffe://org-acme/agi/agi_acme_1".into()),
                ..jag_claims
            },
        )
        .expect("acme jag");
    let (st_acme_jag_ok, _) = send_json(
        &acme,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": valid_acme_jag,
            "resource": "https://mcp.vendor.example/api"
        })),
    )
    .await;
    assert_eq!(st_acme_jag_ok, StatusCode::OK);

    let (st_dev_short, dev_short) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({"client_id": "cli_short", "scope": "broker:lease"})),
    )
    .await;
    assert_eq!(st_dev_short, StatusCode::OK);
    let uc_short = dev_short["user_code"].as_str().expect("uc").to_owned();
    let dc_short = dev_short["device_code"].as_str().expect("dc").to_owned();
    let (st_authz_short, _) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorize",
        tok,
        &[],
        Some(serde_json::json!({
            "user_code": uc_short,
            "os_username": "alice_local",
            "idp_subject": "alice@acme.test",
            "approve": true
        })),
    )
    .await;
    assert_eq!(st_authz_short, StatusCode::OK);
    let (st_tok_disc_denied, _) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_short",
            "device_code": dc_short,
            "instance_agi_id": "agi_disc_1"
        })),
    )
    .await;
    assert_eq!(st_tok_disc_denied, StatusCode::FORBIDDEN);

    let (st_dev_disc2, dev_disc2) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({"client_id": "cli_short", "scope": "broker:lease"})),
    )
    .await;
    assert_eq!(st_dev_disc2, StatusCode::OK);
    let uc_disc2 = dev_disc2["user_code"]
        .as_str()
        .expect("uc disc2")
        .to_owned();
    let dc_disc2 = dev_disc2["device_code"]
        .as_str()
        .expect("dc disc2")
        .to_owned();
    let _ = send_json(
        &app,
        "POST",
        "/oauth2/device_authorize",
        tok,
        &[],
        Some(serde_json::json!({
            "user_code": uc_disc2,
            "os_username": "alice_local",
            "idp_subject": "alice@acme.test",
            "approve": true
        })),
    )
    .await;
    let (st_tok_short, tok_short) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_short",
            "device_code": dc_disc2,
            "instance_agi_id": "agi_disc_2"
        })),
    )
    .await;
    assert_eq!(st_tok_short, StatusCode::OK);
    let _ = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        tok,
        &[],
        Some(serde_json::json!({"local_agi_id": "agi_disc_2", "org_id": "org-default"})),
    )
    .await;
    let disc_jwt = tok_short["access_token"].as_str().expect("disc jwt");
    let (st_txn_disc, _) = send_json(
        &app,
        "POST",
        "/oauth2/transaction-token",
        tok,
        &[],
        Some(serde_json::json!({
            "subject_token": disc_jwt,
            "audience": "https://api.vendor.example/mcp",
            "purpose": "repo:read",
            "tctx": {},
            "rctx": {}
        })),
    )
    .await;
    assert_eq!(st_txn_disc, StatusCode::FORBIDDEN);

    let (st_dev_cap, dev_cap) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({"client_id": "cli_cap", "scope": "broker:lease"})),
    )
    .await;
    assert_eq!(st_dev_cap, StatusCode::OK);
    let uc_cap = dev_cap["user_code"].as_str().expect("uc cap").to_owned();
    let dc_cap = dev_cap["device_code"].as_str().expect("dc cap").to_owned();
    let _ = send_json(
        &app,
        "POST",
        "/oauth2/device_authorize",
        tok,
        &[],
        Some(serde_json::json!({
            "user_code": uc_cap,
            "os_username": "alice_local",
            "idp_subject": "alice@acme.test",
            "approve": true
        })),
    )
    .await;
    let (st_tok_cap, tok_cap) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_cap",
            "device_code": dc_cap,
            "instance_agi_id": "agi_alice_1",
            "requested_ttl_secs": 60
        })),
    )
    .await;
    assert_eq!(st_tok_cap, StatusCode::OK);
    let cap_jwt = tok_cap["access_token"].as_str().expect("cap jwt");
    let (st_txn_capped, txn_capped) = send_json(
        &app,
        "POST",
        "/oauth2/transaction-token",
        tok,
        &[],
        Some(serde_json::json!({
            "subject_token": cap_jwt,
            "audience": "https://api.vendor.example/mcp",
            "purpose": "repo:read",
            "tctx": {},
            "rctx": {},
            "ttl_secs": 300
        })),
    )
    .await;
    assert_eq!(st_txn_capped, StatusCode::OK);
    assert!(txn_capped["expires_in"].as_i64().expect("exp") <= 60);

    authzen_decides_with_catalogue_cedar(&state, &app, tok).await;
}

async fn evaluate(
    app: &axum::Router,
    caller: Option<&str>,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    send_json(
        app,
        "POST",
        "/access/v1/evaluation",
        caller,
        &[],
        Some(body),
    )
    .await
}

async fn authzen_decides_with_catalogue_cedar(
    state: &AppState,
    app: &axum::Router,
    tok: Option<&str>,
) {
    state.role_bindings.rebind(
        "org-default",
        "usr_alice",
        crate::access::Binding {
            kind: crate::auth::PrincipalKind::Person,
            roles: vec!["content-reader".into()],
        },
    );
    let (device, pack, rule) = {
        let data = state.inner.read().await;
        let pack = data.packs.first().expect("a seeded pack");
        (
            data.devices.first().expect("a seeded device").id.clone(),
            pack.id.clone(),
            pack.rules.first().expect("a seeded rule").id.clone(),
        )
    };
    let read_device = |subject: serde_json::Value| {
        serde_json::json!({
            "subject": subject,
            "action": {"name": "inventory.read"},
            "resource": {"type": "Device", "id": device}
        })
    };
    let alice_agent = serde_json::json!({"type": "agent", "id": "agi_alice_1"});

    let (status, _) = evaluate(
        app,
        Some("ordinary-caller"),
        read_device(alice_agent.clone()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "only access.evaluate.any asserts another subject"
    );

    let (status, allowed) = evaluate(app, tok, read_device(alice_agent.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        allowed["decision"], true,
        "the agent acts with its sponsor's roles"
    );

    let (_, disconnected) = evaluate(
        app,
        tok,
        read_device(serde_json::json!({"type": "agent", "id": "agi_disc_1"})),
    )
    .await;
    assert_eq!(disconnected["decision"], false);

    for (action, resource) in [
        ("finding.update", "Finding"),
        ("invoke", "mcp_tool"),
        ("inventory.read", "Finding"),
        ("setting.write", "DeploymentSetting"),
    ] {
        let (status, refused) = evaluate(
            app,
            tok,
            serde_json::json!({
                "subject": alice_agent,
                "action": {"name": action},
                "resource": {"type": resource, "id": "res_1"}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(refused["decision"], false, "{action} on {resource}");
    }

    let (_, unbound) = evaluate(
        app,
        tok,
        serde_json::json!({
            "subject": {"type": "user", "id": "usr_bob"},
            "action": {"name": "policy.draft.write"},
            "resource": {"type": "PolicyRule", "id": rule}
        }),
    )
    .await;
    assert_eq!(
        unbound["decision"], false,
        "usr_bob is bound only through its token"
    );

    let (status, own) = evaluate(
        app,
        Some("ordinary-caller"),
        serde_json::json!({
            "subject": {"type": "user", "id": "usr_bob"},
            "action": {"name": "policy.draft.write"},
            "resource": {"type": "PolicyRule", "id": rule}
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own["decision"], true);

    for resource in [
        serde_json::json!({"type": "PolicyRule", "id": "rule_missing"}),
        serde_json::json!({"type": "Organisation", "id": "org-other"}),
    ] {
        let action = if resource["type"] == "PolicyRule" {
            "policy.draft.write"
        } else {
            "overview.read"
        };
        let (_, unknown) = evaluate(
            app,
            Some("ordinary-caller"),
            serde_json::json!({
                "subject": {"type": "user", "id": "usr_bob"},
                "action": {"name": action},
                "resource": resource
            }),
        )
        .await;
        assert_eq!(unknown["decision"], false, "{resource}");
    }

    for context in [
        serde_json::json!({"agi_id": "agi_disc_1"}),
        serde_json::json!({"agi_id": 123}),
    ] {
        let (_, in_session) = evaluate(
            app,
            Some("ordinary-caller"),
            serde_json::json!({
                "subject": {"type": "user", "id": "usr_bob"},
                "action": {"name": "policy.read"},
                "resource": {"type": "PolicyPack", "id": pack},
                "context": context
            }),
        )
        .await;
        assert_eq!(in_session["decision"], false);
    }

    let (_, unknown_subject) = evaluate(
        app,
        tok,
        read_device(serde_json::json!({"type": "service_account", "id": "svc_1"})),
    )
    .await;
    assert_eq!(unknown_subject["decision"], false);
}

#[tokio::test]
async fn server_scim_ssf_tenancy_lifecycle_and_receipts() {
    let state = AppState::init(StorageBackend::Memory, true).expect("init");
    let issuer = FederationState::TEST_PUBLIC_URL.to_owned();
    let app = routes::build_router_with_security(state.clone(), None, test_security_config());
    let tok = Some("console-secret");

    let (st_unauth, _) = send_json(&app, "GET", "/scim/v2/Users", None, &[], None).await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    let (st_u1, u1) = send_json(
        &app,
        "POST",
        "/scim/v2/Users",
        tok,
        &[],
        Some(serde_json::json!({
            "externalId": "usr_sponsor_1",
            "userName": "alice@acme.test",
            "displayName": "Alice"
        })),
    )
    .await;
    assert_eq!(st_u1, StatusCode::CREATED);
    let u1_id = u1["id"].as_str().expect("u1 id").to_owned();
    assert_ne!(u1_id, "usr_sponsor_1");
    assert_eq!(u1["externalId"], "usr_sponsor_1");

    let (st_dup_u, dup_u) = send_json(
        &app,
        "POST",
        "/scim/v2/Users",
        tok,
        &[],
        Some(serde_json::json!({
            "externalId": "usr_sponsor_dup",
            "userName": "ALICE@acme.test"
        })),
    )
    .await;
    assert_eq!(st_dup_u, StatusCode::CONFLICT);
    assert_eq!(dup_u["scimType"], "uniqueness");

    let (st_cross_tenant_read, _) = send_json(
        &app,
        "GET",
        &format!("/scim/v2/Users/{u1_id}"),
        Some("acme-admin"),
        &[],
        None,
    )
    .await;
    assert_eq!(st_cross_tenant_read, StatusCode::FORBIDDEN);

    {
        state.inner.write().await.privacy.identity_mode = IdentityMode::Pseudonymous;
    }
    let (st_pseud_user, pseud_user) = send_json(
        &app,
        "GET",
        &format!("/scim/v2/Users/{u1_id}"),
        Some("ordinary-caller"),
        &[],
        None,
    )
    .await;
    assert_eq!(st_pseud_user, StatusCode::OK);
    assert!(
        pseud_user["userName"]
            .as_str()
            .expect("un")
            .starts_with("prn_")
    );
    {
        state.inner.write().await.privacy.identity_mode = IdentityMode::Named;
    }

    let user_dev_key = state
        .create_deployment_key(
            state.org_id().as_str(),
            CreateDeploymentKeyRequest {
                label: "ScimUserDevice".into(),
                wave: "w1".into(),
                install_profile: "user".into(),
                max_uses: 1,
                ttl_days: 7,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .expect("user dev key");
    let dev_kp_scim = SigningKeypair::generate().expect("dev kp scim");
    let (st_dev_admit, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        tok,
        &[],
        Some(serde_json::json!({
            "deployment_key_id": user_dev_key.key.id,
            "device_id": "dev_user_scim_1",
            "hostname": "host-scim-1",
            "boot_id": "boot-scim-1",
            "public_key_b64": dev_kp_scim.public_key_b64(),
            "approve_admission": true
        })),
    )
    .await;
    assert_eq!(st_dev_admit, StatusCode::OK);
    let ep_scim = crate::device_auth_tests::TestEndpoint::with_key(
        &state,
        dev_kp_scim.clone(),
        "dev_user_scim_1".to_owned(),
    );
    let mut checkin_body = ep_scim.report("host-scim-1");
    checkin_body["os"] = serde_json::json!("linux");
    checkin_body["arch"] = serde_json::json!("x86_64");
    checkin_body["install_profile"] = serde_json::json!("user");
    checkin_body["daemon_version"] = serde_json::json!("0.1.0");
    checkin_body["hook_effective"] = serde_json::json!(true);
    checkin_body["agents"] = serde_json::json!([]);
    checkin_body["mcp_servers"] = serde_json::json!([]);
    let (st_scim_checkin, _) = crate::device_auth_tests::post(
        &app,
        ep_scim.request(grdr_wire::device_request::CHECKIN_PATH, &checkin_body, None),
    )
    .await;
    assert_eq!(st_scim_checkin, StatusCode::OK);

    let (st_cross_reg, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        tok,
        &[],
        Some(serde_json::json!({
            "local_agi_id": "agi_cross",
            "org_id": "org-acme",
            "sponsor_id": u1_id
        })),
    )
    .await;
    assert_eq!(st_cross_reg, StatusCode::FORBIDDEN);

    let (st_inst, inst) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        tok,
        &[],
        Some(serde_json::json!({
            "local_agi_id": "agi_worker_1",
            "org_id": "org-default",
            "sponsor_id": u1_id,
            "device_id": "dev_user_scim_1"
        })),
    )
    .await;
    assert_eq!(st_inst, StatusCode::OK);
    assert_eq!(inst["instance"]["lifecycle"], "active");

    let (st_agents_al2, agents_al2) = send_json(
        &app,
        "GET",
        "/scim/v2/Agents",
        Some("ordinary-caller"),
        &[],
        None,
    )
    .await;
    assert_eq!(st_agents_al2, StatusCode::OK);
    assert_eq!(
        agents_al2["Resources"][0]["urn:ietf:params:scim:schemas:extension:agent:2.0:Agent"]["assurance_level"],
        "AL2"
    );

    let (st_dev_rev, dev_rev) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({"client_id": "cli_rev_1", "scope": "broker:lease"})),
    )
    .await;
    assert_eq!(st_dev_rev, StatusCode::OK);
    let uc_rev = dev_rev["user_code"].as_str().expect("uc rev").to_owned();
    let dc_rev = dev_rev["device_code"].as_str().expect("dc rev").to_owned();
    let _ = send_json(
        &app,
        "POST",
        "/oauth2/device_authorize",
        tok,
        &[],
        Some(serde_json::json!({
            "user_code": uc_rev,
            "os_username": "alice_local",
            "idp_subject": u1_id,
            "approve": true
        })),
    )
    .await;
    let (st_tok_rev, tok_rev) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_rev_1",
            "device_code": dc_rev,
            "instance_agi_id": "agi_worker_1"
        })),
    )
    .await;
    assert_eq!(st_tok_rev, StatusCode::OK);
    let revoked_jwt = tok_rev["access_token"]
        .as_str()
        .expect("rev jwt")
        .to_owned();

    let (st_rev_rpc, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RevokeLease",
        tok,
        &[],
        Some(serde_json::json!({"scope": "instance", "target_id": "agi_worker_1"})),
    )
    .await;
    assert_eq!(st_rev_rpc, StatusCode::OK);

    let (st_patch_404, _) = send_json(
        &app,
        "PATCH",
        "/scim/v2/Users/missing-user",
        tok,
        &[],
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": false}]
        })),
    )
    .await;
    assert_eq!(st_patch_404, StatusCode::NOT_FOUND);

    let (st_del_404, _) = send_json(
        &app,
        "DELETE",
        "/scim/v2/Users/missing-user",
        tok,
        &[],
        None,
    )
    .await;
    assert_eq!(st_del_404, StatusCode::NOT_FOUND);

    let (st_still_revoked, _) = send_json(
        &app,
        "POST",
        "/oauth2/transaction-token",
        tok,
        &[],
        Some(serde_json::json!({
            "subject_token": revoked_jwt,
            "audience": "https://api.vendor.example/mcp",
            "purpose": "repo:read",
            "tctx": {},
            "rctx": {}
        })),
    )
    .await;
    assert_eq!(st_still_revoked, StatusCode::FORBIDDEN);

    let (st_deprov, deprov) = send_json(
        &app,
        "PATCH",
        &format!("/scim/v2/Users/{u1_id}"),
        tok,
        &[],
        Some(serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": false}]
        })),
    )
    .await;
    assert_eq!(st_deprov, StatusCode::OK);
    assert_eq!(deprov["id"], u1_id);
    assert_eq!(deprov["active"], false);

    let (st_agents_al0, agents_al0) = send_json(
        &app,
        "GET",
        "/scim/v2/Agents",
        Some("ordinary-caller"),
        &[],
        None,
    )
    .await;
    assert_eq!(st_agents_al0, StatusCode::OK);
    assert_eq!(
        agents_al0["Resources"][0]["urn:ietf:params:scim:schemas:extension:agent:2.0:Agent"]["assurance_level"],
        "AL0"
    );

    let (st_poll_ro, _) = send_json(
        &app,
        "POST",
        "/ssf/poll",
        Some("ordinary-caller"),
        &[],
        Some(serde_json::json!({"maxEvents": 5})),
    )
    .await;
    assert_eq!(st_poll_ro, StatusCode::FORBIDDEN);

    let (st_poll, poll) = send_json(
        &app,
        "POST",
        "/ssf/poll",
        tok,
        &[],
        Some(serde_json::json!({"maxEvents": 5, "returnImmediately": true})),
    )
    .await;
    assert_eq!(st_poll, StatusCode::OK);
    assert!(!poll["sets"].as_object().expect("sets").is_empty());

    let (st_sl, sl) = send_json(&app, "GET", "/oauth2/status-list", tok, &[], None).await;
    assert_eq!(st_sl, StatusCode::OK);
    assert_eq!(sl["bits"], 1);

    let ssf_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("ssf")));
    let set_tok = build_security_event_token(
        "https://idp.example.test",
        &issuer,
        "set_in_1",
        SecurityEventKind::CaepSessionRevoked,
        &SetSubjectIdentifier {
            format: "iss_sub".into(),
            iss: Some("https://idp.example.test".into()),
            sub: "agi_worker_1".into(),
        },
        None,
        Timestamp::now(),
    );
    let signed_set = ssf_ring
        .sign_jwt("secevent+jwt", &set_tok)
        .expect("set jwt");

    let (st_raw_ssf, _) = send_json(
        &app,
        "POST",
        "/ssf/events",
        tok,
        &[],
        Some(serde_json::json!({"events": {}})),
    )
    .await;
    assert!(st_raw_ssf.is_client_error());

    let (st_untrusted_ssf, _) = send_json(
        &app,
        "POST",
        "/ssf/events",
        tok,
        &[],
        Some(serde_json::json!({"set": signed_set})),
    )
    .await;
    assert_eq!(st_untrusted_ssf, StatusCode::FORBIDDEN);

    let (st_reg_ssf, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        tok,
        &[],
        Some(serde_json::json!({
            "kind": "ssf_transmitter",
            "jwk": ssf_ring.active_jwk(),
            "issuer_url": "https://idp.example.test"
        })),
    )
    .await;
    assert_eq!(st_reg_ssf, StatusCode::OK);

    let (st_ssf_ok, _) = send_json(
        &app,
        "POST",
        "/ssf/events",
        tok,
        &[],
        Some(serde_json::json!({"set": signed_set})),
    )
    .await;
    assert_eq!(st_ssf_ok, StatusCode::OK);

    let (st_ssf_replay, _) = send_json(
        &app,
        "POST",
        "/ssf/events",
        tok,
        &[],
        Some(serde_json::json!({"set": signed_set})),
    )
    .await;
    assert_eq!(st_ssf_replay, StatusCode::FORBIDDEN);

    let mut stale_set = set_tok;
    stale_set.jti = "set_stale_1".into();
    stale_set.iat = Timestamp::now().as_second() - 305;
    let stale_set_jwt = ssf_ring
        .sign_jwt("secevent+jwt", &stale_set)
        .expect("stale set");
    let (st_stale_ssf, _) = send_json(
        &app,
        "POST",
        "/ssf/events",
        tok,
        &[],
        Some(serde_json::json!({"set": stale_set_jwt})),
    )
    .await;
    assert_eq!(st_stale_ssf, StatusCode::FORBIDDEN);

    let (st_init, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
        tok,
        &[],
        Some(serde_json::json!({
            "agi_id": "agi_worker_1",
            "action": "initiate",
            "target_sponsor_id": "usr_alice"
        })),
    )
    .await;
    assert_eq!(st_init, StatusCode::OK);

    let accept_body = serde_json::json!({
        "agi_id": "agi_worker_1",
        "action": "accept",
        "target_sponsor_id": "usr_alice"
    });
    let accept_bytes = serde_json::to_vec(&accept_body).unwrap();
    let tok_auth = tok.map(|t| format!("Bearer {t}"));
    let wrong_src = crate::confirm::test_support::pair_headers(&[
        ("content-type", "application/json"),
        ("authorization", tok_auth.as_deref().unwrap_or("")),
    ]);
    let wrong_hdrs = crate::confirm::test_support::preview_confirm_headers(
        &app,
        axum::http::Method::POST,
        "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
        &wrong_src,
        &accept_bytes,
    )
    .await;
    let wrong_refs: Vec<(&str, &str)> = wrong_hdrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (st_accept_wrong_caller, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
        tok,
        &wrong_refs,
        Some(accept_body.clone()),
    )
    .await;
    assert_eq!(st_accept_wrong_caller, StatusCode::FORBIDDEN);

    let (st_accept_unconfirmed, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
        Some("target-alice"),
        &[],
        Some(accept_body.clone()),
    )
    .await;
    assert_eq!(st_accept_unconfirmed, StatusCode::FORBIDDEN);

    let alice_src = crate::confirm::test_support::pair_headers(&[
        ("content-type", "application/json"),
        ("authorization", "Bearer target-alice"),
    ]);
    let alice_hdrs = crate::confirm::test_support::preview_confirm_headers(
        &app,
        axum::http::Method::POST,
        "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
        &alice_src,
        &accept_bytes,
    )
    .await;
    let alice_refs: Vec<(&str, &str)> = alice_hdrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (st_accept_ok, accepted) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
        Some("target-alice"),
        &alice_refs,
        Some(accept_body),
    )
    .await;
    assert_eq!(st_accept_ok, StatusCode::OK);
    assert_eq!(accepted["sponsor"]["sponsor_id"], "usr_alice");

    let (st_rcp, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RecordOutwardReceipt",
        tok,
        &[],
        Some(serde_json::json!({
            "agi_id": "agi_worker_1",
            "session_id": "ses_1",
            "repo": "416rehman/Guardrails",
            "commit_sha": "abc1234",
            "patch_id": "patch_rebase_99",
            "pr_number": 42,
            "signature": "sig_v1"
        })),
    )
    .await;
    assert_eq!(st_rcp, StatusCode::OK);

    let (st_lkp, lkp) = send_json(
        &app,
        "GET",
        "/grdr.api.identity.v1alpha1.IdentityService/LookupOutwardReceipts?patch_id=patch_rebase_99",
        Some("ordinary-caller"),
        &[],
        None,
    )
    .await;
    assert_eq!(st_lkp, StatusCode::OK);
    assert_eq!(lkp.as_array().expect("rcp").len(), 1);

    let (st_ret, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RetireInstance",
        tok,
        &[],
        Some(serde_json::json!({"agi_id": "agi_worker_1"})),
    )
    .await;
    assert_eq!(st_ret, StatusCode::OK);

    let (st_seen, seen) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/ReportRetiredSeen",
        tok,
        &[],
        Some(serde_json::json!({"agi_id": "agi_worker_1", "session_id": "ses_ghost"})),
    )
    .await;
    assert_eq!(st_seen, StatusCode::OK);
    assert_eq!(seen["event_kind"], "identity.retired-seen");

    let (st_resight, resight) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        tok,
        &[],
        Some(serde_json::json!({
            "local_agi_id": "agi_worker_1",
            "org_id": "org-default",
            "sponsor_id": "usr_alice"
        })),
    )
    .await;
    assert_eq!(st_resight, StatusCode::OK);
    assert_eq!(resight["instance"]["lifecycle"], "discovered");
}

#[tokio::test]
async fn server_enrolment_mdm_vdi_and_tampered_snapshot_fail_closed() {
    let dir = std::env::temp_dir().join(format!("grdr-fed-test-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).expect("mkdir");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), true).expect("init disk");
    let issuer = FederationState::TEST_PUBLIC_URL.to_owned();
    let app = routes::build_router_with_security(state.clone(), None, test_security_config());
    let tok = Some("console-secret");

    let dev_kp = SigningKeypair::generate().expect("dev kp");
    let dev_kp_m1 = SigningKeypair::generate().expect("dev kp m1");
    let dev_kp_m2 = SigningKeypair::generate().expect("dev kp m2");
    let user_key = state
        .create_deployment_key(
            state.org_id().as_str(),
            CreateDeploymentKeyRequest {
                label: "UserProfile".into(),
                wave: "w1".into(),
                install_profile: "user".into(),
                max_uses: 2,
                ttl_days: 7,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .expect("user key");

    let (st_user_admit, user_admit) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        tok,
        &[],
        Some(serde_json::json!({
            "deployment_key_id": user_key.key.id,
            "device_id": "dev_user_1",
            "hostname": "laptop-u1",
            "boot_id": "boot_u1",
            "public_key_b64": dev_kp.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_user_admit, StatusCode::OK);
    assert_eq!(user_admit["device"]["profile"], "user");
    assert_eq!(user_admit["device"]["state"], "pending");
    assert_eq!(user_admit["device"]["essentials_floor_locked"], false);

    let (st_dup_dev, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        tok,
        &[],
        Some(serde_json::json!({
            "deployment_key_id": user_key.key.id,
            "device_id": "dev_user_1",
            "hostname": "laptop-dup",
            "boot_id": "boot_dup",
            "public_key_b64": dev_kp.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_dup_dev, StatusCode::PRECONDITION_FAILED);

    let (st_key_reuse, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        tok,
        &[],
        Some(serde_json::json!({
            "deployment_key_id": user_key.key.id,
            "device_id": "dev_user_reuse",
            "hostname": "laptop-reuse",
            "boot_id": "boot_reuse",
            "public_key_b64": dev_kp.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_key_reuse, StatusCode::FORBIDDEN);

    let prot_key = state
        .create_deployment_key(
            state.org_id().as_str(),
            CreateDeploymentKeyRequest {
                label: "Protected-1".into(),
                wave: "w1".into(),
                install_profile: "protected".into(),
                max_uses: 1,
                ttl_days: 7,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .expect("prot key");
    let (st_admit1, admit1) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        tok,
        &[],
        Some(serde_json::json!({
            "deployment_key_id": prot_key.key.id,
            "device_id": "dev_m1",
            "hostname": "host-1",
            "boot_id": "boot_1",
            "public_key_b64": dev_kp_m1.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_admit1, StatusCode::OK);
    assert_eq!(admit1["device"]["state"], "admitted");
    assert_eq!(admit1["device"]["essentials_floor_locked"], true);

    let (st_admit2, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        tok,
        &[],
        Some(serde_json::json!({
            "deployment_key_id": prot_key.key.id,
            "device_id": "dev_m2",
            "hostname": "host-2",
            "boot_id": "boot_2",
            "public_key_b64": dev_kp_m2.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_admit2, StatusCode::FORBIDDEN);

    let oidc_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("oidc")));
    let now_sec = Timestamp::now().as_second();
    let id_jwt = oidc_ring
        .sign_jwt(
            "JWT",
            &serde_json::json!({
                "iss": "https://token.actions.githubusercontent.com",
                "sub": "repo:org/app:ref:refs/heads/main",
                "aud": issuer,
                "jti": "oidc_jti_1",
                "iat": now_sec,
                "exp": now_sec + 300
            }),
        )
        .expect("id jwt");

    let (st_oidc_untrusted, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolWorkloadOidc",
        tok,
        &[],
        Some(serde_json::json!({
            "id_token_jwt": id_jwt,
            "claim": {
                "source": "git_hub_actions_oidc",
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": "repo:org/app:ref:refs/heads/main",
                "trust_domain": "org-default",
                "cluster_or_repo": "org/app",
                "workload_ref": "main",
                "digest": null,
                "expires_at": Timestamp::from_second(now_sec + 300).expect("ts").to_string()
            },
            "device_id": "dev_gha_1",
            "hostname": "gha-runner",
            "boot_id": "boot_gha",
            "public_key_b64": dev_kp.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_oidc_untrusted, StatusCode::FORBIDDEN);

    let list = "/grdr.api.identity.v1alpha1.IdentityService/ListTrustAnchors";
    let remove = "/grdr.api.identity.v1alpha1.IdentityService/RemoveTrustAnchor";
    let (status, anchors) = send_json(&app, "POST", list, tok, &[], None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(anchors, serde_json::json!([]));
    let (status, _) = send_json(&app, "POST", list, Some("operator-secret"), &[], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (st_reg_oidc, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        tok,
        &[],
        Some(serde_json::json!({
            "kind": "workload_oidc",
            "jwk": oidc_ring.active_jwk(),
            "issuer_url": "https://token.actions.githubusercontent.com"
        })),
    )
    .await;
    assert_eq!(st_reg_oidc, StatusCode::OK);
    let (status, anchors) = send_json(&app, "POST", list, tok, &[], None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        anchors[0]["issuer_url"],
        "https://token.actions.githubusercontent.com"
    );
    let (status, _) = send_json(&app, "POST", list, Some("acme-admin"), &[], None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (acme, _) = acme_router();
    let (status, anchors) = send_json(&acme, "POST", list, Some("acme-admin"), &[], None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(anchors, serde_json::json!([]));
    for (principal, tenant) in [
        ("acme-admin", "org-default"),
        ("ordinary-caller", "org-default"),
    ] {
        let (status, _) = send_json(&app, "POST", remove, Some(principal), &[],
            Some(serde_json::json!({"issuer_url": "https://token.actions.githubusercontent.com", "tenant_id": tenant}))).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    let (st_oidc_ok, oidc_dev) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolWorkloadOidc",
        tok,
        &[],
        Some(serde_json::json!({
            "id_token_jwt": id_jwt,
            "claim": {
                "source": "git_hub_actions_oidc",
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": "repo:org/app:ref:refs/heads/main",
                "trust_domain": "org-default",
                "cluster_or_repo": "org/app",
                "workload_ref": "main",
                "digest": null,
                "expires_at": Timestamp::from_second(now_sec + 300).expect("ts").to_string()
            },
            "device_id": "dev_gha_1",
            "hostname": "gha-runner",
            "boot_id": "boot_gha",
            "public_key_b64": dev_kp.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_oidc_ok, StatusCode::OK);

    assert!(
        oidc_dev["workload_spiffe_id"]
            .as_str()
            .expect("wl")
            .contains("/wl/gh-actions/")
    );

    let (st_oidc_replay, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolWorkloadOidc",
        tok,
        &[],
        Some(serde_json::json!({
            "id_token_jwt": id_jwt,
            "claim": {
                "source": "git_hub_actions_oidc",
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": "repo:org/app:ref:refs/heads/main",
                "trust_domain": "org-default",
                "cluster_or_repo": "org/app",
                "workload_ref": "main",
                "digest": null,
                "expires_at": Timestamp::from_second(now_sec + 300).expect("ts").to_string()
            },
            "device_id": "dev_gha_2",
            "hostname": "gha-runner-2",
            "boot_id": "boot_gha_2",
            "public_key_b64": dev_kp.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_oidc_replay, StatusCode::FORBIDDEN);

    let oidc_cross_jwt = oidc_ring
        .sign_jwt(
            "JWT",
            &serde_json::json!({
                "iss": "https://token.actions.githubusercontent.com",
                "sub": "repo:org/app:ref:refs/heads/main",
                "aud": issuer,
                "jti": "oidc_jti_cross_1",
                "iat": now_sec,
                "exp": now_sec + 300
            }),
        )
        .expect("cross jwt");
    let (st_oidc_cross, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolWorkloadOidc",
        tok,
        &[],
        Some(serde_json::json!({
            "id_token_jwt": oidc_cross_jwt,
            "claim": {
                "source": "git_hub_actions_oidc",
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": "repo:org/app:ref:refs/heads/main",
                "trust_domain": "org-acme",
                "cluster_or_repo": "org/app",
                "workload_ref": "main",
                "digest": null,
                "expires_at": Timestamp::from_second(now_sec + 300).expect("ts").to_string()
            },
            "device_id": "dev_gha_cross",
            "hostname": "gha-runner-cross",
            "boot_id": "boot_gha_cross",
            "public_key_b64": dev_kp.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_oidc_cross, StatusCode::FORBIDDEN);

    let oidc_oversized_jwt = oidc_ring
        .sign_jwt(
            "JWT",
            &serde_json::json!({
                "iss": "https://token.actions.githubusercontent.com",
                "sub": "repo:org/app:ref:refs/heads/main",
                "aud": issuer,
                "jti": "oidc_jti_ttl_1",
                "iat": now_sec,
                "exp": now_sec + 600
            }),
        )
        .expect("oversized jwt");
    let (st_oidc_ttl, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolWorkloadOidc",
        tok,
        &[],
        Some(serde_json::json!({
            "id_token_jwt": oidc_oversized_jwt,
            "claim": {
                "source": "git_hub_actions_oidc",
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": "repo:org/app:ref:refs/heads/main",
                "trust_domain": "org-default",
                "cluster_or_repo": "org/app",
                "workload_ref": "main",
                "digest": null,
                "expires_at": Timestamp::from_second(now_sec + 300).expect("ts").to_string()
            },
            "device_id": "dev_gha_ttl",
            "hostname": "gha-runner-ttl",
            "boot_id": "boot_gha_ttl",
            "public_key_b64": dev_kp.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_oidc_ttl, StatusCode::FORBIDDEN);

    let oidc_spoof_jwt = oidc_ring
        .sign_jwt(
            "JWT",
            &serde_json::json!({
                "iss": "https://token.actions.githubusercontent.com",
                "sub": "repo:org/app:ref:refs/heads/main",
                "aud": issuer,
                "jti": "oidc_jti_spoof_1",
                "iat": now_sec,
                "exp": now_sec + 300
            }),
        )
        .expect("spoof jwt");
    let (st_oidc_spoof, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolWorkloadOidc",
        tok,
        &[],
        Some(serde_json::json!({
            "id_token_jwt": oidc_spoof_jwt,
            "claim": {
                "source": "git_hub_actions_oidc",
                "issuer": "https://token.actions.githubusercontent.com",
                "subject": "repo:org/app:ref:refs/heads/main",
                "trust_domain": "org-default",
                "cluster_or_repo": "evil/prod",
                "workload_ref": "main",
                "digest": null,
                "expires_at": Timestamp::from_second(now_sec + 300).expect("ts").to_string()
            },
            "device_id": "dev_gha_spoof",
            "hostname": "gha-runner-spoof",
            "boot_id": "boot_gha_spoof",
            "public_key_b64": dev_kp.public_key_b64()
        })),
    )
    .await;
    assert_eq!(st_oidc_spoof, StatusCode::FORBIDDEN);

    let hw_ca_kp = SigningKeypair::generate().expect("hw ca");
    let hw_ring = TokenKeyRing::from_active(Arc::new(hw_ca_kp.clone()));
    let hw_payload = serde_json::json!({
        "device_id": "dev_hw_1",
        "boot_id": "boot_hw_1",
        "hardware_vendor": "tpm2",
        "device_pubkey_b64": dev_kp.public_key_b64(),
        "nonce": "nonce_hw_unique_1",
        "iat": now_sec,
        "exp": now_sec + 300
    })
    .to_string();
    let hw_sig = hw_ca_kp.sign_bytes("grdr.enrol.hardware.v1", hw_payload.as_bytes());

    let (st_hw_untrusted, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware",
        tok,
        &[],
        Some(serde_json::json!({
            "device_id": "dev_hw_1",
            "hostname": "hw-box-1",
            "boot_id": "boot_hw_1",
            "hardware_vendor": "tpm2",
            "attestation_signature_b64": hw_sig,
            "attestation_payload": hw_payload
        })),
    )
    .await;
    assert_eq!(st_hw_untrusted, StatusCode::FORBIDDEN);

    let (st_reg_hw, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        tok,
        &[],
        Some(serde_json::json!({
            "kind": "hardware_ca",
            "hardware_vendor": "tpm2",
            "jwk": hw_ring.active_jwk()
        })),
    )
    .await;
    assert_eq!(st_reg_hw, StatusCode::OK);

    let (st_hw_ok, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware",
        tok,
        &[],
        Some(serde_json::json!({
            "device_id": "dev_hw_1",
            "hostname": "hw-box-1",
            "boot_id": "boot_hw_1",
            "hardware_vendor": "tpm2",
            "attestation_signature_b64": hw_sig,
            "attestation_payload": hw_payload
        })),
    )
    .await;
    assert_eq!(st_hw_ok, StatusCode::OK);

    let hw_payload_replay = serde_json::json!({
        "device_id": "dev_hw_2",
        "boot_id": "boot_hw_2",
        "hardware_vendor": "tpm2",
        "device_pubkey_b64": dev_kp.public_key_b64(),
        "nonce": "nonce_hw_unique_1",
        "iat": now_sec,
        "exp": now_sec + 300
    })
    .to_string();
    let hw_sig_replay = hw_ca_kp.sign_bytes("grdr.enrol.hardware.v1", hw_payload_replay.as_bytes());
    let (st_hw_replay, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware",
        tok,
        &[],
        Some(serde_json::json!({
            "device_id": "dev_hw_2",
            "hostname": "hw-box-2",
            "boot_id": "boot_hw_2",
            "hardware_vendor": "tpm2",
            "attestation_signature_b64": hw_sig_replay,
            "attestation_payload": hw_payload_replay
        })),
    )
    .await;
    assert_eq!(st_hw_replay, StatusCode::FORBIDDEN);

    let (st_xxe, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/ValidateMdmArtifact",
        tok,
        &[],
        Some(serde_json::json!({
            "vendor": "jamf",
            "payload": "<!DOCTYPE foo><plist><dict><key>PayloadType</key><string>x</string></dict></plist>"
        })),
    )
    .await;
    assert_eq!(st_xxe, StatusCode::BAD_REQUEST);

    let (st_empty_plist, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/ValidateMdmArtifact",
        tok,
        &[],
        Some(serde_json::json!({
            "vendor": "jamf",
            "payload": "<plist><dict><key>PayloadType</key><string>   </string></dict></plist>"
        })),
    )
    .await;
    assert_eq!(st_empty_plist, StatusCode::BAD_REQUEST);

    let oversized_hw_payload = serde_json::json!({
        "device_id": "dev_hw_oversized",
        "boot_id": "boot_hw_oversized",
        "hardware_vendor": "tpm2",
        "device_pubkey_b64": dev_kp.public_key_b64(),
        "nonce": "x".repeat(16_500),
        "iat": now_sec,
        "exp": now_sec + 300
    })
    .to_string();
    let (st_hw_oversized, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware",
        tok,
        &[],
        Some(serde_json::json!({
            "device_id": "dev_hw_oversized",
            "hostname": "hw-box-oversized",
            "boot_id": "boot_hw_oversized",
            "hardware_vendor": "tpm2",
            "attestation_signature_b64": hw_sig,
            "attestation_payload": oversized_hw_payload
        })),
    )
    .await;
    assert_eq!(st_hw_oversized, StatusCode::BAD_REQUEST);

    let (st_hw_ctrl, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware",
        tok,
        &[],
        Some(serde_json::json!({
            "device_id": "dev_hw_ctrl",
            "hostname": "hw-box-ctrl",
            "boot_id": "boot_hw_ctrl",
            "hardware_vendor": "tpm2",
            "attestation_signature_b64": hw_sig,
            "attestation_payload": "{\"device_id\":\"dev_hw_ctrl\u{0000}\"}"
        })),
    )
    .await;
    assert_eq!(st_hw_ctrl, StatusCode::BAD_REQUEST);

    let unknown_hw_payload = serde_json::json!({
        "device_id": "dev_hw_unknown",
        "boot_id": "boot_hw_unknown",
        "hardware_vendor": "tpm2",
        "device_pubkey_b64": dev_kp.public_key_b64(),
        "nonce": "nonce_hw_unknown",
        "iat": now_sec,
        "exp": now_sec + 300,
        "unexpected_extra": true
    })
    .to_string();
    let unknown_hw_sig =
        hw_ca_kp.sign_bytes("grdr.enrol.hardware.v1", unknown_hw_payload.as_bytes());
    let (st_hw_unknown, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/EnrolAttestedHardware",
        tok,
        &[],
        Some(serde_json::json!({
            "device_id": "dev_hw_unknown",
            "hostname": "hw-box-unknown",
            "boot_id": "boot_hw_unknown",
            "hardware_vendor": "tpm2",
            "attestation_signature_b64": unknown_hw_sig,
            "attestation_payload": unknown_hw_payload
        })),
    )
    .await;
    assert_eq!(st_hw_unknown, StatusCode::BAD_REQUEST);

    let (st_fleet_ok, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/ValidateMdmArtifact",
        tok,
        &[],
        Some(serde_json::json!({
            "vendor": "fleet",
            "payload": "{\"team_id\":\"eng-mac\",\"profile\":{\"PayloadDisplayName\":\"Guardrails\",\"Enabled\":true,\"PayloadVersion\":1}}"
        })),
    )
    .await;
    assert_eq!(st_fleet_ok, StatusCode::OK);

    let oversized_fleet = format!(
        "{{\"team_id\":\"eng\",\"profile\":\"{}\"}}",
        "a".repeat(66_000)
    );
    let (st_fleet_oversized, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/ValidateMdmArtifact",
        tok,
        &[],
        Some(serde_json::json!({
            "vendor": "fleet",
            "payload": oversized_fleet
        })),
    )
    .await;
    assert_eq!(st_fleet_oversized, StatusCode::BAD_REQUEST);

    let (st_fleet_ctrl, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/ValidateMdmArtifact",
        tok,
        &[],
        Some(serde_json::json!({
            "vendor": "fleet",
            "payload": "{\"team_id\":\"eng\u{0000}\"}"
        })),
    )
    .await;
    assert_eq!(st_fleet_ctrl, StatusCode::BAD_REQUEST);

    let (st_fleet_nested, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/ValidateMdmArtifact",
        tok,
        &[],
        Some(serde_json::json!({
            "vendor": "fleet",
            "payload": "{\"team_id\":\"eng\",\"profile\":{\"nested\":{\"deep\":true}}}"
        })),
    )
    .await;
    assert_eq!(st_fleet_nested, StatusCode::BAD_REQUEST);

    let (st_fleet_unknown, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/ValidateMdmArtifact",
        tok,
        &[],
        Some(serde_json::json!({
            "vendor": "fleet",
            "payload": "{\"team_id\":\"eng\",\"extra_untrusted\":123}"
        })),
    )
    .await;
    assert_eq!(st_fleet_unknown, StatusCode::BAD_REQUEST);

    let (st_fleet_empty_map, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/ValidateMdmArtifact",
        tok,
        &[],
        Some(serde_json::json!({
            "vendor": "fleet",
            "payload": "{\"profile\":{}}"
        })),
    )
    .await;
    assert_eq!(st_fleet_empty_map, StatusCode::BAD_REQUEST);

    let (st_win11_vdi, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/CheckGoldenImagePrepare",
        tok,
        &[],
        Some(serde_json::json!({
            "os": "win11",
            "windows_topology": "multi_session_vdi",
            "residual_artifacts": []
        })),
    )
    .await;
    assert_eq!(st_win11_vdi, StatusCode::PRECONDITION_FAILED);

    let (status, _) = send_json(
        &app,
        "POST",
        remove,
        tok,
        &[],
        Some(serde_json::json!({"issuer_url": "https://token.actions.githubusercontent.com"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, anchors) = send_json(&app, "POST", list, tok, &[], None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(anchors, serde_json::json!([]));

    drop(app);
    drop(state);
    fs::write(dir.join("federation.json"), b"corrupt-ciphertext-tampered").expect("tamper");
    let reloaded = AppState::init(StorageBackend::Disk(dir.clone()), true).expect("reload");
    let fail_err = match FederationState::try_new(
        reloaded.clone(),
        FederationState::TEST_PUBLIC_URL.to_owned(),
        test_limits(),
    ) {
        Ok(_) => panic!("tampered snapshot must fail try_new"),
        Err(err) => err,
    };
    assert_eq!(fail_err.code, CODE_STORE_CORRUPT);

    let broken_app = routes::build_router_with_security(reloaded, None, test_security_config());
    let (st_broken_sl, sl_body) =
        send_json(&broken_app, "GET", "/oauth2/status-list", tok, &[], None).await;
    assert_eq!(st_broken_sl, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        sl_body["details"][0]["debug"]["metadata"]["code"],
        CODE_STORE_CORRUPT
    );

    let (st_broken_list, _) = send_json(
        &broken_app,
        "GET",
        "/grdr.api.identity.v1alpha1.IdentityService/ListInstances",
        Some("ordinary-caller"),
        &[],
        None,
    )
    .await;
    assert_eq!(st_broken_list, StatusCode::INTERNAL_SERVER_ERROR);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn embedded_ipv6_loopback_publishes_its_mcp_resource() {
    let state = AppState::init(StorageBackend::Memory, true).expect("init");
    let issuer = BootSettings::load(None, &|_| None, &crate::boot_config::verify_boot_file_trust)
        .expect("boot settings")
        .resolve()
        .expect("boot configuration")
        .public_origin("[::1]:8787".parse().expect("IPv6 loopback address"))
        .expect("public URL from loopback listener");
    let fed = FederationState::try_new(state.clone(), issuer, test_limits()).expect("federation");
    let app =
        routes::build_console_router_with_federation(state, None, test_security_config(), fed);
    let (status, metadata) = send_json(
        &app,
        "GET",
        "/.well-known/oauth-protected-resource",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(metadata["resource"], "http://[::1]:8787/mcp");
    assert_eq!(metadata["authorization_servers"][0], "http://[::1]:8787");
}

#[tokio::test]
async fn status_list_and_trust_management_use_only_the_console_organisation() {
    use super::oauth_token::record_tenant_lease;
    use grdr_identity::standards_adapters::{TokenStatusList, TokenStatusListDocument};

    let state = AppState::init(StorageBackend::Memory, false).expect("init");
    let sec = test_security_config();
    let app = routes::build_console_router_with_security(state.clone(), None, sec.clone());
    let operator = routes::build_operator_router_with_security(state, None, sec);
    let (acme_router, fed) = acme_router();
    let now = Timestamp::now().as_second();
    let index = {
        let mut rt = fed.runtime.write().await;
        let tenant = rt.tenant_mut("org-acme");
        record_tenant_lease(
            tenant,
            5,
            "jti-acme",
            "agi-acme",
            "ses-acme",
            Some("dev-acme"),
            "acc-acme",
            now + 300,
            now,
        )
        .expect("lease");
        tenant.leases[0].status_index
    };
    let revoke = "/grdr.api.identity.v1alpha1.IdentityService/RevokeLease";
    let list = "/oauth2/status-list?org_id=org-acme";
    let body = serde_json::json!({"scope":"session", "target_id":"ses-acme"});
    let (status, _) = send_json(
        &acme_router,
        "POST",
        revoke,
        Some("acme-admin"),
        &[],
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for credential in [None, Some("operator-secret")] {
        let (status, _) = send_json(&app, "GET", list, credential, &[], None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = send_json(&app, "GET", list, Some("console-secret"), &[], None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send_json(&app, "GET", list, Some("acme-admin"), &[], None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, doc) = send_json(&acme_router, "GET", list, Some("acme-admin"), &[], None).await;
    assert_eq!(status, StatusCode::OK);
    let acme: TokenStatusListDocument = serde_json::from_value(doc).expect("acme list");
    assert!(acme.sub.ends_with("?org_id=org-acme"));
    assert!(
        TokenStatusList::from_document(&acme)
            .expect("decode acme list")
            .is_revoked(index)
    );
    let (status, doc) = send_json(
        &app,
        "GET",
        "/oauth2/status-list",
        Some("console-secret"),
        &[],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let home: TokenStatusListDocument = serde_json::from_value(doc).expect("home list");
    assert!(home.sub.ends_with("?org_id=org-default"));
    assert!(
        !TokenStatusList::from_document(&home)
            .expect("decode home list")
            .is_revoked(index)
    );

    let register = "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor";
    let body = serde_json::json!({"kind":"workload_oidc", "issuer_url":"https://issuer.example.test", "tenant_id":"org-acme"});
    let (status, _) = send_json(
        &app,
        "POST",
        register,
        Some("console-secret"),
        &[],
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send_json(
        &operator,
        "POST",
        register,
        Some("operator-secret"),
        &[],
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn admit_deployment_key_authenticates_checkin_enforces_limits_and_rolls_back_on_error() {
    let dir = std::env::temp_dir().join(format!("grdr-fed-admit-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).expect("mkdir");
    let state = AppState::init(StorageBackend::Disk(dir.clone()), true).expect("init disk");
    let fed = FederationState::try_new(
        state.clone(),
        FederationState::TEST_PUBLIC_URL.to_owned(),
        test_limits(),
    )
    .expect("federation");
    let app = routes::build_console_router_with_federation(
        state.clone(),
        None,
        test_security_config(),
        fed.clone(),
    );
    let tok = Some("console-secret");

    let key = state
        .create_deployment_key(
            state.org_id().as_str(),
            CreateDeploymentKeyRequest {
                label: "Fed-Auth".into(),
                wave: "w1".into(),
                install_profile: "protected".into(),
                max_uses: 2,
                ttl_days: 7,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .expect("deployment key");
    let dev_kp = SigningKeypair::generate().expect("dev kp");

    let (bad_id_status, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        tok,
        &[],
        Some(serde_json::json!({
            "deployment_key_id": key.key.id,
            "device_id": "bad device id",
            "hostname": "host-bad",
            "boot_id": "boot-bad",
            "public_key_b64": dev_kp.public_key_b64(),
        })),
    )
    .await;
    assert_eq!(bad_id_status, StatusCode::BAD_REQUEST);
    assert_eq!(
        state.deployment_keys(state.org_id().as_str()).unwrap()[0].used_count,
        0
    );

    let (admit_status, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        tok,
        &[],
        Some(serde_json::json!({
            "deployment_key_id": key.key.id,
            "device_id": "dev-fed-auth-1",
            "hostname": "fed-host-1",
            "boot_id": "boot-fed-1",
            "public_key_b64": dev_kp.public_key_b64()
        })),
    )
    .await;
    assert_eq!(admit_status, StatusCode::OK);
    assert_eq!(
        state.deployment_keys(state.org_id().as_str()).unwrap()[0].used_count,
        1
    );

    let endpoint = crate::device_auth_tests::TestEndpoint::with_key(
        &state,
        dev_kp.clone(),
        "dev-fed-auth-1".to_owned(),
    );
    let (checkin_status, reply) = crate::device_auth_tests::post(
        &app,
        endpoint.request(
            grdr_wire::device_request::CHECKIN_PATH,
            &endpoint.report("fed-host-1"),
            None,
        ),
    )
    .await;
    assert_eq!(checkin_status, StatusCode::OK, "{reply}");

    let fed_file = dir.join(super::types::FEDERATION_STATE_FILENAME);
    let _ = fs::remove_file(&fed_file);
    fs::create_dir_all(&fed_file).expect("dir blocks file rename");
    let fail_kp = SigningKeypair::generate().expect("fail kp");
    let (fail_status, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        tok,
        &[],
        Some(serde_json::json!({
            "deployment_key_id": key.key.id,
            "device_id": "dev-fed-rollback",
            "hostname": "fed-rollback",
            "boot_id": "boot-rb",
            "public_key_b64": fail_kp.public_key_b64()
        })),
    )
    .await;
    assert!(fail_status.is_server_error());
    assert_eq!(
        state.deployment_keys(state.org_id().as_str()).unwrap()[0].used_count,
        1
    );
    assert!(
        state
            .storage
            .as_ref()
            .unwrap()
            .inventory_device("dev-fed-rollback")
            .unwrap()
            .is_none()
    );
    assert!(
        !state
            .inner
            .read()
            .await
            .devices
            .iter()
            .any(|d| d.id == "dev-fed-rollback")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_console_admitted_boot_key_follows_the_key_policy_and_a_user_profile_key_always_waits() {
    use grdr_model::enrolment::DeviceAdmission;
    let key = |install_profile: &str, requires_approval: bool| grdr_model::DeploymentKey {
        id: "key-1".into(),
        label: "Wave".into(),
        token_preview: "grdr_wk_x".into(),
        install_profile: install_profile.into(),
        wave: String::new(),
        max_uses: 1,
        used_count: 0,
        status: grdr_model::DeploymentKeyStatus::Active,
        created_at: String::new(),
        expires_at: String::new(),
        created_by: String::new(),
        requires_approval,
        readers: Vec::new(),
    };
    for (profile, approval, expected) in [
        ("protected", false, DeviceAdmission::Admitted),
        ("protected", true, DeviceAdmission::Pending),
        ("user", false, DeviceAdmission::Pending),
    ] {
        let key = key(profile, approval);
        assert_eq!(
            super::enrol::boot_key_admission(&key).expect("profile"),
            expected
        );
        if profile == "protected" {
            assert_eq!(
                crate::store::device_credentials::initial_admission(&key),
                expected,
                "a check-in join and a console admission agree on a Protected key"
            );
        }
    }
}

#[tokio::test]
async fn admit_deployment_key_rejects_cross_tenant_and_operator_realm() {
    let dir = std::env::temp_dir().join(format!("grdr-fed-admit-iso-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&dir).expect("mkdir");
    let app_state = AppState::init(StorageBackend::Disk(dir.clone()), true).expect("init disk");
    let st = FederationState::try_new(
        app_state.clone(),
        FederationState::TEST_PUBLIC_URL.to_owned(),
        test_limits(),
    )
    .expect("federation");
    let app = routes::build_console_router_with_federation(
        app_state.clone(),
        None,
        test_security_config(),
        st,
    );

    let key = app_state
        .create_deployment_key(
            app_state.org_id().as_str(),
            grdr_model::CreateDeploymentKeyRequest {
                label: "FedIso".into(),
                wave: String::new(),
                install_profile: "protected".into(),
                max_uses: 2,
                ttl_days: 1,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .expect("create key");
    let dev_kp = SigningKeypair::generate().expect("dev kp");
    let dev_info =
        grdr_model::TrustedKeyInfo::device_key(dev_kp.key_id().to_owned(), dev_kp.public_key_b64());

    // Cross-tenant store check: another tenant cannot admit using DEFAULT_TENANT's deployment key.
    assert!(
        app_state
            .admit_endpoint(
                "org-other",
                &key.key.id,
                "dev-fed-cross",
                &dev_info,
                super::enrol::boot_key_admission
            )
            .is_err()
    );
    // Operator-realm store check.
    assert!(
        app_state
            .admit_endpoint(
                crate::bff::OPERATOR_TENANT,
                &key.key.id,
                "dev-fed-op",
                &dev_info,
                super::enrol::boot_key_admission
            )
            .is_err()
    );
    // Operator bearer HTTP check on AdmitDeploymentKey.
    let (op_status, _) = send_json(
        &app,
        "POST",
        "/grdr.api.connect.v1alpha1.ConnectService/AdmitDeploymentKey",
        Some("operator-secret"),
        &[],
        Some(serde_json::json!({
            "deployment_key_id": key.key.id,
            "device_id": "dev-fed-op-http",
            "hostname": "fed-op-host",
            "boot_id": "boot-op",
            "public_key_b64": dev_kp.public_key_b64(),
        })),
    )
    .await;
    assert_ne!(op_status, StatusCode::OK);
    assert_eq!(
        app_state
            .deployment_keys(app_state.org_id().as_str())
            .unwrap()[0]
            .used_count,
        0
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn id_jag_and_device_code_bind_registered_sponsor_before_restart() {
    let state = AppState::init(StorageBackend::Memory, true).expect("init");
    let issuer = FederationState::TEST_PUBLIC_URL.to_owned();
    let fed =
        FederationState::try_new(state.clone(), issuer.clone(), test_limits()).expect("federation");
    let app = routes::build_console_router_with_federation(
        state.clone(),
        None,
        test_security_config(),
        fed,
    );
    let tok = Some("console-secret");

    let idp_ring = TokenKeyRing::from_active(Arc::new(SigningKeypair::generate().expect("idp")));
    let (st_idp, idp_body) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterTrustAnchor",
        tok,
        &[],
        Some(serde_json::json!({
            "kind": "idp_jag",
            "jwk": idp_ring.active_jwk(),
            "issuer_url": "https://idp.example.test"
        })),
    )
    .await;
    assert_eq!(st_idp, StatusCode::OK, "{idp_body}");

    for agi_id in ["agi_idjag_sponsor", "agi_devcode_sponsor"] {
        let (st_inst, inst_body) = send_json(
            &app,
            "POST",
            "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
            tok,
            &[],
            Some(serde_json::json!({
                "local_agi_id": agi_id,
                "org_id": "org-default",
                "aid_id": "aid_rep",
                "display_name": agi_id,
                "sponsor_id": "acc_registered_sponsor",
                "assurance_level": "AL3"
            })),
        )
        .await;
        assert_eq!(st_inst, StatusCode::OK, "{inst_body}");
    }

    let now_sec = Timestamp::now().as_second();
    let jag_claims = grdr_identity::standards_adapters::IdJagClaims {
        iss: "https://idp.example.test".into(),
        sub: "idp-sub-unrelated".into(),
        aud: issuer,
        resource: "https://mcp.vendor.example/api".into(),
        client_id: "cli_replica_test".into(),
        jti: "jag-registered-sponsor-1".into(),
        iat: now_sec,
        exp: now_sec.saturating_add(300),
        scope: "mcp:read".into(),
        spiffe_id: Some("spiffe://org-default/agi/agi_idjag_sponsor".into()),
    };
    let jag = idp_ring
        .sign_jwt(
            grdr_identity::standards_adapters::ID_JAG_TYP_V06,
            &jag_claims,
        )
        .expect("sign jag");
    let (st_jag, jag_body) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": jag,
            "resource": "https://mcp.vendor.example/api",
            "session_id": "ses_idjag_preboot"
        })),
    )
    .await;
    assert_eq!(st_jag, StatusCode::OK, "{jag_body}");

    let (st_dev, dev_body) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({
            "client_id": "cli_dev_sponsor",
            "scope": "broker:lease mcp:invoke"
        })),
    )
    .await;
    assert_eq!(st_dev, StatusCode::OK, "{dev_body}");
    let device_code = dev_body["device_code"]
        .as_str()
        .expect("device_code")
        .to_owned();
    let user_code = dev_body["user_code"]
        .as_str()
        .expect("user_code")
        .to_owned();
    let (st_authz, authz_body) = send_json(
        &app,
        "POST",
        "/oauth2/device_authorize",
        tok,
        &[],
        Some(serde_json::json!({
            "user_code": user_code,
            "os_username": "alice_local",
            "idp_subject": "alice@acme.test",
            "approve": true
        })),
    )
    .await;
    assert_eq!(st_authz, StatusCode::OK, "{authz_body}");

    let (st_dev_tok, dev_tok_body) = send_json(
        &app,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_dev_sponsor",
            "device_code": device_code,
            "instance_agi_id": "agi_devcode_sponsor",
            "session_id": "ses_devcode_preboot"
        })),
    )
    .await;
    assert_eq!(st_dev_tok, StatusCode::OK, "{dev_tok_body}");

    assert_eq!(
        state.session_sponsor("org-default", "ses_idjag_preboot"),
        Some("acc_registered_sponsor".into())
    );
    assert_eq!(
        state.session_sponsor("org-default", "ses_devcode_preboot"),
        Some("acc_registered_sponsor".into())
    );

    let now = Timestamp::now();
    let expires_at = now
        .checked_add(jiff::Span::new().seconds(300))
        .expect("expires");
    {
        let mut guard = state.inner.write().await;
        for (approval_id, session_id) in [
            ("apr-idjag-sponsor", "ses_idjag_preboot"),
            ("apr-devcode-sponsor", "ses_devcode_preboot"),
        ] {
            guard.approvals.push(grdr_model::ApprovalRequest {
                organisation: Some("org-default".into()),
                requested_by: None,
                id: approval_id.into(),
                receipt_id: format!("rcp-{approval_id}"),
                session_id: session_id.into(),
                device_id: "dev-1".into(),
                device_name: "macbook".into(),
                agent_name: "claude-code".into(),
                action_class: grdr_model::ActionClass::FileRead,
                target: "secret.txt".into(),
                rule_id: "r1".into(),
                rule_title: "Secret read".into(),
                required_grade: grdr_model::ApprovalGrade::G1,
                reason: "Secret read approval".into(),
                requested_at: now,
                state: grdr_model::ApprovalState::Pending { expires_at },
            });
        }
    }

    let sponsor_auth = crate::auth::AuthContext {
        principal_id: "acc_registered_sponsor".into(),
        tenant_id: "org-default".into(),
        plane: crate::auth::AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: vec!["policy-approver".into()],
        token_scopes: None,
        sponsor: None,
        confirmation: crate::auth::ConfirmAssertion::None,
    };
    let distinct_auth = crate::auth::AuthContext {
        principal_id: "acc_distinct_approver".into(),
        ..sponsor_auth.clone()
    };

    for approval_id in ["apr-idjag-sponsor", "apr-devcode-sponsor"] {
        let refused = state
            .require_approval_decider(&sponsor_auth, approval_id)
            .await
            .unwrap_err();
        assert_eq!(refused.reason(), "REQUESTER_SELF_APPROVAL_FORBIDDEN");
        assert!(
            state
                .require_approval_decider(&distinct_auth, approval_id)
                .await
                .is_ok(),
            "distinct approver should approve {approval_id}"
        );
    }
}

#[tokio::test]
async fn transfer_sponsor_accept_refuses_step_up_proofs_without_server_nonce() {
    let accept_body = serde_json::json!({
        "agi_id": "agi_fed_confirm_2",
        "action": "accept",
        "target_sponsor_id": "usr_alice"
    });
    let mut sec = test_security_config();
    sec.principal_tokens.insert(
        "stepup-verified-alice".into(),
        PrincipalIdentity {
            principal_id: "usr_alice".into(),
            tenant_id: "org-default".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["owner".into(), "auditor".into()],
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    let step_kp = SigningKeypair::from_seed(sha256_digest(b"fed-alice-stepup"));
    sec.step_up_public_keys
        .insert("usr_alice".into(), step_kp.public_key_b64());
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let app = routes::build_router_with_security(state, None, sec);

    // Seed sponsor and agent instance in org-default before testing accept confirmation.
    let (st_u, u_body) = send_json(
        &app,
        "POST",
        "/scim/v2/Users",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "externalId": "usr_sponsor_seed",
            "userName": "sponsor-seed@acme.test",
            "displayName": "Sponsor"
        })),
    )
    .await;
    assert_eq!(st_u, StatusCode::CREATED, "{u_body}");
    let (st_reg, reg_body) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/RegisterInstance",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "local_agi_id": "agi_fed_confirm_2",
            "org_id": "org-default",
            "sponsor_id": "usr_sponsor_seed"
        })),
    )
    .await;
    assert_eq!(st_reg, StatusCode::OK, "{reg_body}");

    let (st_seed, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
        Some("console-secret"),
        &[],
        Some(serde_json::json!({
            "agi_id": "agi_fed_confirm_2",
            "action": "initiate",
            "target_sponsor_id": "usr_alice"
        })),
    )
    .await;
    assert_eq!(st_seed, StatusCode::OK);

    // StepUpVerified without server-issued X-Grdr-Confirm-Nonce must be refused (403).
    let (st_verified_bypass, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
        Some("stepup-verified-alice"),
        &[],
        Some(accept_body.clone()),
    )
    .await;
    assert_eq!(st_verified_bypass, StatusCode::FORBIDDEN);

    // Real Ed25519 X-Grdr-Step-Up-Challenge + Proof without X-Grdr-Confirm-Nonce must also be refused.
    let (st_chal, chal) = send_json(
        &app,
        "POST",
        "/v1/step-up:challenge",
        Some("stepup-verified-alice"),
        &[],
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(st_chal, StatusCode::OK, "{chal}");
    let nonce = chal["challenge"]["challenge"].as_str().unwrap().to_owned();
    let body_bytes = serde_json::to_vec(&accept_body).unwrap();
    let body_sha = grdr_crypto::sha256_hex(&body_bytes);
    let sig = step_kp.sign_bytes(
        crate::step_up::STEP_UP_DOMAIN,
        &crate::step_up::proof_payload(
            "usr_alice",
            &nonce,
            crate::step_up::ProofScope {
                method: "POST",
                path: "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
                if_match: "",
                body_sha256: &body_sha,
            },
        ),
    );
    let (st_proof_bypass, _) = send_json(
        &app,
        "POST",
        "/grdr.api.identity.v1alpha1.IdentityService/TransferSponsor",
        Some("stepup-verified-alice"),
        &[
            (crate::step_up::CHALLENGE_HEADER, nonce.as_str()),
            (crate::step_up::PROOF_HEADER, sig.as_str()),
        ],
        Some(accept_body),
    )
    .await;
    assert_eq!(st_proof_bypass, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn device_code_cross_replica_visibility_and_single_use_cas_consumption() {
    let rep1 =
        crate::store::organisation_tests::tenant_with_id("MultiReplica", "usr_rep", "org-default");
    let mut rep2 =
        crate::store::organisation_tests::tenant_with_id("MultiReplica", "usr_rep", "org-default");
    rep2.kv = rep1.kv.clone();
    rep2.operator_plane = rep1.operator_plane.clone();

    let fed1 = FederationState::from_app(rep1.clone());
    let fed2 = FederationState::from_app(rep2.clone());
    let app1 = routes::build_console_router_with_federation(
        rep1.clone(),
        None,
        test_security_config(),
        fed1.clone(),
    );
    let app2 = routes::build_console_router_with_federation(
        rep2.clone(),
        None,
        test_security_config(),
        fed2.clone(),
    );
    let auth_tok = Some("console-secret");

    // 1) Issue on Replica 1, authorize on Replica 2, then race two concurrent token polls across both.
    let (st_dev, dev) = send_json(
        &app1,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({"client_id": "cli_multi", "scope": "broker:lease"})),
    )
    .await;
    assert_eq!(st_dev, StatusCode::OK, "{dev}");
    let dvc = dev["device_code"].as_str().expect("device_code").to_owned();
    let usr = dev["user_code"].as_str().expect("user_code").to_owned();

    let (st_pending, _) = send_json(
        &app2,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_multi",
            "device_code": dvc,
        })),
    )
    .await;
    assert_eq!(st_pending, StatusCode::BAD_REQUEST);

    let (st_authz, _) = send_json(
        &app2,
        "POST",
        "/oauth2/device_authorize",
        auth_tok,
        &[],
        Some(serde_json::json!({
            "user_code": usr,
            "os_username": "alice_local",
            "idp_subject": "alice@multi.test",
            "approve": true
        })),
    )
    .await;
    assert_eq!(st_authz, StatusCode::OK);

    let req_body = serde_json::json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "client_id": "cli_multi",
        "device_code": dvc,
        "instance_agi_id": "agi_race_1"
    });
    let ((st1, b1), (st2, b2)) = tokio::join!(
        send_json(
            &app1,
            "POST",
            "/oauth2/token",
            None,
            &[],
            Some(req_body.clone())
        ),
        send_json(&app2, "POST", "/oauth2/token", None, &[], Some(req_body)),
    );
    let statuses = [st1, st2];
    assert_eq!(
        statuses.iter().filter(|&&s| s == StatusCode::OK).count(),
        1,
        "exactly one replica may mint a token: ({st1}: {b1}, {st2}: {b2})"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|&&s| s == StatusCode::NOT_FOUND)
            .count(),
        1,
        "losing replica must observe consumed device_code: ({st1}: {b1}, {st2}: {b2})"
    );

    // 2) Denial on Replica 2 is visible immediately on Replica 1.
    let (st_den_dev, den_dev) = send_json(
        &app1,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({"client_id": "cli_multi", "scope": "broker:lease"})),
    )
    .await;
    assert_eq!(st_den_dev, StatusCode::OK);
    let den_dvc = den_dev["device_code"].as_str().expect("dvc").to_owned();
    let den_usr = den_dev["user_code"].as_str().expect("usr").to_owned();
    let (st_deny, _) = send_json(
        &app2,
        "POST",
        "/oauth2/device_authorize",
        auth_tok,
        &[],
        Some(serde_json::json!({
            "user_code": den_usr,
            "os_username": "alice_local",
            "idp_subject": "alice@multi.test",
            "approve": false
        })),
    )
    .await;
    assert_eq!(st_deny, StatusCode::FORBIDDEN);
    let (st_poll_denied, poll_denied) = send_json(
        &app1,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_multi",
            "device_code": den_dvc,
        })),
    )
    .await;
    assert_eq!(st_poll_denied, StatusCode::BAD_REQUEST, "{poll_denied}");

    // 3) Expiry in shared KV is observed immediately by Replica 2 without local cache interference.
    let (st_exp_dev, exp_dev) = send_json(
        &app1,
        "POST",
        "/oauth2/device_authorization",
        None,
        &[],
        Some(serde_json::json!({"client_id": "cli_multi", "scope": "broker:lease"})),
    )
    .await;
    assert_eq!(st_exp_dev, StatusCode::OK);
    let exp_dvc = exp_dev["device_code"].as_str().expect("dvc").to_owned();
    let kv_key = format!("dvc/{exp_dvc}");
    let mut stored = rep1
        .kv
        .get::<super::types::DeviceCodeRecord>("federation.device_codes.v1", &kv_key)
        .unwrap()
        .unwrap();
    stored.value.expires_at = Timestamp::now().as_second().saturating_sub(10);
    rep1.kv
        .put(
            "federation.device_codes.v1",
            &kv_key,
            crate::store::kv::Expect::Version(stored.version),
            &stored.value,
        )
        .unwrap();
    let (st_poll_exp, poll_exp) = send_json(
        &app2,
        "POST",
        "/oauth2/token",
        None,
        &[],
        Some(serde_json::json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": "cli_multi",
            "device_code": exp_dvc,
        })),
    )
    .await;
    assert_eq!(st_poll_exp, StatusCode::BAD_REQUEST, "{poll_exp}");
}

#[tokio::test]
async fn federation_multi_org_audit_entries_never_leak_to_default_tenant() {
    let default_state = AppState::init(StorageBackend::Memory, true).expect("init");
    let (acme_app, acme_fed) = acme_router();
    let acme_state = acme_fed.app.clone();

    let (st_scim, _) = send_json(
        &acme_app,
        "POST",
        "/scim/v2/Users",
        Some("acme-admin"),
        &[],
        Some(serde_json::json!({
            "externalId": "usr_acme_scim_1",
            "userName": "alice@acme.test",
            "displayName": "Alice Acme"
        })),
    )
    .await;
    assert_eq!(st_scim, StatusCode::CREATED);

    acme_fed
        .append_audit(
            "org-acme",
            "federation.cross_tenant.check",
            "usr_acme",
            "Scoped federation check".into(),
            "tgt-acme".into(),
        )
        .await
        .expect("append_audit");

    let g = acme_state.inner.read().await;
    let acme_audit = acme_state
        .audit_snapshot_for(&g, "org-acme")
        .expect("org-acme audit");
    let same_store_default = acme_state
        .audit_snapshot_for(&g, crate::store::organisation_tests::FIXTURE_ID)
        .expect("default audit");
    let g_default = default_state.inner.read().await;
    let default_audit = default_state
        .audit_snapshot_for(&g_default, crate::store::organisation_tests::FIXTURE_ID)
        .expect("default store audit");
    assert!(
        acme_audit
            .iter()
            .all(|entry| entry.organisation.as_deref() == Some("org-acme"))
    );
    for kind in ["scim.user.provisioned", "federation.cross_tenant.check"] {
        assert!(
            acme_audit.iter().any(|entry| entry.kind == kind),
            "missing `{kind}` in org-acme audit snapshot"
        );
        assert!(
            !same_store_default.iter().any(|entry| entry.kind == kind),
            "unexpected `{kind}` leaked into default tenant snapshot"
        );
        assert!(
            !default_audit.iter().any(|entry| entry.kind == kind),
            "unexpected `{kind}` leaked into default store audit snapshot"
        );
    }
    assert!(
        !default_audit
            .iter()
            .any(|entry| entry.organisation.as_deref() == Some("org-acme"))
    );
}
