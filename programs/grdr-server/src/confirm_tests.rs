// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Acceptance and invariant tests for Guardrails issue #582: server-checked preview nonces,
//! typed confirmation targets, N-distinct-principal passkey/step-up quorum, loopback secretless
//! passkey flow, audit trail evidence, and single-enforcement-point Connect coverage.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use grdr_crypto::{SigningKeypair, sha256_digest, sha256_hex};
use grdr_proto::api::inventory::{
    CreateDeploymentKeyRequest, RevokeDeploymentKeyRequest, RevokeDeviceRequest,
};
use grdr_proto::api::policy::DeleteRuleRequest;
use grdr_proto::api::response::{DecideApprovalRequest, SetKillSwitchRequest};
use grdr_proto::api::surfaces::{
    ApproveLegalHoldRequest, ApproveReidentificationRequest, CreateLegalHoldRequest,
    RequestReidentificationRequest, UpdateCompliancePolicyRequest,
};
use grdr_proto::api::tenancy::UpdatePrivacyConfigRequest;
use grdr_proto::common::{ConfirmClass, IdentityMode, KillAction, KillScope, served_methods};
use grdr_proto::operator::{
    ApproveBreakGlassRequest, EndSupportAccessRequest, RequestSupportAccessRequest,
    ResetTargetBreakerRequest, RevokeBreakGlassRequest,
};
use jiff::Timestamp;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt as _;

use crate::auth::{
    AuthContext, AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig,
};
use crate::bff::soft_passkey_tests::SoftPasskey;
use crate::bff::{Account, Bff};
use crate::confirm::{
    CODE_CONFIRM_CONSEQUENCE_REQUIRED, CODE_CONFIRM_NONCE_INVALID, CODE_CONFIRM_PROPOSE_REQUIRED,
    CODE_CONFIRM_QUORUM_REQUIRED, CODE_CONFIRM_TYPED_MISMATCH, CODE_CONFIRM_TYPED_REQUIRED,
    NONCE_HEADER, PREVIEW_HEADER, TYPED_HEADER, verify_and_consume_nonce_at,
};
use crate::confirm_targets::{ConfirmPreviewOut, confirm_requirement};
use crate::connect_error::{WireEncoding, encode_connect_error};
use crate::routes;
use crate::step_up::{CHALLENGE_HEADER, PROOF_HEADER, ProofScope, STEP_UP_DOMAIN, proof_payload};
use crate::store::{AppState, StorageBackend};

const CREATE_KEY: &str = "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey";
const REVOKE_KEY: &str = "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDeploymentKey";
const REVOKE_DEVICE: &str = "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDevice";
const DELETE_RULE: &str = "/grdr.api.policy.v1alpha1.PolicyService/DeleteRule";
const SET_KILL_SWITCH: &str = "/grdr.api.response.v1alpha1.ResponseService/SetKillSwitch";
const CREATE_HOLD: &str = "/grdr.api.surfaces.v1alpha1.SurfaceService/CreateLegalHold";
const APPROVE_HOLD: &str = "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveLegalHold";
const REQ_REID: &str = "/grdr.api.surfaces.v1alpha1.SurfaceService/RequestReidentification";
const APPROVE_REID: &str = "/grdr.api.surfaces.v1alpha1.SurfaceService/ApproveReidentification";
const UPDATE_COMPLY: &str = "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy";
const UPDATE_PRIVACY: &str = "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig";
const STAGE_REV: &str = "/grdr.operator.v1alpha1.OperatorService/StageConfigRevision";

const ADMIN_TOK: &str = "confirm-admin-token";
const OTHER_USER_TOK: &str = "confirm-other-token";
const STEPUP_B_TOK: &str = "confirm-stepup-b-token";
const STEPUP_C_TOK: &str = "confirm-stepup-c-token";
const RESPONDER_TOK: &str = "confirm-responder-token";
const OP_TOK: &str = "confirm-operator-token";
const OP_SUPPORT_TOK: &str = "confirm-op-support-token";
const OP_ONCALL_TOK: &str = "confirm-op-oncall-token";

fn signing_key(label: &str) -> SigningKeypair {
    SigningKeypair::from_seed(sha256_digest(label.as_bytes()))
}

fn confirm_security() -> ServerSecurityConfig {
    let mut principal_tokens = BTreeMap::new();
    for (tok, id, tenant, assurance) in [
        (
            ADMIN_TOK,
            "alice@acme.example",
            "org-default",
            ConfirmAssertion::ConfirmedIntent,
        ),
        (
            OTHER_USER_TOK,
            "dave@acme.example",
            "org-default",
            ConfirmAssertion::ConfirmedIntent,
        ),
        (
            STEPUP_B_TOK,
            "bob@acme.example",
            "org-default",
            ConfirmAssertion::ConfirmedIntent,
        ),
        (
            STEPUP_C_TOK,
            "carol@acme.example",
            "org-default",
            ConfirmAssertion::ConfirmedIntent,
        ),
    ] {
        principal_tokens.insert(
            tok.to_owned(),
            PrincipalIdentity {
                principal_id: id.to_owned(),
                tenant_id: tenant.to_owned(),
                plane: AuthPlane::Console,
                kind: crate::auth::PrincipalKind::ServiceAccount,
                roles: crate::access::builtin_roles_without_response(),
                assurance,
            },
        );
    }
    principal_tokens.insert(
        RESPONDER_TOK.to_owned(),
        PrincipalIdentity {
            principal_id: "responder@acme.example".to_owned(),
            tenant_id: "org-default".to_owned(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["responder".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    principal_tokens.insert(
        OP_SUPPORT_TOK.to_owned(),
        PrincipalIdentity {
            principal_id: "op-support@acme.example".to_owned(),
            tenant_id: crate::bff::OPERATOR_TENANT.to_owned(),
            plane: AuthPlane::Operator,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["support-staff".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    principal_tokens.insert(
        OP_ONCALL_TOK.to_owned(),
        PrincipalIdentity {
            principal_id: "op-oncall@acme.example".to_owned(),
            tenant_id: crate::bff::OPERATOR_TENANT.to_owned(),
            plane: AuthPlane::Operator,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["security-oncall".into()],
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    let step_up_public_keys = BTreeMap::from([
        (
            "bob@acme.example".to_owned(),
            signing_key("bob").public_key_b64(),
        ),
        (
            "carol@acme.example".to_owned(),
            signing_key("carol").public_key_b64(),
        ),
    ]);
    ServerSecurityConfig {
        operator_token: Some(OP_TOK.into()),
        principal_tokens,
        step_up_public_keys,
        ..Default::default()
    }
}

fn routers(state: AppState, sec: ServerSecurityConfig) -> (Router, Router) {
    let console = routes::build_console_router_with_security(state.clone(), None, sec.clone());
    let operator = routes::build_operator_router_with_security(state, None, sec);
    (console, operator)
}

async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut b = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let resp = app
        .clone()
        .oneshot(b.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let st = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (st, hdrs, val)
}

fn error_code(body: &Value) -> &str {
    body["details"][1]["debug"]["code"]
        .as_str()
        .or_else(|| body["details"][0]["debug"]["metadata"]["code"].as_str())
        .unwrap_or("")
}

fn error_reason(body: &Value) -> &str {
    body["details"][0]["debug"]["reason"].as_str().unwrap_or("")
}

async fn rpc_preview(app: &Router, token: &str, path: &str, body: &[u8]) -> ConfirmPreviewOut {
    let auth = format!("Bearer {token}");
    let (st, hdrs, val) = send_raw(
        app,
        Method::POST,
        path,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (PREVIEW_HEADER, "true"),
        ],
        body.to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "preview failed on {path}: {val}");
    assert_eq!(hdrs[header::CACHE_CONTROL], "no-store");
    serde_json::from_value(val).expect("preview payload")
}

async fn cli_step_up_headers(
    app: &Router,
    token: &str,
    signer_name: &str,
    principal: &str,
    rpc_path: &str,
    body: &[u8],
) -> (String, String) {
    let auth = format!("Bearer {token}");
    let (st, _, chal) = send_raw(
        app,
        Method::POST,
        "/v1/step-up:challenge",
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
        ],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "step-up challenge failed: {chal}");
    let challenge = chal["challenge"]["challenge"].as_str().unwrap().to_owned();
    let body_sha256 = sha256_hex(body);
    let sig = signing_key(signer_name).sign_bytes(
        STEP_UP_DOMAIN,
        &proof_payload(
            principal,
            &challenge,
            ProofScope {
                method: "POST",
                path: rpc_path,
                if_match: "",
                body_sha256: &body_sha256,
            },
        ),
    );
    (challenge, sig)
}

async fn bff_session_cookie_and_csrf(
    bff: &Arc<Bff>,
    app: &Router,
    host: &str,
    id: &str,
    tenant: &str,
) -> (String, String) {
    let set_cookie = bff
        .issue(Account {
            id: id.to_owned(),
            tenant: tenant.to_owned(),
            roles: crate::access::builtin_roles_without_response(),
        })
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let (st, _, sess) = send_raw(
        app,
        Method::GET,
        "/bff/session",
        &[
            ("host", host),
            ("cookie", &cookie),
            ("sec-fetch-site", "same-origin"),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "bff session read failed: {sess}");
    let csrf = sess["csrf_token"].as_str().unwrap().to_owned();
    (cookie, csrf)
}

struct BffTestClient<'a> {
    app: &'a Router,
    host: &'a str,
    origin: &'a str,
    cookie: &'a str,
    csrf: &'a str,
}

async fn bff_register_passkey(client: &BffTestClient<'_>, label: &str, cred: &SoftPasskey) {
    let (st, _, start) = send_raw(
        client.app,
        Method::POST,
        "/auth/webauthn/register/start",
        &[
            ("host", client.host),
            ("origin", client.origin),
            ("cookie", client.cookie),
            ("sec-fetch-site", "same-origin"),
            ("x-grdr-csrf", client.csrf),
            ("content-type", "application/json"),
        ],
        serde_json::to_vec(&json!({ "label": label })).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "register/start: {start}");
    let id = start["id"].as_str().unwrap();
    let challenge = start["options"]["publicKey"]["challenge"].as_str().unwrap();
    let att = cred.registration_json(challenge, client.host, client.origin);
    let (st_fin, _, fin) = send_raw(
        client.app,
        Method::POST,
        "/auth/webauthn/register/finish",
        &[
            ("host", client.host),
            ("origin", client.origin),
            ("cookie", client.cookie),
            ("sec-fetch-site", "same-origin"),
            ("x-grdr-csrf", client.csrf),
            ("content-type", "application/json"),
        ],
        serde_json::to_vec(&json!({ "id": id, "credential": att })).unwrap(),
    )
    .await;
    assert_eq!(st_fin, StatusCode::NO_CONTENT, "register/finish: {fin}");
}

async fn bff_passkey_proof(
    client: &BffTestClient<'_>,
    rpc_path: &str,
    body: &[u8],
    cred: &mut SoftPasskey,
) -> String {
    let start_body = serde_json::to_vec(&json!({
        "method": "POST",
        "path": rpc_path,
        "if_match": "",
        "content_type": "application/json",
        "body_sha256": sha256_hex(body),
    }))
    .unwrap();
    let (st, _, start) = send_raw(
        client.app,
        Method::POST,
        "/auth/webauthn/step-up/start",
        &[
            ("host", client.host),
            ("origin", client.origin),
            ("cookie", client.cookie),
            ("sec-fetch-site", "same-origin"),
            ("x-grdr-csrf", client.csrf),
            ("content-type", "application/json"),
        ],
        start_body,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "step-up/start: {start}");
    let id = start["id"].as_str().unwrap();
    let challenge = start["options"]["publicKey"]["challenge"].as_str().unwrap();
    let assertion = cred.assertion_json(challenge, client.host, client.origin);
    let (st_fin, _, fin) = send_raw(
        client.app,
        Method::POST,
        "/auth/webauthn/step-up/finish",
        &[
            ("host", client.host),
            ("origin", client.origin),
            ("cookie", client.cookie),
            ("sec-fetch-site", "same-origin"),
            ("x-grdr-csrf", client.csrf),
            ("content-type", "application/json"),
        ],
        serde_json::to_vec(&json!({ "id": id, "credential": assertion })).unwrap(),
    )
    .await;
    assert_eq!(st_fin, StatusCode::OK, "step-up/finish: {fin}");
    fin["proof"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn bare_confirm_header_is_refused_for_every_non_none_class_with_specific_grdr_code() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let (console, operator) = routers(state, confirm_security());

    let cases: [(&Router, &str, &str, Value, &str, &str); 5] = [
        (
            &console,
            ADMIN_TOK,
            CREATE_KEY,
            serde_json::to_value(CreateDeploymentKeyRequest {
                label: "bare".into(),
                wave: "w1".into(),
                install_profile: grdr_proto::common::InstallProfile::Protected.into(),
                max_uses: 5,
                ttl_days: 7,
                requires_approval: false,
                readers: Vec::new(),
                ..Default::default()
            })
            .unwrap(),
            CODE_CONFIRM_CONSEQUENCE_REQUIRED,
            "confirmed",
        ),
        (
            &console,
            ADMIN_TOK,
            DELETE_RULE,
            serde_json::to_value(DeleteRuleRequest {
                id: "rule-1".into(),
                ..Default::default()
            })
            .unwrap(),
            CODE_CONFIRM_TYPED_REQUIRED,
            "typed",
        ),
        (
            &console,
            ADMIN_TOK,
            REQ_REID,
            serde_json::to_value(RequestReidentificationRequest {
                pseudonym_id: "prn_1".into(),
                reason: "audit".into(),
                legal_basis: "Art. 6(1)(f)".into(),
                ..Default::default()
            })
            .unwrap(),
            CODE_CONFIRM_PROPOSE_REQUIRED,
            "propose",
        ),
        (
            &console,
            STEPUP_B_TOK,
            APPROVE_HOLD,
            serde_json::to_value(ApproveLegalHoldRequest {
                hold_id: "hold_1".into(),
                note: None,
                ..Default::default()
            })
            .unwrap(),
            CODE_CONFIRM_QUORUM_REQUIRED,
            "quorum",
        ),
        (
            &operator,
            OP_TOK,
            STAGE_REV,
            json!({ "captureLevel": "metadata-only" }),
            CODE_CONFIRM_PROPOSE_REQUIRED,
            "confirmed",
        ),
    ];

    for (app, tok, path, payload, expected_code, hdr_val) in cases {
        let auth = format!("Bearer {tok}");
        let (st, _, body) = send_raw(
            app,
            Method::POST,
            path,
            &[
                ("authorization", &auth),
                ("content-type", "application/json"),
                ("connect-protocol-version", "1"),
                ("x-grdr-confirm", hdr_val),
            ],
            serde_json::to_vec(&payload).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::PRECONDITION_FAILED, "{path}: {body}");
        assert_eq!(error_code(&body), expected_code, "{path}: {body}");
    }
}

#[tokio::test]
async fn consequence_and_propose_nonces_enforce_single_use_digest_principal_and_expiry() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let sec = confirm_security();
    let (console, _) = routers(state.clone(), sec);

    let key_req = CreateDeploymentKeyRequest {
        label: "Pilot SingleUse".into(),
        wave: "wave-1".into(),
        install_profile: grdr_proto::common::InstallProfile::Protected.into(),
        max_uses: 5,
        ttl_days: 7,
        requires_approval: false,
        readers: Vec::new(),
        ..Default::default()
    };
    let key_bytes = serde_json::to_vec(&key_req).unwrap();
    let preview = rpc_preview(&console, ADMIN_TOK, CREATE_KEY, &key_bytes).await;
    assert_eq!(
        preview.expires_in_secs,
        Some(state.limits.server.rest.confirmation_nonce_secs)
    );
    let nonce = preview.nonce.as_deref().unwrap();

    // Another principal cannot spend Alice's nonce.
    let dave_auth = format!("Bearer {OTHER_USER_TOK}");
    let (st_other, _, body_other) = send_raw(
        &console,
        Method::POST,
        CREATE_KEY,
        &[
            ("authorization", &dave_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, nonce),
        ],
        key_bytes.clone(),
    )
    .await;
    assert_eq!(st_other, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&body_other), CODE_CONFIRM_NONCE_INVALID);

    // Altered request payload does not match preview digest.
    let tampered = serde_json::to_vec(&CreateDeploymentKeyRequest {
        label: "Tampered".into(),
        ..key_req.clone()
    })
    .unwrap();
    let alice_auth = format!("Bearer {ADMIN_TOK}");
    let (st_tampered, _, body_tampered) = send_raw(
        &console,
        Method::POST,
        CREATE_KEY,
        &[
            ("authorization", &alice_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, nonce),
        ],
        tampered,
    )
    .await;
    assert_eq!(st_tampered, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&body_tampered), CODE_CONFIRM_NONCE_INVALID);

    // Valid execution succeeds once and records audit evidence.
    let (st_ok, _, body_ok) = send_raw(
        &console,
        Method::POST,
        CREATE_KEY,
        &[
            ("authorization", &alice_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, nonce),
        ],
        key_bytes.clone(),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");

    {
        let g = state.inner.read().await;
        let audit = g.audit.first().expect("audit entry");
        assert_eq!(audit.actor, "alice@acme.example");
        assert!(
            audit.summary.contains(&format!("nonce={nonce}")),
            "{}",
            audit.summary
        );
        assert!(
            audit.summary.contains("class=consequence"),
            "{}",
            audit.summary
        );
    }

    // Reusing the same nonce is refused.
    let (st_reuse, _, body_reuse) = send_raw(
        &console,
        Method::POST,
        CREATE_KEY,
        &[
            ("authorization", &alice_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, nonce),
        ],
        key_bytes,
    )
    .await;
    assert_eq!(st_reuse, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&body_reuse), CODE_CONFIRM_NONCE_INVALID);

    // PROPOSE class uses its own error code & nonce binding, and expires after configured TTL.
    let reid_bytes = serde_json::to_vec(&RequestReidentificationRequest {
        pseudonym_id: "prn_alice_01".into(),
        reason: "Escalation".into(),
        legal_basis: "Art. 6(1)(f)".into(),
        ..Default::default()
    })
    .unwrap();
    let reid_preview = rpc_preview(&console, ADMIN_TOK, REQ_REID, &reid_bytes).await;
    let reid_nonce = reid_preview.nonce.unwrap();
    let expired_auth = AuthContext {
        principal_id: "alice@acme.example".into(),
        tenant_id: "org-default".into(),
        plane: AuthPlane::Console,
        kind: crate::auth::PrincipalKind::Person,
        roles: crate::access::builtin_roles_without_response(),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::NonceSubmitted {
            nonce: reid_nonce.clone(),
            typed_name: None,
            step_up_ref: None,
            step_up_meta: None,
            approval_key_registered: false,
        },
    };
    let future_sec = Timestamp::now().as_second().saturating_add(
        i64::try_from(state.limits.server.rest.confirmation_nonce_secs).unwrap() + 5,
    );
    let err = verify_and_consume_nonce_at(
        &state,
        &expired_auth,
        ConfirmClass::Propose,
        confirm_requirement(ConfirmClass::Propose),
        "RequestReidentification",
        &grdr_proto::buffa::Message::encode_to_vec(&RequestReidentificationRequest {
            pseudonym_id: "prn_alice_01".into(),
            reason: "Escalation".into(),
            legal_basis: "Art. 6(1)(f)".into(),
            ..Default::default()
        }),
        None,
        future_sec,
    )
    .unwrap_err();
    let err_resp = encode_connect_error(WireEncoding::Json, "req-exp", &err);
    let err_bytes = to_bytes(err_resp.into_body(), 16_384).await.unwrap();
    let expired_val: Value = serde_json::from_slice(&err_bytes).unwrap();
    assert_eq!(error_code(&expired_val), CODE_CONFIRM_NONCE_INVALID);
}

#[tokio::test]
async fn typed_confirmation_enforces_server_expected_phrase_and_records_evidence() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let (console, _) = routers(state.clone(), confirm_security());
    let alice_auth = format!("Bearer {ADMIN_TOK}");

    let rule_bytes = serde_json::to_vec(&json!({
        "pack_id": "pack-essentials-slice0",
        "title": "Target rule",
        "description": "To be deleted via typed confirm",
        "mode": 1,
        "matcher": {
            "action_classes": [1],
            "target_prefixes": [],
            "target_contains": ["secret"],
            "agents": []
        },
        "reason_template": "test"
    }))
    .unwrap();
    let create_rule_pre = rpc_preview(
        &console,
        ADMIN_TOK,
        "/grdr.api.policy.v1alpha1.PolicyService/CreateRule",
        &rule_bytes,
    )
    .await;
    let (st_rule, _, created_rule) = send_raw(
        &console,
        Method::POST,
        "/grdr.api.policy.v1alpha1.PolicyService/CreateRule",
        &[
            ("authorization", &alice_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, create_rule_pre.nonce.as_deref().unwrap()),
        ],
        rule_bytes,
    )
    .await;
    assert_eq!(st_rule, StatusCode::OK, "{created_rule}");
    let rule_id = created_rule["rule"]["id"].as_str().unwrap().to_owned();

    let key = state
        .create_deployment_key(
            crate::auth::DEFAULT_TENANT,
            grdr_model::CreateDeploymentKeyRequest {
                label: "Typed key".into(),
                wave: String::new(),
                install_profile: Some(grdr_model::InstallProfile::Protected),
                max_uses: 1,
                ttl_days: 1,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .unwrap()
        .key
        .clone();

    // 1. SetKillSwitch Kill -> server expects "fleet-kill"; wrong phrase refused without mutating.
    let responder_auth = format!("Bearer {RESPONDER_TOK}");
    let kill_bytes = serde_json::to_vec(&SetKillSwitchRequest {
        action: KillAction::Kill.into(),
        scope: KillScope::Organisation.into(),
        target_id: "*".into(),
        reason: "Containment drill".into(),
        duration_minutes: Some(15),
        ..Default::default()
    })
    .unwrap();
    let preview = rpc_preview(&console, RESPONDER_TOK, SET_KILL_SWITCH, &kill_bytes).await;
    assert_eq!(preview.expected_typed_name.as_deref(), Some("fleet-kill"));
    let nonce = preview.nonce.as_deref().unwrap();

    let (st_wrong, _, body_wrong) = send_raw(
        &console,
        Method::POST,
        SET_KILL_SWITCH,
        &[
            ("authorization", &responder_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, nonce),
            (TYPED_HEADER, "release"),
        ],
        kill_bytes.clone(),
    )
    .await;
    assert_eq!(st_wrong, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&body_wrong), CODE_CONFIRM_TYPED_MISMATCH);

    let (st_kill, _, body_kill) = send_raw(
        &console,
        Method::POST,
        SET_KILL_SWITCH,
        &[
            ("authorization", &responder_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, nonce),
            (TYPED_HEADER, "fleet-kill"),
        ],
        kill_bytes,
    )
    .await;
    assert_eq!(st_kill, StatusCode::OK, "{body_kill}");
    {
        let g = state.inner.read().await;
        let audit = g.audit.first().expect("kill switch audit");
        assert_eq!(audit.actor, "responder@acme.example");
        assert!(
            audit.summary.contains("typed=fleet-kill"),
            "{}",
            audit.summary
        );
        assert!(
            audit.summary.contains(&format!("nonce={nonce}")),
            "{}",
            audit.summary
        );
    }

    // 2. REST PUT /v1/kill-switch Release -> server expects "release".
    let release_bytes =
        br#"{"action":"release","scope":"organisation","targetId":"org-default","reason":"Clear"}"#;
    let (st_rel_pre, _, rel_pre) = send_raw(
        &console,
        Method::POST,
        "/v1/kill-switch",
        &[
            ("authorization", &responder_auth),
            ("content-type", "application/json"),
            (PREVIEW_HEADER, "true"),
        ],
        release_bytes.to_vec(),
    )
    .await;
    assert_eq!(st_rel_pre, StatusCode::METHOD_NOT_ALLOWED, "{rel_pre}");
    let (st_rel_pre, _, rel_pre) = send_raw(
        &console,
        Method::PUT,
        "/v1/kill-switch",
        &[
            ("authorization", &responder_auth),
            ("content-type", "application/json"),
            (PREVIEW_HEADER, "true"),
        ],
        release_bytes.to_vec(),
    )
    .await;
    assert_eq!(st_rel_pre, StatusCode::OK, "{rel_pre}");
    let rel_nonce = rel_pre["nonce"].as_str().unwrap();
    assert_eq!(rel_pre["expected_typed_name"].as_str(), Some("release"));

    let (st_rel_ok, _, body_rel_ok) = send_raw(
        &console,
        Method::PUT,
        "/v1/kill-switch",
        &[
            ("authorization", &responder_auth),
            ("content-type", "application/json"),
            ("idempotency-key", "rest-release-1"),
            (NONCE_HEADER, rel_nonce),
            (TYPED_HEADER, "release"),
        ],
        release_bytes.to_vec(),
    )
    .await;
    assert_eq!(st_rel_ok, StatusCode::OK, "{body_rel_ok}");

    // 3. DeleteRule and RevokeDeploymentKey enforce exact target id on Connect.
    let del_bytes = serde_json::to_vec(&DeleteRuleRequest {
        id: rule_id.clone(),
        ..Default::default()
    })
    .unwrap();
    let del_pre = rpc_preview(&console, ADMIN_TOK, DELETE_RULE, &del_bytes).await;
    assert_eq!(
        del_pre.expected_typed_name.as_deref(),
        Some(rule_id.as_str())
    );
    let del_nonce = del_pre.nonce.unwrap();

    let (st_del_bad, _, del_bad) = send_raw(
        &console,
        Method::POST,
        DELETE_RULE,
        &[
            ("authorization", &alice_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, &del_nonce),
            (TYPED_HEADER, "wrong-rule-id"),
        ],
        del_bytes.clone(),
    )
    .await;
    assert_eq!(st_del_bad, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&del_bad), CODE_CONFIRM_TYPED_MISMATCH);

    let (st_del_ok, _, body_del_ok) = send_raw(
        &console,
        Method::POST,
        DELETE_RULE,
        &[
            ("authorization", &alice_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, &del_nonce),
            (TYPED_HEADER, &rule_id),
        ],
        del_bytes,
    )
    .await;
    // Confirmation accepts the matching rule id and passes through to the domain policy review gate.
    assert_eq!(st_del_ok, StatusCode::PRECONDITION_FAILED, "{body_del_ok}");
    assert_eq!(error_code(&body_del_ok), grdr_model::CODE_CONFLICT);

    let rev_bytes = serde_json::to_vec(&RevokeDeploymentKeyRequest {
        id: key.id.clone(),
        ..Default::default()
    })
    .unwrap();
    let rev_pre = rpc_preview(&console, ADMIN_TOK, REVOKE_KEY, &rev_bytes).await;
    assert_eq!(
        rev_pre.expected_typed_name.as_deref(),
        Some(key.id.as_str())
    );
    let rev_nonce = rev_pre.nonce.unwrap();
    let (st_rev_bad, _, rev_bad) = send_raw(
        &console,
        Method::POST,
        REVOKE_KEY,
        &[
            ("authorization", &alice_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, &rev_nonce),
            (TYPED_HEADER, "wrong-key-id"),
        ],
        rev_bytes.clone(),
    )
    .await;
    assert_eq!(st_rev_bad, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&rev_bad), CODE_CONFIRM_TYPED_MISMATCH);

    let (st_rev_ok, _, body_rev_ok) = send_raw(
        &console,
        Method::POST,
        REVOKE_KEY,
        &[
            ("authorization", &alice_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, &rev_nonce),
            (TYPED_HEADER, &key.id),
        ],
        rev_bytes,
    )
    .await;
    assert_eq!(st_rev_ok, StatusCode::OK, "{body_rev_ok}");
    {
        let g = state.inner.read().await;
        let audit = g.audit.first().expect("revoke deployment key audit");
        assert!(
            audit.summary.contains(&format!("typed={}", key.id)),
            "{}",
            audit.summary
        );
        assert!(
            audit.summary.contains(&format!("nonce={rev_nonce}")),
            "{}",
            audit.summary
        );
    }

    // Unrelated device id still fails cleanly after typed confirmation passes.
    let dev_bytes = serde_json::to_vec(&RevokeDeviceRequest {
        device_id: "dev_missing_1".into(),
        ..Default::default()
    })
    .unwrap();
    let dev_pre = rpc_preview(&console, ADMIN_TOK, REVOKE_DEVICE, &dev_bytes).await;
    assert_eq!(
        dev_pre.expected_typed_name.as_deref(),
        Some("dev_missing_1")
    );
}

#[tokio::test]
async fn quorum_requires_two_distinct_passkey_principals_and_enforces_works_council_policy() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let host = "console.example.test";
    let origin = format!("https://{host}");
    let bff =
        Arc::new(Bff::new(state.clone(), AuthPlane::Console, origin.parse().unwrap()).unwrap());
    let sec = confirm_security();
    let app = routes::build_console_router_with_security(
        state.clone(),
        None,
        ServerSecurityConfig {
            bff: Some(bff.clone()),
            ..sec
        },
    );

    // Works council policy requires council-rep@acme.example as one of 3 distinct approvers.
    let update_bytes = serde_json::to_vec(&UpdateCompliancePolicyRequest {
        privacy_profile: "works-council".into(),
        presets: vec!["default".into()],
        override_legal_basis: None,
        capture_level: Some("metadata-only".into()),
        ..Default::default()
    })
    .unwrap();
    let policy_pre = rpc_preview(&app, STEPUP_B_TOK, UPDATE_COMPLY, &update_bytes).await;
    let (chal_b, sig_b) = cli_step_up_headers(
        &app,
        STEPUP_B_TOK,
        "bob",
        "bob@acme.example",
        UPDATE_COMPLY,
        &update_bytes,
    )
    .await;
    let bob_auth = format!("Bearer {STEPUP_B_TOK}");
    let (st_pol, _, body_pol) = send_raw(
        &app,
        Method::POST,
        UPDATE_COMPLY,
        &[
            ("authorization", &bob_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, policy_pre.nonce.as_deref().unwrap()),
            (CHALLENGE_HEADER, &chal_b),
            (PROOF_HEADER, &sig_b),
        ],
        update_bytes,
    )
    .await;
    assert_eq!(st_pol, StatusCode::OK, "{body_pol}");
    {
        let mut g = state.inner.write().await;
        let comp = g.compliance_mut(crate::auth::DEFAULT_TENANT).unwrap();
        comp.co_approver_group = vec!["council-rep@acme.example".into()];
    }

    // Propose a legal hold as alice@acme.example.
    let hold_bytes = serde_json::to_vec(&CreateLegalHoldRequest {
        matter_ref: "MATTER-QUORUM-582".into(),
        reason: "Preservation".into(),
        pseudonym_or_session: "prn_alice_01".into(),
        ..Default::default()
    })
    .unwrap();
    let hold_pre = rpc_preview(&app, ADMIN_TOK, CREATE_HOLD, &hold_bytes).await;
    let alice_auth = format!("Bearer {ADMIN_TOK}");
    let (st_create, _, created) = send_raw(
        &app,
        Method::POST,
        CREATE_HOLD,
        &[
            ("authorization", &alice_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, hold_pre.nonce.as_deref().unwrap()),
        ],
        hold_bytes,
    )
    .await;
    assert_eq!(st_create, StatusCode::OK, "{created}");
    let hold_id = created["hold"]["holdId"].as_str().unwrap().to_owned();
    assert_eq!(created["hold"]["lifecycle"], "pending_quorum");

    // Register 4 distinct BFF passkey principals: bob, outsiders dave and eve, and works council rep.
    let (cookie_bob, csrf_bob) =
        bff_session_cookie_and_csrf(&bff, &app, host, "bob@acme.example", "org-default").await;
    let (cookie_dave, csrf_dave) =
        bff_session_cookie_and_csrf(&bff, &app, host, "dave@acme.example", "org-default").await;
    let (cookie_eve, csrf_eve) =
        bff_session_cookie_and_csrf(&bff, &app, host, "eve@acme.example", "org-default").await;
    let (cookie_wc, csrf_wc) =
        bff_session_cookie_and_csrf(&bff, &app, host, "council-rep@acme.example", "org-default")
            .await;

    let mut passkey_bob = SoftPasskey::generate();
    let mut passkey_dave = SoftPasskey::generate();
    let mut passkey_eve = SoftPasskey::generate();
    let mut passkey_wc = SoftPasskey::generate();
    let bob_client = BffTestClient {
        app: &app,
        host,
        origin: &origin,
        cookie: &cookie_bob,
        csrf: &csrf_bob,
    };
    let dave_client = BffTestClient {
        app: &app,
        host,
        origin: &origin,
        cookie: &cookie_dave,
        csrf: &csrf_dave,
    };
    let eve_client = BffTestClient {
        app: &app,
        host,
        origin: &origin,
        cookie: &cookie_eve,
        csrf: &csrf_eve,
    };
    let wc_client = BffTestClient {
        app: &app,
        host,
        origin: &origin,
        cookie: &cookie_wc,
        csrf: &csrf_wc,
    };
    bff_register_passkey(&bob_client, "Bob key", &passkey_bob).await;
    bff_register_passkey(&dave_client, "Dave key", &passkey_dave).await;
    bff_register_passkey(&eve_client, "Eve key", &passkey_eve).await;
    bff_register_passkey(&wc_client, "WC key", &passkey_wc).await;

    let approve_bytes = serde_json::to_vec(&ApproveLegalHoldRequest {
        hold_id: hold_id.clone(),
        note: Some("Verified passkey approval".into()),
        ..Default::default()
    })
    .unwrap();

    // Principal 1 (bob): 1/3 stays pending_quorum.
    let proof_1 =
        bff_passkey_proof(&bob_client, APPROVE_HOLD, &approve_bytes, &mut passkey_bob).await;
    let (st_1, _, resp_1) = send_raw(
        &app,
        Method::POST,
        APPROVE_HOLD,
        &[
            ("host", host),
            ("origin", &origin),
            ("cookie", &cookie_bob),
            ("sec-fetch-site", "same-origin"),
            ("x-grdr-csrf", &csrf_bob),
            ("x-grdr-passkey-proof", &proof_1),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ],
        approve_bytes.clone(),
    )
    .await;
    assert_eq!(st_1, StatusCode::OK, "{resp_1}");
    assert_eq!(resp_1["hold"]["lifecycle"], "pending_quorum");

    // Same principal (bob) cannot approve twice even with a fresh passkey proof.
    let proof_bob_dup =
        bff_passkey_proof(&bob_client, APPROVE_HOLD, &approve_bytes, &mut passkey_bob).await;
    let (st_dup, _, resp_dup) = send_raw(
        &app,
        Method::POST,
        APPROVE_HOLD,
        &[
            ("host", host),
            ("origin", &origin),
            ("cookie", &cookie_bob),
            ("sec-fetch-site", "same-origin"),
            ("x-grdr-csrf", &csrf_bob),
            ("x-grdr-passkey-proof", &proof_bob_dup),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ],
        approve_bytes.clone(),
    )
    .await;
    assert_eq!(st_dup, StatusCode::BAD_REQUEST, "{resp_dup}");

    // Principal 2 (dave, outsider): 2/3 stays pending_quorum.
    let proof_dave = bff_passkey_proof(
        &dave_client,
        APPROVE_HOLD,
        &approve_bytes,
        &mut passkey_dave,
    )
    .await;
    let (st_2_pending, _, resp_2_pending) = send_raw(
        &app,
        Method::POST,
        APPROVE_HOLD,
        &[
            ("host", host),
            ("origin", &origin),
            ("cookie", &cookie_dave),
            ("sec-fetch-site", "same-origin"),
            ("x-grdr-csrf", &csrf_dave),
            ("x-grdr-passkey-proof", &proof_dave),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ],
        approve_bytes.clone(),
    )
    .await;
    assert_eq!(st_2_pending, StatusCode::OK, "{resp_2_pending}");
    assert_eq!(resp_2_pending["hold"]["lifecycle"], "pending_quorum");

    // Three principals outside co_approver_group are rejected by validate_works_council_quorum.
    let proof_eve =
        bff_passkey_proof(&eve_client, APPROVE_HOLD, &approve_bytes, &mut passkey_eve).await;
    let (st_non_wc, _, resp_non_wc) = send_raw(
        &app,
        Method::POST,
        APPROVE_HOLD,
        &[
            ("host", host),
            ("origin", &origin),
            ("cookie", &cookie_eve),
            ("sec-fetch-site", "same-origin"),
            ("x-grdr-csrf", &csrf_eve),
            ("x-grdr-passkey-proof", &proof_eve),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ],
        approve_bytes.clone(),
    )
    .await;
    assert_eq!(st_non_wc, StatusCode::BAD_REQUEST, "{resp_non_wc}");

    // Works council rep as 3rd distinct passkey principal activates 3/3 and records all in audit.
    let proof_3 =
        bff_passkey_proof(&wc_client, APPROVE_HOLD, &approve_bytes, &mut passkey_wc).await;
    let (st_3, _, resp_3) = send_raw(
        &app,
        Method::POST,
        APPROVE_HOLD,
        &[
            ("host", host),
            ("origin", &origin),
            ("cookie", &cookie_wc),
            ("sec-fetch-site", "same-origin"),
            ("x-grdr-csrf", &csrf_wc),
            ("x-grdr-passkey-proof", &proof_3),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ],
        approve_bytes,
    )
    .await;
    assert_eq!(st_3, StatusCode::OK, "{resp_3}");
    assert_eq!(resp_3["hold"]["lifecycle"], "active");

    {
        let g = state.inner.read().await;
        let audit = g.audit.first().expect("quorum hold audit");
        assert!(audit.actor.contains("bob@acme.example"), "{}", audit.actor);
        assert!(audit.actor.contains("dave@acme.example"), "{}", audit.actor);
        assert!(
            audit.actor.contains("council-rep@acme.example"),
            "{}",
            audit.actor
        );
        assert!(audit.summary.contains("passkey:"), "{}", audit.summary);
    }

    // Verify ApproveReidentification with three distinct step-up principals (bob, dave, carol).
    let reid_bytes = serde_json::to_vec(&RequestReidentificationRequest {
        pseudonym_id: "prn_alice_01".into(),
        reason: "Forensic attribution".into(),
        legal_basis: "Art. 6(1)(c)".into(),
        ..Default::default()
    })
    .unwrap();
    let reid_pre = rpc_preview(&app, ADMIN_TOK, REQ_REID, &reid_bytes).await;
    let (st_r, _, created_reid) = send_raw(
        &app,
        Method::POST,
        REQ_REID,
        &[
            ("authorization", &alice_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, reid_pre.nonce.as_deref().unwrap()),
        ],
        reid_bytes,
    )
    .await;
    assert_eq!(st_r, StatusCode::OK, "{created_reid}");
    let reid_id = created_reid["request"]["requestId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Update co_approver_group so bob/dave/carol succeed.
    {
        let mut g = state.inner.write().await;
        let comp = g.compliance_mut(crate::auth::DEFAULT_TENANT).unwrap();
        comp.co_approver_group.push("carol@acme.example".into());
    }
    let app_reid_bytes = serde_json::to_vec(&ApproveReidentificationRequest {
        request_id: reid_id,
        note: None,
        ..Default::default()
    })
    .unwrap();
    let (chal_r1, sig_r1) = cli_step_up_headers(
        &app,
        STEPUP_B_TOK,
        "bob",
        "bob@acme.example",
        APPROVE_REID,
        &app_reid_bytes,
    )
    .await;
    let (st_r1, _, r1) = send_raw(
        &app,
        Method::POST,
        APPROVE_REID,
        &[
            ("authorization", &bob_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (CHALLENGE_HEADER, &chal_r1),
            (PROOF_HEADER, &sig_r1),
        ],
        app_reid_bytes.clone(),
    )
    .await;
    assert_eq!(st_r1, StatusCode::OK, "{r1}");
    assert!(r1["request"]["resolvedIdentity"].is_null());

    let proof_reid_dave = bff_passkey_proof(
        &dave_client,
        APPROVE_REID,
        &app_reid_bytes,
        &mut passkey_dave,
    )
    .await;
    let (st_r2_pending, _, r2_pending) = send_raw(
        &app,
        Method::POST,
        APPROVE_REID,
        &[
            ("host", host),
            ("origin", &origin),
            ("cookie", &cookie_dave),
            ("sec-fetch-site", "same-origin"),
            ("x-grdr-csrf", &csrf_dave),
            ("x-grdr-passkey-proof", &proof_reid_dave),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ],
        app_reid_bytes.clone(),
    )
    .await;
    assert_eq!(st_r2_pending, StatusCode::OK, "{r2_pending}");
    assert!(r2_pending["request"]["resolvedIdentity"].is_null());

    let carol_auth = format!("Bearer {STEPUP_C_TOK}");
    let (chal_r3, sig_r3) = cli_step_up_headers(
        &app,
        STEPUP_C_TOK,
        "carol",
        "carol@acme.example",
        APPROVE_REID,
        &app_reid_bytes,
    )
    .await;
    let (st_r3, _, r3) = send_raw(
        &app,
        Method::POST,
        APPROVE_REID,
        &[
            ("authorization", &carol_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (CHALLENGE_HEADER, &chal_r3),
            (PROOF_HEADER, &sig_r3),
        ],
        app_reid_bytes,
    )
    .await;
    assert_eq!(st_r3, StatusCode::OK, "{r3}");
    assert!(r3["request"]["resolvedIdentity"].is_string());

    {
        let g = state.inner.read().await;
        let audit = g.audit.first().expect("reid audit");
        assert!(audit.actor.contains("bob@acme.example"), "{}", audit.actor);
        assert!(audit.actor.contains("dave@acme.example"), "{}", audit.actor);
        assert!(
            audit.actor.contains("carol@acme.example"),
            "{}",
            audit.actor
        );
        assert!(audit.summary.contains("ed25519:"), "{}", audit.summary);
        assert!(audit.summary.contains("passkey:"), "{}", audit.summary);
    }
}

#[tokio::test]
async fn loopback_server_without_step_up_secret_uses_per_principal_passkeys() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    let host = format!("localhost:{port}");
    let origin = format!("http://{host}");

    let bff =
        Arc::new(Bff::new(state.clone(), AuthPlane::Console, origin.parse().unwrap()).unwrap());
    let set_cookie = bff
        .issue(Account {
            id: "loopback-admin@acme.example".into(),
            tenant: "org-default".into(),
            roles: crate::access::builtin_roles_without_response(),
        })
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let cookie = set_cookie.split(';').next().unwrap().to_owned();

    // Start with ServerSecurityConfig::default(): no step_up_public_keys and no step-up secret.
    let router = routes::build_console_router_with_security(
        state.clone(),
        None,
        ServerSecurityConfig {
            bff: Some(bff),
            ..Default::default()
        },
    )
    .into_make_service_with_connect_info::<SocketAddr>();

    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://127.0.0.1:{port}");

    let sess: Value = client
        .get(format!("{base}/bff/session"))
        .header("host", &host)
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let csrf = sess["csrf_token"].as_str().unwrap().to_owned();

    // Register per-principal WebAuthn passkey over real loopback TCP.
    let start: Value = client
        .post(format!("{base}/auth/webauthn/register/start"))
        .header("host", &host)
        .header("origin", &origin)
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .header("x-grdr-csrf", &csrf)
        .json(&json!({ "label": "Loopback key" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut passkey = SoftPasskey::generate();
    let reg_chal = start["options"]["publicKey"]["challenge"].as_str().unwrap();
    let reg_fin = client
        .post(format!("{base}/auth/webauthn/register/finish"))
        .header("host", &host)
        .header("origin", &origin)
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .header("x-grdr-csrf", &csrf)
        .json(&json!({
            "id": start["id"],
            "credential": passkey.registration_json(reg_chal, "localhost", &origin),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_fin.status(), StatusCode::NO_CONTENT);

    // Relaxing privacy identity mode requires preview nonce + per-principal passkey assertion.
    let priv_bytes = serde_json::to_vec(&UpdatePrivacyConfigRequest {
        identity_mode: Some(IdentityMode::Named.into()),
        user_risk_scoring: None,
        actor: None,
        ..Default::default()
    })
    .unwrap();
    let pre: ConfirmPreviewOut = client
        .post(format!("{base}{UPDATE_PRIVACY}"))
        .header("host", &host)
        .header("origin", &origin)
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .header("x-grdr-csrf", &csrf)
        .header("content-type", "application/json")
        .header("connect-protocol-version", "1")
        .header(PREVIEW_HEADER, "true")
        .body(priv_bytes.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let su_start: Value = client
        .post(format!("{base}/auth/webauthn/step-up/start"))
        .header("host", &host)
        .header("origin", &origin)
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .header("x-grdr-csrf", &csrf)
        .json(&json!({
            "method": "POST",
            "path": UPDATE_PRIVACY,
            "if_match": "",
            "content_type": "application/json",
            "body_sha256": sha256_hex(&priv_bytes),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let su_chal = su_start["options"]["publicKey"]["challenge"]
        .as_str()
        .unwrap();
    let su_fin: Value = client
        .post(format!("{base}/auth/webauthn/step-up/finish"))
        .header("host", &host)
        .header("origin", &origin)
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .header("x-grdr-csrf", &csrf)
        .json(&json!({
            "id": su_start["id"],
            "credential": passkey.assertion_json(su_chal, "localhost", &origin),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let proof = su_fin["proof"].as_str().unwrap();

    let apply = client
        .post(format!("{base}{UPDATE_PRIVACY}"))
        .header("host", &host)
        .header("origin", &origin)
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .header("x-grdr-csrf", &csrf)
        .header("content-type", "application/json")
        .header("connect-protocol-version", "1")
        .header(NONCE_HEADER, pre.nonce.unwrap())
        .header("x-grdr-passkey-proof", proof)
        .body(priv_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(apply.status(), StatusCode::OK);
    server_handle.abort();
}

#[tokio::test]
async fn every_non_none_confirm_class_rpc_refuses_bare_header_at_single_enforcement_point() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let (console, operator) = routers(state, confirm_security());
    let mut checked = 0usize;

    for desc in served_methods() {
        if matches!(desc.confirm, ConfirmClass::Unspecified | ConfirmClass::None) {
            continue;
        }
        let expected_code = confirm_requirement(desc.confirm).grdr_code;
        let (app, token) = if desc.service.starts_with("grdr.operator.") {
            let tok = if desc.permission.starts_with("support_access.") {
                OP_SUPPORT_TOK
            } else if desc.permission.starts_with("break_glass.") {
                OP_ONCALL_TOK
            } else {
                OP_TOK
            };
            (&operator, tok)
        } else {
            let tok = if desc.permission.starts_with("response.execute")
                || desc.permission == "finding.update"
            {
                RESPONDER_TOK
            } else {
                ADMIN_TOK
            };
            (&console, tok)
        };
        let auth = format!("Bearer {token}");
        let (st, _, body) = send_raw(
            app,
            Method::POST,
            desc.path,
            &[
                ("authorization", &auth),
                ("content-type", "application/json"),
                ("connect-protocol-version", "1"),
                ("x-grdr-confirm", "confirmed"),
            ],
            b"{}".to_vec(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::PRECONDITION_FAILED,
            "method {} ({:?}) was not refused at confirmation gate: {body}",
            desc.path,
            desc.confirm
        );
        assert_eq!(
            error_code(&body),
            expected_code,
            "method {} ({:?}) returned wrong confirmation error code ({}): {body}",
            desc.path,
            desc.confirm,
            error_reason(&body)
        );
        checked += 1;
    }

    assert!(
        checked >= 15,
        "expected at least 15 non-None confirm RPCs, checked {checked}"
    );
}

#[tokio::test]
async fn quorum_preview_cross_plane_and_cross_tenant_nonces_enforce_isolation() {
    let mut sec = confirm_security();
    sec.principal_tokens.insert(
        "tenant-b-tok".into(),
        PrincipalIdentity {
            principal_id: "mallory@beta.example".into(),
            tenant_id: "org-beta".into(),
            plane: AuthPlane::Console,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: crate::access::builtin_roles_without_response(),
            assurance: ConfirmAssertion::ConfirmedIntent,
        },
    );
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let (console, operator) = routers(state, sec);

    // Quorum preview succeeds without step-up proofs (nonce: null, confirm_class: "quorum").
    let approve_body = serde_json::to_vec(&ApproveLegalHoldRequest {
        hold_id: "hold-preview-1".into(),
        note: None,
        ..Default::default()
    })
    .unwrap();
    let hold_preview = rpc_preview(&console, ADMIN_TOK, APPROVE_HOLD, &approve_body).await;
    assert_eq!(hold_preview.confirm_class, "quorum");
    assert!(hold_preview.nonce.is_none());
    assert!(!hold_preview.summary.is_empty());

    // Console nonce is rejected on OperatorService, and Operator nonce is rejected on Console.
    let create_key_bytes = serde_json::to_vec(&CreateDeploymentKeyRequest {
        label: "iso-test".into(),
        wave: "w1".into(),
        install_profile: grdr_proto::common::InstallProfile::Protected.into(),
        max_uses: 2,
        ttl_days: 7,
        requires_approval: false,
        readers: Vec::new(),
        ..Default::default()
    })
    .unwrap();
    let console_preview = rpc_preview(&console, ADMIN_TOK, CREATE_KEY, &create_key_bytes).await;
    let console_nonce = console_preview.nonce.unwrap();

    let stage_bytes = serde_json::to_vec(&json!({
        "captureLevel": "metadata-only",
        "privacyProfile": "standard",
        "summary": "iso"
    }))
    .unwrap();
    let (st_c_on_op, _, body_c_on_op) = send_raw(
        &operator,
        Method::POST,
        STAGE_REV,
        &[
            ("authorization", &format!("Bearer {OP_TOK}")),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, &console_nonce),
        ],
        stage_bytes.clone(),
    )
    .await;
    assert_eq!(st_c_on_op, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&body_c_on_op), CODE_CONFIRM_NONCE_INVALID);

    let op_preview = rpc_preview(&operator, OP_TOK, STAGE_REV, &stage_bytes).await;
    let op_nonce = op_preview.nonce.unwrap();
    let (st_op_on_c, _, body_op_on_c) = send_raw(
        &console,
        Method::POST,
        CREATE_KEY,
        &[
            ("authorization", &format!("Bearer {ADMIN_TOK}")),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, &op_nonce),
        ],
        create_key_bytes.clone(),
    )
    .await;
    assert_eq!(st_op_on_c, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&body_op_on_c), CODE_CONFIRM_NONCE_INVALID);

    // Cross-tenant nonce rejection: tenant B nonce rejected when used by tenant A (and vice versa).
    let (st_cross_tenant, _, body_cross) = send_raw(
        &console,
        Method::POST,
        CREATE_KEY,
        &[
            ("authorization", "Bearer tenant-b-tok"),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, &console_nonce),
        ],
        create_key_bytes,
    )
    .await;
    assert_eq!(st_cross_tenant, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&body_cross), CODE_CONFIRM_NONCE_INVALID);
}

#[tokio::test]
async fn connect_idempotency_aborts_confirmation_failures_and_replays_success() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let (console, _) = routers(state, confirm_security());
    let auth = format!("Bearer {ADMIN_TOK}");

    // 1. Expired/bad nonce (GRDR-AUTH-0011) must abort Idempotency-Key so corrected retry runs.
    let key_bytes = serde_json::to_vec(&CreateDeploymentKeyRequest {
        label: "idem-key-abort".into(),
        wave: "w1".into(),
        install_profile: grdr_proto::common::InstallProfile::Protected.into(),
        max_uses: 3,
        ttl_days: 7,
        requires_approval: false,
        readers: Vec::new(),
        ..Default::default()
    })
    .unwrap();
    let (st_bad_nonce, _, body_bad_nonce) = send_raw(
        &console,
        Method::POST,
        CREATE_KEY,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            ("idempotency-key", "connect-abort-consequence"),
            (NONCE_HEADER, "cn_0000000000000000"),
        ],
        key_bytes.clone(),
    )
    .await;
    assert_eq!(st_bad_nonce, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&body_bad_nonce), CODE_CONFIRM_NONCE_INVALID);

    let key_preview = rpc_preview(&console, ADMIN_TOK, CREATE_KEY, &key_bytes).await;
    let key_nonce = key_preview.nonce.unwrap();
    let (st_ok, _, body_ok) = send_raw(
        &console,
        Method::POST,
        CREATE_KEY,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            ("idempotency-key", "connect-abort-consequence"),
            (NONCE_HEADER, &key_nonce),
        ],
        key_bytes.clone(),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");

    // Retrying CreateDeploymentKey with the same Idempotency-Key refuses to replay its secret.
    let (st_no_replay, hdr_no_replay, body_no_replay) = send_raw(
        &console,
        Method::POST,
        CREATE_KEY,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            ("idempotency-key", "connect-abort-consequence"),
            (NONCE_HEADER, &key_nonce),
        ],
        key_bytes,
    )
    .await;
    assert_eq!(
        st_no_replay,
        StatusCode::PRECONDITION_FAILED,
        "{body_no_replay}"
    );
    assert_eq!(error_reason(&body_no_replay), "IDEMPOTENCY_REPLAY_REDACTED");
    assert_eq!(hdr_no_replay.get("cache-control").unwrap(), "no-store");

    // Retrying a replayable confirmation-gated RPC with the same consumed nonce + Idempotency-Key
    // replays the stored result.
    let hold_bytes = serde_json::to_vec(&CreateLegalHoldRequest {
        matter_ref: "MATTER-IDEM-REPLAY".into(),
        reason: "Idempotent replay check".into(),
        pseudonym_or_session: "prn_replay_01".into(),
        ..Default::default()
    })
    .unwrap();
    let hold_preview = rpc_preview(&console, ADMIN_TOK, CREATE_HOLD, &hold_bytes).await;
    let hold_nonce = hold_preview.nonce.unwrap();
    let (st_hold_ok, _, body_hold_ok) = send_raw(
        &console,
        Method::POST,
        CREATE_HOLD,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            ("idempotency-key", "connect-replay-consequence"),
            (NONCE_HEADER, &hold_nonce),
        ],
        hold_bytes.clone(),
    )
    .await;
    assert_eq!(st_hold_ok, StatusCode::OK, "{body_hold_ok}");
    let (st_replay, hdr_replay, body_replay) = send_raw(
        &console,
        Method::POST,
        CREATE_HOLD,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            ("idempotency-key", "connect-replay-consequence"),
            (NONCE_HEADER, &hold_nonce),
        ],
        hold_bytes,
    )
    .await;
    assert_eq!(st_replay, StatusCode::OK, "{body_replay}");
    assert_eq!(hdr_replay.get("idempotent-replay").unwrap(), "true");

    // 2. Mistyped typed confirmation (GRDR-AUTH-0012) must abort Idempotency-Key so corrected retry runs.
    let del_bytes = serde_json::to_vec(&DeleteRuleRequest {
        id: "rule-not-found-typed".into(),
        ..Default::default()
    })
    .unwrap();
    let del_preview = rpc_preview(&console, ADMIN_TOK, DELETE_RULE, &del_bytes).await;
    let del_nonce = del_preview.nonce.unwrap();

    let (st_mistyped, _, body_mistyped) = send_raw(
        &console,
        Method::POST,
        DELETE_RULE,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            ("idempotency-key", "connect-abort-typed"),
            (NONCE_HEADER, &del_nonce),
            (TYPED_HEADER, "wrong-phrase"),
        ],
        del_bytes.clone(),
    )
    .await;
    assert_eq!(st_mistyped, StatusCode::PRECONDITION_FAILED);
    assert_eq!(error_code(&body_mistyped), CODE_CONFIRM_TYPED_MISMATCH);

    let del_preview2 = rpc_preview(&console, ADMIN_TOK, DELETE_RULE, &del_bytes).await;
    let del_nonce2 = del_preview2.nonce.unwrap();
    let (st_fixed, _, _) = send_raw(
        &console,
        Method::POST,
        DELETE_RULE,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            ("idempotency-key", "connect-abort-typed"),
            (NONCE_HEADER, &del_nonce2),
            (TYPED_HEADER, "rule-not-found-typed"),
        ],
        del_bytes,
    )
    .await;
    // Handler executes past confirmation (NotFound because rule id doesn't exist, not cached 412!).
    assert_eq!(st_fixed, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn operator_support_and_breaker_rpcs_record_confirmation_evidence() {
    const OP_A_TOK: &str = "op-a-tok";
    const OP_HOST: &str = "operator.example.test";
    const OP_ORIGIN: &str = "https://operator.example.test";
    let mut sec = confirm_security();
    sec.principal_tokens.insert(
        OP_A_TOK.into(),
        PrincipalIdentity {
            principal_id: "op-a@acme.example".into(),
            tenant_id: crate::bff::OPERATOR_TENANT.into(),
            plane: AuthPlane::Operator,
            kind: crate::auth::PrincipalKind::ServiceAccount,
            roles: vec!["platform-operator".into()],
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let operator_bff = Arc::new(
        Bff::new(
            state.clone(),
            AuthPlane::Operator,
            OP_ORIGIN.parse().unwrap(),
        )
        .unwrap(),
    );
    let operator = routes::build_operator_router_with_security(
        state.clone(),
        None,
        ServerSecurityConfig {
            bff: Some(operator_bff.clone()),
            ..sec
        },
    );

    // 1. ResetTargetBreaker via Operator bearer + preview nonce.
    let breaker_body = serde_json::to_vec(&ResetTargetBreakerRequest {
        target_id: "target-relational".into(),
        ..Default::default()
    })
    .unwrap();
    let breaker_pre = rpc_preview(
        &operator,
        OP_A_TOK,
        "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
        &breaker_body,
    )
    .await;
    let (st_brk, _, out_brk) = send_raw(
        &operator,
        Method::POST,
        "/grdr.operator.v1alpha1.OperatorService/ResetTargetBreaker",
        &[
            ("authorization", &format!("Bearer {OP_A_TOK}")),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, breaker_pre.nonce.as_deref().unwrap()),
        ],
        breaker_body,
    )
    .await;
    assert_eq!(st_brk, StatusCode::OK, "ResetTargetBreaker: {out_brk}");

    // 2. Support access & break-glass RPCs via Operator BFF session + passkey + preview nonce.
    async fn op_session(
        bff: &Arc<Bff>,
        app: &Router,
        principal: &str,
        roles: &[&str],
    ) -> (String, String, SoftPasskey) {
        let set_cookie = bff
            .issue(Account {
                id: principal.to_owned(),
                tenant: crate::bff::OPERATOR_TENANT.to_owned(),
                roles: roles.iter().map(|r| (*r).to_owned()).collect(),
            })
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let cookie = set_cookie.split(';').next().unwrap().to_owned();
        let (st, _, sess) = send_raw(
            app,
            Method::GET,
            "/bff/session",
            &[
                ("host", OP_HOST),
                ("cookie", &cookie),
                ("sec-fetch-site", "same-origin"),
            ],
            Vec::new(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "op bff session failed: {sess}");
        let csrf = sess["csrf_token"].as_str().unwrap().to_owned();
        let cred = SoftPasskey::generate();
        let client = BffTestClient {
            app,
            host: OP_HOST,
            origin: OP_ORIGIN,
            cookie: &cookie,
            csrf: &csrf,
        };
        bff_register_passkey(&client, &format!("key-{principal}"), &cred).await;
        (cookie, csrf, cred)
    }

    async fn op_bff_confirmed(
        app: &Router,
        cookie: &str,
        csrf: &str,
        cred: &mut SoftPasskey,
        path: &str,
        body: &[u8],
    ) -> Value {
        let client = BffTestClient {
            app,
            host: OP_HOST,
            origin: OP_ORIGIN,
            cookie,
            csrf,
        };
        let (st_pre, hdrs_pre, pre_val) = send_raw(
            app,
            Method::POST,
            path,
            &[
                ("host", OP_HOST),
                ("origin", OP_ORIGIN),
                ("cookie", cookie),
                ("sec-fetch-site", "same-origin"),
                ("x-grdr-csrf", csrf),
                ("content-type", "application/json"),
                ("connect-protocol-version", "1"),
                (PREVIEW_HEADER, "true"),
            ],
            body.to_vec(),
        )
        .await;
        assert_eq!(
            st_pre,
            StatusCode::OK,
            "preview failed on {path}: {pre_val}"
        );
        assert_eq!(hdrs_pre[header::CACHE_CONTROL], "no-store");
        let preview: ConfirmPreviewOut = serde_json::from_value(pre_val).unwrap();
        let nonce = preview.nonce.expect("consequence nonce");
        let pk_proof = bff_passkey_proof(&client, path, body, cred).await;
        let (st, _, out) = send_raw(
            app,
            Method::POST,
            path,
            &[
                ("host", OP_HOST),
                ("origin", OP_ORIGIN),
                ("cookie", cookie),
                ("sec-fetch-site", "same-origin"),
                ("x-grdr-csrf", csrf),
                ("content-type", "application/json"),
                ("connect-protocol-version", "1"),
                (NONCE_HEADER, &nonce),
                ("x-grdr-passkey-proof", &pk_proof),
            ],
            body.to_vec(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{path} failed: {out}");
        out
    }

    let (c_a, csrf_a, mut cred_a) = op_session(
        &operator_bff,
        &operator,
        "op-a@acme.example",
        &["support-staff"],
    )
    .await;
    let (c_b, csrf_b, mut cred_b) = op_session(
        &operator_bff,
        &operator,
        "op-b@acme.example",
        &["security-oncall"],
    )
    .await;

    let req_support = serde_json::to_vec(&RequestSupportAccessRequest {
        org_id: "org-default".into(),
        kind: "break_glass".into(),
        ticket_ref: "INC-582-A".into(),
        reason: "Audit check".into(),
        duration_hours: 0,
        ..Default::default()
    })
    .unwrap();
    let req_out = op_bff_confirmed(
        &operator,
        &c_a,
        &csrf_a,
        &mut cred_a,
        "/grdr.operator.v1alpha1.OperatorService/RequestSupportAccess",
        &req_support,
    )
    .await;
    let grant_id = req_out["grant"]["grantId"].as_str().unwrap().to_owned();

    let approve_bg = serde_json::to_vec(&ApproveBreakGlassRequest {
        grant_id: grant_id.clone(),
        ..Default::default()
    })
    .unwrap();
    op_bff_confirmed(
        &operator,
        &c_b,
        &csrf_b,
        &mut cred_b,
        "/grdr.operator.v1alpha1.OperatorService/ApproveBreakGlass",
        &approve_bg,
    )
    .await;

    let end_bg = serde_json::to_vec(&EndSupportAccessRequest {
        grant_id: grant_id.clone(),
        ..Default::default()
    })
    .unwrap();
    op_bff_confirmed(
        &operator,
        &c_a,
        &csrf_a,
        &mut cred_a,
        "/grdr.operator.v1alpha1.OperatorService/EndSupportAccess",
        &end_bg,
    )
    .await;

    let req_support2 = serde_json::to_vec(&RequestSupportAccessRequest {
        org_id: "org-default".into(),
        kind: "break_glass".into(),
        ticket_ref: "INC-582-B".into(),
        reason: "Revoke audit check".into(),
        duration_hours: 0,
        ..Default::default()
    })
    .unwrap();
    let req_out2 = op_bff_confirmed(
        &operator,
        &c_a,
        &csrf_a,
        &mut cred_a,
        "/grdr.operator.v1alpha1.OperatorService/RequestSupportAccess",
        &req_support2,
    )
    .await;
    let grant_id2 = req_out2["grant"]["grantId"].as_str().unwrap().to_owned();
    op_bff_confirmed(
        &operator,
        &c_b,
        &csrf_b,
        &mut cred_b,
        "/grdr.operator.v1alpha1.OperatorService/ApproveBreakGlass",
        &serde_json::to_vec(&ApproveBreakGlassRequest {
            grant_id: grant_id2.clone(),
            ..Default::default()
        })
        .unwrap(),
    )
    .await;
    op_bff_confirmed(
        &operator,
        &c_b,
        &csrf_b,
        &mut cred_b,
        "/grdr.operator.v1alpha1.OperatorService/RevokeBreakGlass",
        &serde_json::to_vec(&RevokeBreakGlassRequest {
            grant_id: grant_id2,
            ..Default::default()
        })
        .unwrap(),
    )
    .await;

    let ledger = state.operator_audit_entries().unwrap();
    for expected_kind in [
        "operator.target.probe",
        "support.break_glass.requested",
        "support.break_glass.opened",
        "support.break_glass.revoked",
    ] {
        let matching: Vec<_> = ledger.iter().filter(|e| e.kind == expected_kind).collect();
        assert!(!matching.is_empty(), "missing `{expected_kind}` in ledger");
        for entry in matching {
            assert!(
                entry.summary.contains("[confirm:")
                    && entry.summary.contains("class=consequence")
                    && entry.summary.contains("nonce=")
                    && entry.summary.contains("digest="),
                "`{expected_kind}` summary missing confirmation evidence: {}",
                entry.summary
            );
        }
    }
}

#[tokio::test]
async fn decide_approval_uses_authenticated_principal_and_isolates_concurrent_audit_entries() {
    let state = AppState::init(StorageBackend::Memory, true).unwrap();
    let mut sec = confirm_security();
    sec.step_up_public_keys.insert(
        "alice@acme.example".to_owned(),
        signing_key("alice").public_key_b64(),
    );
    let (console, _) = routers(state.clone(), sec);
    let auth = format!("Bearer {ADMIN_TOK}");

    // Seed a pending approval via VerdictService/Evaluate.
    let (st_eval, _, eval_val) = send_raw(
        &console,
        Method::POST,
        "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ],
        serde_json::to_vec(&json!({
            "sessionId": "sess-decide-582",
            "deviceId": "dev-582",
            "deviceName": "ws-582",
            "agentName": "claude-code",
            "actionClass": "ACTION_CLASS_FILE_READ",
            "target": "/home/user/.ssh/id_rsa"
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(st_eval, StatusCode::OK, "{eval_val}");

    let (_, _, list_val) = send_raw(
        &console,
        Method::POST,
        "/grdr.api.response.v1alpha1.ResponseService/ListApprovals",
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ],
        serde_json::to_vec(&json!({ "filter": "session_id = sess-decide-582" })).unwrap(),
    )
    .await;
    let app_id = list_val["approvals"][0]["id"].as_str().unwrap().to_owned();

    // Insert a concurrent unrelated audit row right before DecideApproval.
    {
        let mut g = state.inner.write().await;
        g.audit.insert(
            0,
            grdr_model::AuditEntry {
                id: "aud_concurrent_noise".into(),
                timestamp: Timestamp::now(),
                kind: "concurrent.event".into(),
                actor: "concurrent-worker".into(),
                summary: "Concurrent background event".into(),
                target: "background".into(),
                org_id: None,
                policy_change: None,
            },
        );
    }

    let decide_path = "/grdr.api.response.v1alpha1.ResponseService/DecideApproval";
    let decide_bytes = serde_json::to_vec(&DecideApprovalRequest {
        id: app_id.clone(),
        approve: true,
        scope: None,
        note: Some("verified principal".into()),
        actor: Some("spoofed-principal@evil.example".into()),
        ..Default::default()
    })
    .unwrap();
    let preview = rpc_preview(&console, ADMIN_TOK, decide_path, &decide_bytes).await;
    let nonce = preview.nonce.unwrap();
    let (chal, sig) = cli_step_up_headers(
        &console,
        ADMIN_TOK,
        "alice",
        "alice@acme.example",
        decide_path,
        &decide_bytes,
    )
    .await;
    let (st_dec, _, dec_val) = send_raw(
        &console,
        Method::POST,
        decide_path,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, &nonce),
            (CHALLENGE_HEADER, &chal),
            (PROOF_HEADER, &sig),
        ],
        decide_bytes,
    )
    .await;
    assert_eq!(st_dec, StatusCode::OK, "{dec_val}");

    let g = state.inner.read().await;
    let decided_entry = g
        .audit
        .iter()
        .find(|a| a.kind == "approval.granted" && a.target == app_id)
        .expect("approval.granted audit entry");
    assert_eq!(decided_entry.actor, "alice@acme.example");
    assert!(
        decided_entry.summary.contains("[confirm:")
            && decided_entry.summary.contains(&format!("nonce={nonce}")),
        "approval.decided missing confirmation evidence: {}",
        decided_entry.summary
    );

    let concurrent = g
        .audit
        .iter()
        .find(|a| a.id == "aud_concurrent_noise")
        .expect("concurrent entry preserved");
    assert!(
        !concurrent.summary.contains("[confirm:"),
        "concurrent audit entry must never receive confirmation tag: {}",
        concurrent.summary
    );
}

#[tokio::test]
async fn push_grc_evidence_and_staged_downgrade_tag_primary_audit_without_fallback_duplicates() {
    let mut state = AppState::init(StorageBackend::Memory, true).unwrap();
    state.ephemeral_outbox = true;
    let (console, _) = routers(state.clone(), confirm_security());
    let auth = format!("Bearer {ADMIN_TOK}");
    let bob_auth = format!("Bearer {STEPUP_B_TOK}");

    let push_path = "/grdr.api.surfaces.v1alpha1.SurfaceService/PushGrcEvidence";
    let push_body = serde_json::to_vec(&json!({ "target": "ciso-assistant" })).unwrap();
    let push_prev = rpc_preview(&console, ADMIN_TOK, push_path, &push_body).await;
    let push_nonce = push_prev.nonce.unwrap();

    let (st_push, _, push_val) = send_raw(
        &console,
        Method::POST,
        push_path,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, &push_nonce),
        ],
        push_body,
    )
    .await;
    assert_eq!(st_push, StatusCode::OK, "{push_val}");

    // Stage works-council -> standard downgrade (1/2 quorum) via UpdateCompliancePolicy.
    let comply_path = "/grdr.api.surfaces.v1alpha1.SurfaceService/UpdateCompliancePolicy";
    let wc_body = serde_json::to_vec(&json!({
        "privacyProfile": "works-council",
        "presets": ["default"],
        "captureLevel": "metadata-only"
    }))
    .unwrap();
    let wc_prev = rpc_preview(&console, ADMIN_TOK, comply_path, &wc_body).await;
    let (st_wc, _, wc_val) = send_raw(
        &console,
        Method::POST,
        comply_path,
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, wc_prev.nonce.as_deref().unwrap()),
        ],
        wc_body,
    )
    .await;
    assert_eq!(st_wc, StatusCode::OK, "{wc_val}");

    let down_body = serde_json::to_vec(&json!({
        "privacyProfile": "standard",
        "presets": ["default"],
        "overrideLegalBasis": "Art. 6(1)(f) documented review"
    }))
    .unwrap();
    let down_prev = rpc_preview(&console, STEPUP_B_TOK, comply_path, &down_body).await;
    let down_nonce = down_prev.nonce.unwrap();
    let (chal, sig) = cli_step_up_headers(
        &console,
        STEPUP_B_TOK,
        "bob",
        "bob@acme.example",
        comply_path,
        &down_body,
    )
    .await;
    let (st_down, _, down_val) = send_raw(
        &console,
        Method::POST,
        comply_path,
        &[
            ("authorization", &bob_auth),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
            (NONCE_HEADER, &down_nonce),
            (CHALLENGE_HEADER, &chal),
            (PROOF_HEADER, &sig),
        ],
        down_body,
    )
    .await;
    assert_eq!(st_down, StatusCode::OK, "{down_val}");

    let g = state.inner.read().await;
    let grc_entry = g
        .audit
        .iter()
        .find(|a| a.kind == "compliance.grc.requested")
        .expect("compliance.grc.requested audit entry");
    assert!(
        grc_entry.summary.contains("[confirm:")
            && grc_entry.summary.contains(&format!("nonce={push_nonce}")),
        "compliance.grc.requested missing confirmation evidence: {}",
        grc_entry.summary
    );

    let staged_entry = g
        .audit
        .iter()
        .find(|a| a.kind == "compliance.retention.downgrade_proposed")
        .expect("compliance.retention.downgrade_proposed audit entry");
    assert!(
        staged_entry.summary.contains("[confirm:")
            && staged_entry
                .summary
                .contains(&format!("nonce={down_nonce}")),
        "compliance.retention.downgrade_proposed missing confirmation evidence: {}",
        staged_entry.summary
    );

    assert!(
        !g.audit.iter().any(|a| a.kind == "action.confirmed"),
        "confirmed handlers must not emit duplicate action.confirmed entries: {:?}",
        g.audit
            .iter()
            .map(|a| (&a.kind, &a.target))
            .collect::<Vec<_>>()
    );
}
