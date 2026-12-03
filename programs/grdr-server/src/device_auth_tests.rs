// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use grdr_crypto::{SigningKeypair, sha256_digest};
use grdr_model::{CreateDeploymentKeyRequest, CreateDeploymentKeyResponse, SigningKeypairExt as _};
use grdr_uplink::auth::{EphemeralTransportSigner, RequestKind, Rfc9421RequestHeaders};
use grdr_wire::device_request::{
    CHECKIN_PATH, ENROL_DEVICE_PATH, ENROL_TOKEN_HEADER, TransportKeyCertificate, device_id_for_key,
};
use grdr_wire::fleet_response::{HEADER_CONTENT_DIGEST, HEADER_SIGNATURE, HEADER_SIGNATURE_INPUT};
use jiff::Timestamp;
use serde::Serialize;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::store::AppState;

pub(crate) const HOST: &str = "fleet.example.test";

pub(crate) struct TestEndpoint {
    pub(crate) key: SigningKeypair,
    pub(crate) id: String,
    pub(crate) signer: EphemeralTransportSigner,
}

impl TestEndpoint {
    pub(crate) fn named(state: &AppState, name: &str) -> Self {
        Self::with_key(state, test_key(name), test_device_id(name))
    }

    fn with_key(state: &AppState, key: SigningKeypair, id: String) -> Self {
        let transport = SigningKeypair::generate().unwrap();
        let cert = TransportKeyCertificate::issue(
            &key,
            &id,
            state.fleet_replies.deployment_id(),
            &transport,
            Timestamp::now().as_second(),
            300,
        )
        .unwrap();
        let signer = EphemeralTransportSigner::new(transport, cert).unwrap();
        Self { key, id, signer }
    }

    pub(crate) fn headers(&self, path: &str, body: &[u8]) -> Rfc9421RequestHeaders {
        self.signer
            .sign_request(
                "POST",
                &format!("https://{HOST}{path}"),
                body,
                RequestKind::CheckIn,
                Timestamp::now().as_second(),
                Some(&grdr_wire::generate_nonce().unwrap()),
            )
            .unwrap()
    }

    pub(crate) fn report(&self, hostname: &str) -> Value {
        json!({
            "deviceId": self.id,
            "hostname": hostname,
            "devicePublicKey": self.key.public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED),
        })
    }

    pub(crate) fn request(
        &self,
        path: &str,
        body: &impl Serialize,
        token: Option<&str>,
    ) -> Request<Body> {
        let body = serde_json::to_vec(body).unwrap();
        let proof = if let (ENROL_DEVICE_PATH, Some(token)) = (path, token) {
            self.signer
                .sign_enrolment(
                    &format!("https://{HOST}{path}"),
                    &body,
                    Timestamp::now().as_second(),
                    &grdr_wire::generate_nonce().unwrap(),
                    token,
                )
                .unwrap()
        } else {
            self.headers(path, &body)
        };
        request_with_proof(path, body, &proof, token)
    }

    pub(crate) async fn enrol(&self, app: &Router, state: &AppState, hostname: &str) {
        let key = deployment_key(state, 1).await;
        let req = self.request(
            ENROL_DEVICE_PATH,
            &self.report(hostname),
            Some(&key.plaintext_token),
        );
        let (status, body) = post(app, req).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

pub(crate) fn test_key(name: &str) -> SigningKeypair {
    SigningKeypair::from_seed(sha256_digest(name.as_bytes()))
}

pub(crate) fn test_device_id(name: &str) -> String {
    device_id_for_key(&test_key(name).public_key_b64())
}

pub(crate) fn request_with_proof(
    path: &str,
    body: Vec<u8>,
    proof: &Rfc9421RequestHeaders,
    token: Option<&str>,
) -> Request<Body> {
    let mut request = Request::post(path)
        .header("host", HOST)
        .header("content-type", "application/json")
        .header(HEADER_CONTENT_DIGEST, &proof.content_digest)
        .header(HEADER_SIGNATURE_INPUT, &proof.signature_input)
        .header(HEADER_SIGNATURE, &proof.signature)
        .header("grdr-device", &proof.grdr_device)
        .header("grdr-cert", &proof.grdr_cert_b64);
    if let Some(token) = token {
        request = request.header(ENROL_TOKEN_HEADER, token);
    }
    request.body(Body::from(body)).unwrap()
}

pub(crate) async fn deployment_key(state: &AppState, max_uses: u32) -> CreateDeploymentKeyResponse {
    state
        .create_deployment_key(CreateDeploymentKeyRequest {
            label: "Fleet".into(),
            wave: String::new(),
            install_profile: "user".into(),
            max_uses,
            ttl_days: 1,
        })
        .await
        .unwrap()
}

pub(crate) async fn post(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

const REVOKE_KEY: &str = "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDeploymentKey";
const REVOKE_DEVICE: &str = "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDevice";
const REENROL_DEVICE: &str = "/grdr.api.inventory.v1alpha1.InventoryService/AllowDeviceReenrolment";

async fn console(app: &Router, path: &str, token: &str, body: &Value) -> StatusCode {
    post(
        app,
        Request::post(path)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header("x-grdr-confirm", "confirmed")
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await
    .0
}

#[tokio::test]
async fn checkin_and_enrollment_require_distinct_credentials_and_bind_identity() {
    let state = AppState::init(crate::store::StorageBackend::Memory, false).unwrap();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    let b = TestEndpoint::named(&state, "b");
    a.enrol(&app, &state, "original").await;
    let key = deployment_key(&state, 1).await;
    let mut report = b.report("noncanonical");
    report["devicePublicKey"]["public_key_b64"] = json!(format!("{} ", b.key.public_key_b64()));
    assert_eq!(
        post(
            &app,
            b.request(ENROL_DEVICE_PATH, &report, Some(&key.plaintext_token))
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    let unsigned = Request::post(CHECKIN_PATH)
        .header("content-type", "application/json")
        .body(Body::from(a.report("unsigned").to_string()))
        .unwrap();
    assert_eq!(post(&app, unsigned).await.0, StatusCode::UNAUTHORIZED);

    let proof = a.request(
        CHECKIN_PATH,
        &a.report("reported"),
        Some(&key.plaintext_token),
    );
    assert_eq!(post(&app, proof).await.0, StatusCode::UNAUTHORIZED);
    let mut report = b.report("different");
    report["deviceId"] = json!(a.id);
    assert_eq!(
        post(&app, b.request(CHECKIN_PATH, &report, None)).await.0,
        StatusCode::FORBIDDEN
    );
    let mut report = a.report("different");
    report["devicePublicKey"] = b.report("b")["devicePublicKey"].clone();
    assert_eq!(
        post(&app, a.request(CHECKIN_PATH, &report, None)).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(
            &app,
            a.request(
                ENROL_DEVICE_PATH,
                &a.report("different"),
                Some(&key.plaintext_token)
            )
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    let report = a.report("accepted");
    let bytes = serde_json::to_vec(&report).unwrap();
    let sig = a.headers(CHECKIN_PATH, &bytes);
    let request = || request_with_proof(CHECKIN_PATH, bytes.clone(), &sig, None);
    assert_eq!(post(&app, request()).await.0, StatusCode::OK);
    assert_eq!(post(&app, request()).await.0, StatusCode::UNAUTHORIZED);
    let guard = state.inner.read().await;
    assert_eq!(guard.devices.len(), 1);
    assert_eq!(guard.devices[0].hostname, "accepted");
    assert_eq!(
        guard.devices[0].public_key.as_ref().unwrap().key_id,
        a.key.key_id()
    );
    assert!(
        guard
            .audit
            .iter()
            .any(|entry| entry.kind == "device.checkin_denied"
                && entry.summary == crate::store::device_credentials::CODE_DEVICE_PROOF)
    );
    assert!(
        guard
            .audit
            .iter()
            .any(|entry| entry.kind == "device.enrol_denied")
    );
}

#[tokio::test]
async fn transport_credential_is_bound_to_its_deployment() {
    let first = AppState::init(crate::store::StorageBackend::Memory, false).unwrap();
    let second = AppState::init(crate::store::StorageBackend::Memory, false).unwrap();
    let first_app = crate::routes::build_router(first.clone(), None);
    let second_app = crate::routes::build_router(second.clone(), None);
    let first_endpoint = TestEndpoint::named(&first, "endpoint");
    let second_endpoint = TestEndpoint::named(&second, "endpoint");
    first_endpoint.enrol(&first_app, &first, "first").await;
    second_endpoint.enrol(&second_app, &second, "second").await;

    let report = first_endpoint.report("updated first");
    let (status, error) = post(
        &second_app,
        first_endpoint.request(CHECKIN_PATH, &report, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{error}");
    assert_eq!(
        post(
            &first_app,
            first_endpoint.request(CHECKIN_PATH, &report, None),
        )
        .await
        .0,
        StatusCode::OK,
    );
    let second_data = second.inner.read().await;
    assert_eq!(second_data.devices[0].hostname, "second");
    assert!(second_data.audit.iter().any(|entry| {
        entry.kind == "device.checkin_denied"
            && entry.summary == crate::store::device_credentials::CODE_DEVICE_PROOF
    }));
}

#[tokio::test]
async fn enrollment_proof_binds_the_token_and_content_type() {
    let state = AppState::init(crate::store::StorageBackend::Memory, false).unwrap();
    let app = crate::routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "endpoint");
    let key = deployment_key(&state, 1).await;
    let other_key = deployment_key(&state, 1).await;
    let request = || {
        endpoint.request(
            ENROL_DEVICE_PATH,
            &endpoint.report("endpoint"),
            Some(&key.plaintext_token),
        )
    };
    let mut changed_token = request();
    changed_token.headers_mut().insert(
        ENROL_TOKEN_HEADER,
        other_key.plaintext_token.parse().unwrap(),
    );
    let mut changed_content_type = request();
    changed_content_type.headers_mut().insert(
        "content-type",
        "application/json; charset=utf-8".parse().unwrap(),
    );
    for altered in [changed_token, changed_content_type] {
        let (status, error) = post(&app, altered).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{error}");
        assert_eq!(error["code"], "unauthenticated");
    }
    assert!(state.inner.read().await.devices.is_empty());
    assert!(
        state
            .deployment_keys()
            .unwrap()
            .iter()
            .all(|key| key.used_count == 0)
    );
    assert_eq!(post(&app, request()).await.0, StatusCode::OK);
}

#[tokio::test]
async fn expired_deployment_key_refuses_enrollment_without_spending_a_use() {
    let state = AppState::init(crate::store::StorageBackend::Memory, false).unwrap();
    let app = crate::routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "expired-deployment");
    let mut expired = deployment_key(&state, 1).await.key;
    expired.id = "key-expired".into();
    expired.expires_at = Timestamp::UNIX_EPOCH.to_string();
    let token = "test-expired-deployment-token";
    state.issue_deployment_credential(&expired, token).unwrap();

    let req = endpoint.request(ENROL_DEVICE_PATH, &endpoint.report("expired"), Some(token));
    assert_eq!(post(&app, req).await.0, StatusCode::FORBIDDEN);
    let data = state.inner.read().await;
    assert!(data.devices.is_empty());
    assert!(data.audit.iter().any(|entry| {
        entry.kind == "device.enrol_denied"
            && entry.target == endpoint.id
            && entry.summary == crate::store::device_credentials::CODE_DEVICE_FORBIDDEN
    }));
    let expired = state
        .deployment_keys()
        .unwrap()
        .into_iter()
        .find(|key| key.id == expired.id)
        .unwrap();
    assert_eq!(expired.used_count, 0);
    assert_eq!(expired.status, grdr_model::DeploymentKeyStatus::Expired);
}

#[tokio::test]
async fn quotas_and_revocation_survive_server_restart() {
    let dir = std::env::temp_dir().join(format!("grdr-device-auth-{}", uuid::Uuid::now_v7()));
    let open = || AppState::init(crate::store::StorageBackend::Disk(dir.clone()), false).unwrap();
    let state = open();
    let app = crate::routes::build_router(state.clone(), None);
    let key = deployment_key(&state, 1).await;
    let a = TestEndpoint::named(&state, "a");
    let b = TestEndpoint::named(&state, "b");
    let request = |endpoint: &TestEndpoint| {
        endpoint.request(
            ENROL_DEVICE_PATH,
            &endpoint.report("endpoint"),
            Some(&key.plaintext_token),
        )
    };
    let (r1, r2) = tokio::join!(post(&app, request(&a)), post(&app, request(&b)));
    assert!(matches!(
        (r1.0, r2.0),
        (StatusCode::OK, StatusCode::FORBIDDEN) | (StatusCode::FORBIDDEN, StatusCode::OK)
    ));
    let accepted = if r1.0 == StatusCode::OK { &a } else { &b };
    let accepted_id = accepted.id.clone();
    let body = serde_json::to_vec(&accepted.report("accepted")).unwrap();
    let signed = accepted.headers(CHECKIN_PATH, &body);
    let checkin = || request_with_proof(CHECKIN_PATH, body.clone(), &signed, None);
    assert_eq!(post(&app, checkin()).await.0, StatusCode::OK);
    let c = TestEndpoint::named(&state, "c");
    assert_eq!(
        console(
            &app,
            REVOKE_KEY,
            "test-console-token",
            &json!({"id":key.key.id})
        )
        .await,
        StatusCode::OK
    );
    drop(app);
    drop(state);

    let state = open();
    let app = crate::routes::build_router(state.clone(), None);
    assert_eq!(post(&app, request(&c)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post(&app, checkin()).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        post(
            &app,
            accepted.request(CHECKIN_PATH, &accepted.report("active"), None)
        )
        .await
        .0,
        StatusCode::OK
    );
    let guard = state.inner.read().await;
    assert_eq!(guard.devices.len(), 1);
    assert_eq!(guard.devices[0].id, accepted_id);
    assert!(
        guard
            .audit
            .iter()
            .any(|entry| entry.kind == "device.enrol_denied")
    );
    drop(guard);
    drop(app);
    drop(state);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn rotation_reenrollment_and_revocation_require_the_right_keys_and_realm() {
    use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
    use grdr_wire::device_request::{
        NEXT_DEVICE_KEY_DOMAIN, ROTATE_DEVICE_KEY_PATH, next_device_key_payload,
    };

    let state = AppState::init(crate::store::StorageBackend::Memory, false).unwrap();
    let security = ServerSecurityConfig {
        api_token: Some("console".into()),
        operator_token: Some("operator".into()),
        principal_tokens: std::collections::BTreeMap::from([
            (
                "other-org".into(),
                PrincipalIdentity {
                    principal_id: "acc_foreign".into(),
                    tenant_id: "org-other".into(),
                    plane: AuthPlane::Console,
                    scopes: vec!["*".into()],
                    assurance: ConfirmAssertion::StepUpVerified,
                },
            ),
            (
                "read-only".into(),
                PrincipalIdentity {
                    principal_id: "acc_reader".into(),
                    tenant_id: crate::auth::DEFAULT_TENANT.into(),
                    plane: AuthPlane::Console,
                    scopes: vec!["keys:read".into()],
                    assurance: ConfirmAssertion::StepUpVerified,
                },
            ),
            (
                "agent-session".into(),
                PrincipalIdentity {
                    principal_id: "session:device-management".into(),
                    tenant_id: crate::auth::DEFAULT_TENANT.into(),
                    plane: AuthPlane::Console,
                    scopes: vec!["*".into()],
                    assurance: ConfirmAssertion::StepUpVerified,
                },
            ),
        ]),
        ..ServerSecurityConfig::default()
    };
    let app = crate::routes::build_router_with_security(state.clone(), None, security.clone());
    let operator =
        crate::routes::build_operator_router_with_security(state.clone(), None, security);
    let a = TestEndpoint::named(&state, "a");
    let b = TestEndpoint::named(&state, "b");
    a.enrol(&app, &state, "a").await;
    b.enrol(&app, &state, "b").await;
    for route in [
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        "/grdr.api.overview.v1alpha1.OverviewService/ExportOcsf",
        "/grdr.api.response.v1alpha1.ResponseService/ListAuditEvents",
    ] {
        assert_eq!(
            console(&operator, route, "operator", &json!({})).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            console(&app, route, "other-org", &json!({})).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            console(&app, route, "console", &json!({})).await,
            StatusCode::OK
        );
    }
    for route in [
        "/v1/audit-events",
        "/v1/devices",
        "/v1/agents",
        "/v1/mcp-servers",
        "/v1/artifacts",
    ] {
        let request = |token: &str| {
            Request::get(route)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            post(&app, request("other-org")).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(post(&app, request("console")).await.0, StatusCode::OK);
    }
    let next = TestEndpoint::with_key(&state, test_key("next"), a.id.clone());
    let next_key = next
        .key
        .public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED);
    let payload = next_device_key_payload(
        state.fleet_replies.deployment_id(),
        &a.id,
        a.key.key_id(),
        &next_key,
    )
    .unwrap();
    let rotation = |old: &SigningKeypair| {
        json!({
            "deviceId": a.id,
            "newKey": next_key,
            "oldKeySignatureB64": old.sign_bytes(NEXT_DEVICE_KEY_DOMAIN, &payload),
            "newKeySignatureB64": next.key.sign_bytes(NEXT_DEVICE_KEY_DOMAIN, &payload),
        })
    };
    assert_eq!(
        post(
            &app,
            a.request(ROTATE_DEVICE_KEY_PATH, &rotation(&b.key), None)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(
            &app,
            a.request(ROTATE_DEVICE_KEY_PATH, &rotation(&a.key), None)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        post(&app, a.request(CHECKIN_PATH, &a.report("old"), None))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(&app, next.request(CHECKIN_PATH, &next.report("next"), None))
            .await
            .0,
        StatusCode::OK
    );

    let foreign_key = deployment_key(&state, 1).await;
    let rest_revoke = Request::delete(format!("/v1/deployment-keys/{}", foreign_key.key.id))
        .header("authorization", "Bearer other-org")
        .header("idempotency-key", "test-cross-org-delete")
        .body(Body::empty())
        .unwrap();
    assert_eq!(post(&app, rest_revoke).await.0, StatusCode::FORBIDDEN);
    let revoke = json!({"deviceId": a.id});
    for (route, body) in [
        (
            "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey",
            json!({"label": "Test", "installProfile": "user", "maxUses": 1, "ttlDays": 1}),
        ),
        (REVOKE_KEY, json!({"id": foreign_key.key.id})),
        (REVOKE_DEVICE, revoke.clone()),
        (
            REENROL_DEVICE,
            json!({"deviceId": a.id, "replacementKey": next_key}),
        ),
    ] {
        assert_eq!(
            console(&app, route, "agent-session", &body).await,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        console(&app, REVOKE_DEVICE, "other-org", &revoke).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        console(&app, REVOKE_DEVICE, "read-only", &revoke).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        console(&app, REVOKE_DEVICE, "operator", &revoke).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(
            &operator,
            next.request(CHECKIN_PATH, &next.report("operator"), None)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        console(&app, REVOKE_DEVICE, "console", &revoke).await,
        StatusCode::OK
    );
    assert_eq!(
        post(
            &app,
            next.request(CHECKIN_PATH, &next.report("revoked"), None)
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&app, b.request(CHECKIN_PATH, &b.report("b"), None))
            .await
            .0,
        StatusCode::OK
    );

    let replacement = TestEndpoint::with_key(&state, test_key("replacement"), a.id.clone());
    let key = deployment_key(&state, 1).await;
    let reenrol = || {
        replacement.request(
            ENROL_DEVICE_PATH,
            &replacement.report("replacement"),
            Some(&key.plaintext_token),
        )
    };
    assert_eq!(post(&app, reenrol()).await.0, StatusCode::FORBIDDEN);
    let approval = json!({"deviceId": a.id, "replacementKey": replacement.report("replacement")["devicePublicKey"]});
    assert_eq!(
        console(&app, REENROL_DEVICE, "console", &approval).await,
        StatusCode::OK
    );
    assert_eq!(post(&app, reenrol()).await.0, StatusCode::OK);
    assert_eq!(
        post(&app, next.request(CHECKIN_PATH, &next.report("old"), None))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

fn receipt(device_id: &str, grant: Option<&str>) -> grdr_model::DecisionReceipt {
    use grdr_model::{ActionClass, ControlPoint, Verdict};

    grdr_model::DecisionReceipt {
        receipt_id: format!("rcpt-{}", uuid::Uuid::now_v7()),
        attempt_id: format!("attempt-{}", uuid::Uuid::now_v7()),
        session_id: "sess-test".into(),
        device_id: device_id.into(),
        agent_name: "agent".into(),
        action_class: ActionClass::Exec,
        control_point: ControlPoint::Hook,
        target: "run".into(),
        verdict: Verdict::Allow,
        would_be: None,
        rule_id: None,
        pack_id: None,
        mode_applied: None,
        grant_id: grant.map(str::to_owned),
        reason: String::new(),
        next_step: String::new(),
        receipt_digest: "test".into(),
        decided_at: Timestamp::now(),
        key_id: None,
        signature: None,
        signature_verified: None,
    }
}

fn grant(device_id: &str, id: &str) -> grdr_model::Grant {
    grdr_model::Grant {
        grant_id: id.into(),
        rule_id: "rule".into(),
        session_id: "sess-test".into(),
        device_id: device_id.into(),
        action_class: grdr_model::ActionClass::Exec,
        target_pattern: "run".into(),
        scope: grdr_model::GrantScope::Once,
        grade: grdr_model::ApprovalGrade::G2,
        granted_at: Timestamp::now(),
        expires_at: None,
        remaining_uses: Some(1),
        note: String::new(),
        key_id: None,
        signature: None,
    }
}

#[tokio::test]
async fn ingest_rejects_entire_batch_for_invalid_receipt_or_foreign_grant() {
    use grdr_wire::device_request::INGEST_PATH;

    let state = AppState::init(crate::store::StorageBackend::Memory, false).unwrap();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    let b = TestEndpoint::named(&state, "b");
    a.enrol(&app, &state, "a").await;
    b.enrol(&app, &state, "b").await;
    let mut grants = vec![grant(&a.id, "a"), grant(&b.id, "b"), grant("*", "all")];
    for grant in &mut grants {
        state.signing_key.sign_grant(grant).unwrap();
    }
    state.inner.write().await.grants = grants;

    let mut good = receipt(&a.id, Some("a"));
    a.key.sign_receipt(&mut good).unwrap();
    let missing = receipt(&a.id, Some("a"));
    let mut wrong_key = receipt(&a.id, Some("a"));
    b.key.sign_receipt(&mut wrong_key).unwrap();
    let mut wrong_device = receipt(&b.id, Some("b"));
    a.key.sign_receipt(&mut wrong_device).unwrap();
    let mut wrong_grant = receipt(&a.id, Some("b"));
    a.key.sign_receipt(&mut wrong_grant).unwrap();
    let mut unscoped_grant = receipt(&a.id, Some("all"));
    a.key.sign_receipt(&mut unscoped_grant).unwrap();
    for (path, invalid, expected) in [
        (INGEST_PATH, missing, StatusCode::UNAUTHORIZED),
        (INGEST_PATH, wrong_key, StatusCode::UNAUTHORIZED),
        (INGEST_PATH, wrong_device, StatusCode::FORBIDDEN),
        ("/v1/ingest", wrong_grant, StatusCode::FORBIDDEN),
        (INGEST_PATH, unscoped_grant, StatusCode::FORBIDDEN),
    ] {
        let req = a.request(
            path,
            &json!({"deviceId": a.id, "receipts": [good, invalid]}),
            None,
        );
        let (status, error) = post(&app, req).await;
        assert_eq!(status, expected, "{error}");
        let guard = state.inner.read().await;
        assert!(guard.receipts.is_empty());
        assert!(
            guard
                .grants
                .iter()
                .all(|grant| grant.remaining_uses == Some(1))
        );
    }
    let ingest = || {
        a.request(
            INGEST_PATH,
            &json!({"deviceId": a.id, "receipts": [good]}),
            None,
        )
    };
    for _ in 0..2 {
        let (status, result) = post(&app, ingest()).await;
        assert_eq!(status, StatusCode::OK, "{result}");
    }
    let mut changed = good.clone();
    changed.reason = "Different evidence".into();
    a.key.sign_receipt(&mut changed).unwrap();
    let (status, result) = post(
        &app,
        a.request(
            INGEST_PATH,
            &json!({"deviceId": a.id, "receipts": [changed]}),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{result}");
    let guard = state.inner.read().await;
    assert_eq!(guard.receipts.len(), 1);
    assert_eq!(guard.receipts[0].signature_verified, Some(true));
    assert_eq!(guard.grants[0].remaining_uses, Some(0));
    assert_eq!(
        grdr_model::verify_grant(&guard.grants[0], &state.trusted_keys()),
        grdr_model::SignatureStatus::Verified
    );
    assert_eq!(guard.grants[1].remaining_uses, Some(1));
    assert_eq!(guard.grants[2].remaining_uses, Some(1));
    drop(guard);

    let mut other_device = receipt(&b.id, Some("b"));
    other_device.attempt_id.clone_from(&good.attempt_id);
    let mut foreign_receipt_id = other_device.clone();
    foreign_receipt_id.receipt_id.clone_from(&good.receipt_id);
    b.key.sign_receipt(&mut foreign_receipt_id).unwrap();
    let reply = post(
        &app,
        b.request(
            INGEST_PATH,
            &json!({"deviceId": b.id, "receipts": [foreign_receipt_id]}),
            None,
        ),
    )
    .await;
    assert_eq!(reply.0, StatusCode::FORBIDDEN, "{}", reply.1);
    assert_eq!(state.inner.read().await.grants[1].remaining_uses, Some(1));

    b.key.sign_receipt(&mut other_device).unwrap();
    let reply = post(
        &app,
        b.request(
            INGEST_PATH,
            &json!({"deviceId": b.id, "receipts": [other_device]}),
            None,
        ),
    )
    .await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.1);
    let guard = state.inner.read().await;
    assert_eq!(guard.receipts.len(), 2);
    assert_eq!(guard.grants[1].remaining_uses, Some(0));
}

#[tokio::test]
async fn a_stored_receipt_is_verified_only_against_its_own_device_keys() {
    let state = AppState::init(crate::store::StorageBackend::Memory, false).unwrap();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    let b = TestEndpoint::named(&state, "b");
    a.enrol(&app, &state, "a").await;
    b.enrol(&app, &state, "b").await;
    let mut record = receipt(&b.id, None);
    a.key.sign_receipt(&mut record).unwrap();
    record.signature_verified = Some(true);
    let attempt = grdr_model::DecideInput {
        session_id: Some(record.session_id.clone()),
        device_id: Some(b.id.clone()),
        device_name: Some("b".into()),
        agent_name: record.agent_name.clone(),
        action_class: record.action_class,
        control_point: Some(record.control_point),
        target: record.target.clone(),
        summary: None,
    }
    .into_attempt("sess-test", &b.id, "b", "test", record.decided_at);
    {
        let mut data = state.inner.write().await;
        data.attempts.push(attempt);
        data.receipts.push(record);
    }
    let result = state.session_detail("sess-test").await.unwrap();
    assert_eq!(result.receipts[0].signature_verified, Some(false));
}
