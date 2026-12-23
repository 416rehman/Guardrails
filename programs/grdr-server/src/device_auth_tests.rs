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

    pub(crate) fn with_key(state: &AppState, key: SigningKeypair, id: String) -> Self {
        let transport = SigningKeypair::generate().unwrap();
        let now = Timestamp::now().as_second();
        let cert = TransportKeyCertificate::issue(
            &key,
            &id,
            state.fleet_replies.deployment_id(),
            &transport,
            now,
            300,
        )
        .unwrap();
        let signer = EphemeralTransportSigner::new_verified_against_device(
            transport,
            cert,
            &key.public_key_b64(),
            now,
        )
        .unwrap();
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

    pub(crate) fn endpoint_request(
        &self,
        state: &AppState,
        path: &str,
        body: &[u8],
    ) -> crate::device_auth::EndpointRequest {
        crate::device_auth::EndpointRequest::from_test(state, self.proof(state, path, body))
            .unwrap()
    }

    fn proof(
        &self,
        state: &AppState,
        path: &str,
        body: &[u8],
    ) -> grdr_wire::device_request::DeviceRequestProof {
        let now = Timestamp::now().as_second();
        let headers = self.headers(path, body);
        let uri = format!("https://{HOST}{path}");
        grdr_wire::device_request::SignedDeviceRequest {
            target: grdr_wire::device_request::DeviceRequestTarget {
                method: "POST",
                uri: &uri,
                content_type: "application/json",
                enrol_token: None,
            },
            body,
            device_id: &headers.grdr_device,
            certificate: &headers.grdr_cert_b64,
            content_digest: &headers.content_digest,
            signature_input: &headers.signature_input,
            signature: &headers.signature,
        }
        .verify(state.fleet_replies.deployment_id(), now)
        .unwrap()
    }

    /// A verified request from this endpoint that presents `token` to join.
    pub(crate) fn endpoint_request_with_token(
        &self,
        state: &AppState,
        token: &str,
    ) -> crate::device_auth::EndpointRequest {
        crate::device_auth::EndpointRequest::joining_for_test(
            self.proof(state, CHECKIN_PATH, b"{}"),
            token,
        )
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
        .create_deployment_key(
            crate::auth::DEFAULT_TENANT,
            CreateDeploymentKeyRequest {
                label: "Fleet".into(),
                wave: String::new(),
                install_profile: Some(grdr_model::InstallProfile::User),
                max_uses,
                ttl_days: 1,
                requires_approval: false,
                readers: Vec::new(),
            },
        )
        .await
        .unwrap()
}

/// Gives a PushBatch body the next unused window of the test lane, whose size is its record count.
/// An empty body gets no window, which the server answers with the lane's watermark.
pub(crate) fn next_window(state: &AppState, device_id: &str, mut body: Value) -> Value {
    let count = ["attempts", "receipts", "gaps"]
        .into_iter()
        .map(|key| body[key].as_array().map_or(0, Vec::len))
        .sum::<usize>();
    body["epoch"] = json!(crate::store::push_test_support::TEST_EPOCH);
    body["lane"] = json!("LANE_SPINE");
    if let Some(span) = u64::try_from(count).ok().filter(|n| *n > 0) {
        let first = crate::store::push_test_support::next_seq(state, device_id);
        body["firstSeq"] = json!(first);
        body["lastSeq"] = json!(first.saturating_add(span).saturating_sub(1));
    }
    body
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
    let auth_header = format!("Bearer {token}");
    let raw = body.to_string();
    let src = crate::confirm::test_support::pair_headers(&[
        ("content-type", "application/json"),
        ("authorization", &auth_header),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        app,
        axum::http::Method::POST,
        path,
        &src,
        raw.as_bytes(),
    )
    .await;
    let mut builder = Request::post(path)
        .header("content-type", "application/json")
        .header("authorization", auth_header);
    for (k, v) in confirm {
        builder = builder.header(k, v);
    }
    post(app, builder.body(Body::from(raw)).unwrap()).await.0
}

#[tokio::test]
async fn checkin_and_enrollment_require_distinct_credentials_and_bind_identity() {
    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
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
        StatusCode::NOT_FOUND
    );
    let mut mismatched = a.report("mismatched");
    mismatched["deviceId"] = json!(b.id);
    assert_eq!(
        post(&app, a.request(CHECKIN_PATH, &mismatched, None))
            .await
            .0,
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
    let first = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let second = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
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
    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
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
            .deployment_keys(crate::auth::DEFAULT_TENANT)
            .unwrap()
            .iter()
            .all(|key| key.used_count == 0)
    );
    assert_eq!(post(&app, request()).await.0, StatusCode::OK);
}

#[tokio::test]
async fn expired_deployment_key_refuses_enrollment_without_spending_a_use() {
    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = crate::routes::build_router(state.clone(), None);
    let endpoint = TestEndpoint::named(&state, "expired-deployment");
    let mut expired = deployment_key(&state, 1).await.key.clone();
    expired.id = "key-expired".into();
    expired.expires_at = Timestamp::UNIX_EPOCH.to_string();
    let token = "test-expired-deployment-token";
    state
        .issue_deployment_credential(crate::auth::DEFAULT_TENANT, &expired, token)
        .unwrap();

    let req = endpoint.request(ENROL_DEVICE_PATH, &endpoint.report("expired"), Some(token));
    assert_eq!(post(&app, req).await.0, StatusCode::FORBIDDEN);
    let data = state.inner.read().await;
    assert!(data.devices.is_empty());
    assert!(data.audit.iter().any(|entry| {
        entry.kind == "device.enrol_denied"
            && entry.actor == "unauthenticated"
            && entry.target.is_empty()
            && entry.summary == crate::store::device_credentials::CODE_DEVICE_FORBIDDEN
    }));
    let expired = state
        .deployment_keys(crate::auth::DEFAULT_TENANT)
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
    let open = || {
        crate::fleet_key::ensure_online_keys(&dir);
        AppState::init(crate::store::StorageBackend::Disk(dir.clone()), false).unwrap()
    };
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

    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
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
                    kind: crate::auth::PrincipalKind::ServiceAccount,
                    roles: crate::access::builtin_roles_without_response(),
                    assurance: ConfirmAssertion::StepUpVerified,
                },
            ),
            (
                "read-only".into(),
                PrincipalIdentity {
                    principal_id: "acc_reader".into(),
                    tenant_id: crate::auth::DEFAULT_TENANT.into(),
                    plane: AuthPlane::Console,
                    kind: crate::auth::PrincipalKind::ServiceAccount,
                    roles: vec!["auditor".into()],
                    assurance: ConfirmAssertion::StepUpVerified,
                },
            ),
            (
                "agent-session".into(),
                PrincipalIdentity {
                    principal_id: "session:device-management".into(),
                    tenant_id: crate::auth::DEFAULT_TENANT.into(),
                    plane: AuthPlane::Console,
                    kind: crate::auth::PrincipalKind::ServiceAccount,
                    roles: crate::access::builtin_roles_without_response(),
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
        "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
        "/grdr.api.inventory.v1alpha1.InventoryService/ListAgents",
        "/grdr.api.inventory.v1alpha1.InventoryService/ListMcpServers",
        "/grdr.api.inventory.v1alpha1.InventoryService/ListArtifacts",
        "/grdr.api.inventory.v1alpha1.InventoryService/GetConnectConfig",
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
        "/v1/deployment-keys",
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
        StatusCode::NOT_FOUND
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
        claimed_session_id: None,
        root_session_id: None,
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
    use grdr_wire::device_request::PUSH_BATCH_PATH;

    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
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
        (PUSH_BATCH_PATH, missing, StatusCode::UNAUTHORIZED),
        (PUSH_BATCH_PATH, wrong_key, StatusCode::UNAUTHORIZED),
        (PUSH_BATCH_PATH, wrong_device, StatusCode::FORBIDDEN),
        (PUSH_BATCH_PATH, wrong_grant, StatusCode::FORBIDDEN),
        (PUSH_BATCH_PATH, unscoped_grant, StatusCode::FORBIDDEN),
    ] {
        let req = a.request(
            path,
            &next_window(
                &state,
                &a.id,
                json!({"deviceId": a.id, "receipts": [good, invalid]}),
            ),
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
            PUSH_BATCH_PATH,
            &next_window(&state, &a.id, json!({"deviceId": a.id, "receipts": [good]})),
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
            PUSH_BATCH_PATH,
            &next_window(
                &state,
                &a.id,
                json!({"deviceId": a.id, "receipts": [changed]}),
            ),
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
            PUSH_BATCH_PATH,
            &next_window(
                &state,
                &b.id,
                json!({"deviceId": b.id, "receipts": [foreign_receipt_id]}),
            ),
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
            PUSH_BATCH_PATH,
            &next_window(
                &state,
                &b.id,
                json!({"deviceId": b.id, "receipts": [other_device]}),
            ),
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
    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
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
    .into_attempt("test", record.decided_at)
    .expect("attempt identity");
    {
        let mut data = state.inner.write().await;
        data.attempts.push(attempt);
        data.receipts.push(record);
    }
    let result = state.session_detail("sess-test").await.unwrap();
    assert_eq!(result.receipts[0].signature_verified, Some(false));
}

fn ts_offset(base: Timestamp, delta_secs: i64) -> Timestamp {
    Timestamp::from_second(base.as_second().saturating_add(delta_secs)).unwrap()
}

fn signed_grant_with(
    state: &AppState,
    device_id: &str,
    id: &str,
    scope: grdr_model::GrantScope,
    granted_at: Timestamp,
    expires_at: Option<Timestamp>,
    remaining_uses: Option<u32>,
) -> grdr_model::Grant {
    let mut item = grant(device_id, id);
    item.scope = scope;
    item.granted_at = granted_at;
    item.expires_at = expires_at;
    item.remaining_uses = remaining_uses;
    state.signing_key.sign_grant(&mut item).unwrap();
    item
}

#[tokio::test]
async fn checkin_returns_only_active_verified_device_scoped_grants() {
    use grdr_model::GrantScope;

    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    let b = TestEndpoint::named(&state, "b");
    a.enrol(&app, &state, "a").await;
    b.enrol(&app, &state, "b").await;

    let now = Timestamp::now();
    let mut a_active = signed_grant_with(
        &state,
        &a.id,
        "grant-a-active",
        GrantScope::Once,
        ts_offset(now, -60),
        None,
        Some(1),
    );
    a_active.remaining_uses = Some(1);
    state.signing_key.sign_grant(&mut a_active).unwrap();
    let b_active = signed_grant_with(
        &state,
        &b.id,
        "grant-b",
        GrantScope::Once,
        ts_offset(now, -60),
        None,
        Some(1),
    );
    let wildcard = signed_grant_with(
        &state,
        "*",
        "grant-wildcard",
        GrantScope::Once,
        ts_offset(now, -60),
        None,
        Some(1),
    );
    let a_exhausted = signed_grant_with(
        &state,
        &a.id,
        "grant-a-exhausted",
        GrantScope::Once,
        ts_offset(now, -60),
        None,
        Some(0),
    );
    let a_expired = signed_grant_with(
        &state,
        &a.id,
        "grant-a-expired",
        GrantScope::OneHour,
        ts_offset(now, -7_200),
        Some(ts_offset(now, -60)),
        None,
    );
    let a_future = signed_grant_with(
        &state,
        &a.id,
        "grant-a-future",
        GrantScope::OneHour,
        ts_offset(now, 60),
        Some(ts_offset(now, 3_660)),
        None,
    );
    let a_unsigned = grant(&a.id, "grant-a-unsigned");
    state.inner.write().await.grants = vec![
        a_active,
        b_active,
        wildcard,
        a_exhausted,
        a_expired,
        a_future,
        a_unsigned,
    ];

    let (status, reply) = post(&app, a.request(CHECKIN_PATH, &a.report("a"), None)).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let grant_ids: Vec<&str> = reply["grants"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["grantId"].as_str())
        .collect();
    assert_eq!(grant_ids, vec!["grant-a-active"]);
}

#[tokio::test]
async fn ingest_refuses_exhausted_and_expired_grants_while_preserving_idempotent_retry() {
    use grdr_model::GrantScope;
    use grdr_wire::device_request::PUSH_BATCH_PATH;

    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    a.enrol(&app, &state, "a").await;

    let now = Timestamp::now();
    let once = signed_grant_with(
        &state,
        &a.id,
        "grant-once",
        GrantScope::Once,
        ts_offset(now, -60),
        None,
        Some(1),
    );
    let expired = signed_grant_with(
        &state,
        &a.id,
        "grant-expired",
        GrantScope::OneHour,
        ts_offset(now, -7_200),
        Some(ts_offset(now, -60)),
        None,
    );
    state.inner.write().await.grants = vec![once, expired];

    let mut r1 = receipt(&a.id, Some("grant-once"));
    r1.decided_at = now;
    a.key.sign_receipt(&mut r1).unwrap();
    let mut r2 = receipt(&a.id, Some("grant-once"));
    r2.decided_at = now;
    a.key.sign_receipt(&mut r2).unwrap();
    let mut r3 = receipt(&a.id, Some("grant-expired"));
    r3.decided_at = now;
    a.key.sign_receipt(&mut r3).unwrap();

    let (status, reply) = post(
        &app,
        a.request(
            PUSH_BATCH_PATH,
            &next_window(
                &state,
                &a.id,
                json!({"deviceId": a.id, "receipts": [r1, r2]}),
            ),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    {
        let guard = state.inner.read().await;
        assert!(guard.receipts.is_empty());
        assert_eq!(guard.grants[0].remaining_uses, Some(1));
    }

    let upload_r1 = || {
        a.request(
            PUSH_BATCH_PATH,
            &next_window(&state, &a.id, json!({"deviceId": a.id, "receipts": [r1]})),
            None,
        )
    };
    let (status, reply) = post(&app, upload_r1()).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (status, reply) = post(&app, upload_r1()).await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    let (status, reply) = post(
        &app,
        a.request(
            PUSH_BATCH_PATH,
            &next_window(&state, &a.id, json!({"deviceId": a.id, "receipts": [r2]})),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");

    let (status, reply) = post(
        &app,
        a.request(
            PUSH_BATCH_PATH,
            &next_window(&state, &a.id, json!({"deviceId": a.id, "receipts": [r3]})),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");

    let guard = state.inner.read().await;
    assert_eq!(guard.receipts.len(), 1);
    assert_eq!(guard.grants[0].remaining_uses, Some(0));
}

#[tokio::test]
async fn rotation_and_reenrollment_reject_reuse_of_current_historical_or_foreign_keys() {
    use grdr_wire::device_request::{
        NEXT_DEVICE_KEY_DOMAIN, ROTATE_DEVICE_KEY_PATH, next_device_key_payload,
    };

    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    let b = TestEndpoint::named(&state, "b");
    a.enrol(&app, &state, "a").await;
    b.enrol(&app, &state, "b").await;

    let rotate = |current: &TestEndpoint, replacement: &TestEndpoint| {
        let new_key = replacement
            .key
            .public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED);
        let payload = next_device_key_payload(
            state.fleet_replies.deployment_id(),
            &current.id,
            current.key.key_id(),
            &new_key,
        )
        .unwrap();
        let body = json!({
            "deviceId": current.id,
            "newKey": new_key,
            "oldKeySignatureB64": current.key.sign_bytes(NEXT_DEVICE_KEY_DOMAIN, &payload),
            "newKeySignatureB64": replacement.key.sign_bytes(NEXT_DEVICE_KEY_DOMAIN, &payload),
        });
        current.request(ROTATE_DEVICE_KEY_PATH, &body, None)
    };

    let k2 = TestEndpoint::with_key(&state, test_key("k2"), a.id.clone());
    assert_eq!(post(&app, rotate(&a, &k2)).await.0, StatusCode::OK);
    assert_eq!(post(&app, rotate(&k2, &a)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post(&app, rotate(&k2, &k2)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post(&app, rotate(&k2, &b)).await.0, StatusCode::FORBIDDEN);

    assert_eq!(
        console(
            &app,
            REVOKE_DEVICE,
            "test-console-token",
            &json!({"deviceId": a.id}),
        )
        .await,
        StatusCode::OK
    );

    let key_info = |endpoint: &TestEndpoint| {
        endpoint
            .key
            .public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED)
    };
    for reused in [&a, &k2, &b] {
        assert_eq!(
            console(
                &app,
                REENROL_DEVICE,
                "test-console-token",
                &json!({"deviceId": a.id, "replacementKey": key_info(reused)}),
            )
            .await,
            StatusCode::FORBIDDEN
        );
    }

    let k3 = TestEndpoint::with_key(&state, test_key("k3"), a.id.clone());
    assert_eq!(
        console(
            &app,
            REENROL_DEVICE,
            "test-console-token",
            &json!({"deviceId": a.id, "replacementKey": key_info(&k3)}),
        )
        .await,
        StatusCode::OK
    );

    assert_eq!(
        console(
            &app,
            REVOKE_DEVICE,
            "test-console-token",
            &json!({"deviceId": b.id}),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        console(
            &app,
            REENROL_DEVICE,
            "test-console-token",
            &json!({"deviceId": b.id, "replacementKey": key_info(&k3)}),
        )
        .await,
        StatusCode::FORBIDDEN
    );

    let dkey = deployment_key(&state, 1).await;
    assert_eq!(
        post(
            &app,
            k3.request(
                ENROL_DEVICE_PATH,
                &k3.report("a-reenrolled"),
                Some(&dkey.plaintext_token),
            ),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        post(&app, k2.request(CHECKIN_PATH, &k2.report("stale"), None))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn historical_prerotation_receipts_stay_verified_across_rotation_and_disk_restart() {
    use grdr_wire::device_request::{
        NEXT_DEVICE_KEY_DOMAIN, PUSH_BATCH_PATH, ROTATE_DEVICE_KEY_PATH, next_device_key_payload,
    };

    let dir = std::env::temp_dir().join(format!("grdr-rotate-persist-{}", uuid::Uuid::now_v7()));
    let open = || {
        crate::fleet_key::ensure_online_keys(&dir);
        AppState::init(crate::store::StorageBackend::Disk(dir.clone()), false).unwrap()
    };

    let state = open();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    a.enrol(&app, &state, "a").await;
    assert_eq!(
        post(&app, a.request(CHECKIN_PATH, &a.report("a"), None))
            .await
            .0,
        StatusCode::OK
    );

    let mut r1 = receipt(&a.id, None);
    a.key.sign_receipt(&mut r1).unwrap();
    let attempt1 = grdr_model::ActionAttempt {
        id: r1.attempt_id.clone(),
        session_id: r1.session_id.clone(),
        device_id: a.id.clone(),
        device_name: "a".into(),
        agent_name: r1.agent_name.clone(),
        action_class: r1.action_class,
        control_point: r1.control_point,
        target: r1.target.clone(),
        timestamp: r1.decided_at,
        ..Default::default()
    };
    assert_eq!(
        post(
            &app,
            a.request(
                PUSH_BATCH_PATH,
                &next_window(
                    &state,
                    &a.id,
                    json!({
                        "deviceId": a.id,
                        "attempts": [grdr_model::proto_conv::attempt_to_proto(&attempt1)],
                        "receipts": [r1]
                    })
                ),
                None
            ),
        )
        .await
        .0,
        StatusCode::OK
    );
    let detail = state.session_detail("sess-test").await.unwrap();
    assert_eq!(detail.receipts.len(), 1);
    assert_eq!(detail.receipts[0].signature_verified, Some(true));

    let k2 = TestEndpoint::with_key(&state, test_key("k2"), a.id.clone());
    let k2_info = k2
        .key
        .public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED);
    let payload = next_device_key_payload(
        state.fleet_replies.deployment_id(),
        &a.id,
        a.key.key_id(),
        &k2_info,
    )
    .unwrap();
    assert_eq!(
        post(
            &app,
            a.request(
                ROTATE_DEVICE_KEY_PATH,
                &json!({
                    "deviceId": a.id,
                    "newKey": k2_info,
                    "oldKeySignatureB64": a.key.sign_bytes(NEXT_DEVICE_KEY_DOMAIN, &payload),
                    "newKeySignatureB64": k2.key.sign_bytes(NEXT_DEVICE_KEY_DOMAIN, &payload),
                }),
                None,
            ),
        )
        .await
        .0,
        StatusCode::OK
    );

    let detail = state.session_detail("sess-test").await.unwrap();
    assert_eq!(detail.receipts[0].signature_verified, Some(true));
    assert_eq!(
        post(&app, a.request(CHECKIN_PATH, &a.report("stale"), None))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let mut stale_rcpt = receipt(&a.id, None);
    a.key.sign_receipt(&mut stale_rcpt).unwrap();
    assert_eq!(
        post(
            &app,
            a.request(
                PUSH_BATCH_PATH,
                &next_window(
                    &state,
                    &a.id,
                    json!({"deviceId": a.id, "receipts": [stale_rcpt]})
                ),
                None,
            ),
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    drop(app);
    drop(state);

    let state = open();
    let app = crate::routes::build_router(state.clone(), None);
    assert_eq!(
        post(&app, a.request(CHECKIN_PATH, &a.report("stale"), None))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(
            &app,
            a.request(
                PUSH_BATCH_PATH,
                &next_window(
                    &state,
                    &a.id,
                    json!({"deviceId": a.id, "receipts": [stale_rcpt]})
                ),
                None,
            ),
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(&app, k2.request(CHECKIN_PATH, &k2.report("k2"), None))
            .await
            .0,
        StatusCode::OK
    );
    let mut r2 = receipt(&a.id, None);
    k2.key.sign_receipt(&mut r2).unwrap();
    assert_eq!(
        post(
            &app,
            k2.request(
                PUSH_BATCH_PATH,
                &next_window(&state, &k2.id, json!({"deviceId": a.id, "receipts": [r2]})),
                None
            ),
        )
        .await
        .0,
        StatusCode::OK
    );
    let detail = state.session_detail("sess-test").await.unwrap();
    assert_eq!(detail.receipts.len(), 2);
    assert!(
        detail
            .receipts
            .iter()
            .all(|record| record.signature_verified == Some(true))
    );
    drop(app);
    drop(state);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn ingest_rejects_grant_mismatch_or_excessive_clock_skew() {
    use grdr_model::{ActionClass, GrantScope, receipt_target_fingerprint};
    use grdr_wire::device_request::PUSH_BATCH_PATH;

    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    a.enrol(&app, &state, "a").await;

    let now = Timestamp::now();
    let mut once_grant = signed_grant_with(
        &state,
        &a.id,
        "grant-once",
        GrantScope::Once,
        ts_offset(now, -60),
        None,
        Some(1),
    );
    once_grant.target_pattern = "git status".into();
    state.signing_key.sign_grant(&mut once_grant).unwrap();

    let mut sess_grant = signed_grant_with(
        &state,
        &a.id,
        "grant-sess",
        GrantScope::Session,
        ts_offset(now, -60),
        None,
        Some(2),
    );
    sess_grant.target_pattern = receipt_target_fingerprint("git diff");
    state.signing_key.sign_grant(&mut sess_grant).unwrap();

    let mut hour_grant = signed_grant_with(
        &state,
        &a.id,
        "grant-hour",
        GrantScope::OneHour,
        ts_offset(now, -60),
        Some(ts_offset(now, 3_600)),
        None,
    );
    hour_grant.action_class = ActionClass::FileRead;
    hour_grant.target_pattern = "~/notes".into();
    state.signing_key.sign_grant(&mut hour_grant).unwrap();

    state.inner.write().await.grants = vec![once_grant, sess_grant, hour_grant];

    let signed_receipt = |grant_id: &str,
                          session_id: &str,
                          action_class: ActionClass,
                          target: &str,
                          decided_at: Timestamp| {
        let mut r = receipt(&a.id, Some(grant_id));
        r.session_id = session_id.into();
        r.action_class = action_class;
        r.target = target.into();
        r.decided_at = decided_at;
        a.key.sign_receipt(&mut r).unwrap();
        r
    };

    let skew = i64::try_from(state.limits.server.ingest.max_skew_seconds)
        .unwrap()
        .saturating_add(60);
    let rejected_cases = [
        signed_receipt(
            "grant-once",
            "sess-test",
            ActionClass::FileRead,
            "git status",
            now,
        ),
        signed_receipt(
            "grant-once",
            "sess-other",
            ActionClass::Exec,
            "git status",
            now,
        ),
        signed_receipt(
            "grant-sess",
            "sess-other",
            ActionClass::Exec,
            "git diff",
            now,
        ),
        signed_receipt(
            "grant-once",
            "sess-test",
            ActionClass::Exec,
            "rm -rf /",
            now,
        ),
        signed_receipt(
            "grant-sess",
            "sess-test",
            ActionClass::Exec,
            "git status",
            now,
        ),
        signed_receipt(
            "grant-hour",
            "sess-test",
            ActionClass::FileRead,
            "~/notes/todo.txt",
            ts_offset(now, -skew),
        ),
        signed_receipt(
            "grant-hour",
            "sess-test",
            ActionClass::FileRead,
            "~/notes/todo.txt",
            ts_offset(now, skew),
        ),
    ];

    for bad in rejected_cases {
        let (status, reply) = post(
            &app,
            a.request(
                PUSH_BATCH_PATH,
                &next_window(&state, &a.id, json!({"deviceId": a.id, "receipts": [bad]})),
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
        let guard = state.inner.read().await;
        assert!(guard.receipts.is_empty());
        assert_eq!(guard.grants[0].remaining_uses, Some(1));
        assert_eq!(guard.grants[1].remaining_uses, Some(2));
    }

    let ok_digest = signed_receipt(
        "grant-sess",
        "sess-test",
        ActionClass::Exec,
        &receipt_target_fingerprint("git diff"),
        now,
    );
    let ok_hour_other_session = signed_receipt(
        "grant-hour",
        "sess-other",
        ActionClass::FileRead,
        "~/notes/todo.txt",
        now,
    );
    let (status, reply) = post(
        &app,
        a.request(
            PUSH_BATCH_PATH,
            &next_window(
                &state,
                &a.id,
                json!({"deviceId": a.id, "receipts": [ok_digest, ok_hour_other_session]}),
            ),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let guard = state.inner.read().await;
    assert_eq!(guard.receipts.len(), 2);
    assert_eq!(guard.grants[1].remaining_uses, Some(1));
}

#[tokio::test]
async fn post_rotation_k2_ingest_accepts_prerotation_k1_receipt_retries_and_preserves_provenance() {
    use grdr_model::{ActionAttempt, ProvenanceSource, proto_conv::attempt_to_proto};
    use grdr_wire::device_request::{
        NEXT_DEVICE_KEY_DOMAIN, PUSH_BATCH_PATH, ROTATE_DEVICE_KEY_PATH, next_device_key_payload,
    };

    let dir = std::env::temp_dir().join(format!("grdr-rotate-retry-{}", uuid::Uuid::now_v7()));
    let open = || {
        crate::fleet_key::ensure_online_keys(&dir);
        AppState::init(crate::store::StorageBackend::Disk(dir.clone()), false).unwrap()
    };

    let state = open();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    a.enrol(&app, &state, "a").await;

    let mut r1 = receipt(&a.id, None);
    r1.control_point = grdr_model::ControlPoint::Sensor;
    a.key.sign_receipt(&mut r1).unwrap();
    let attempt1 = ActionAttempt {
        id: r1.attempt_id.clone(),
        session_id: r1.session_id.clone(),
        device_id: a.id.clone(),
        device_name: "a".into(),
        agent_name: r1.agent_name.clone(),
        action_class: r1.action_class,
        control_point: r1.control_point,
        target: r1.target.clone(),
        timestamp: r1.decided_at,
        ..Default::default()
    };
    let (status, reply) = post(
        &app,
        a.request(
            PUSH_BATCH_PATH,
            &next_window(
                &state,
                &a.id,
                json!({
                    "deviceId": a.id,
                    "attempts": [attempt_to_proto(&attempt1)],
                    "receipts": [r1],
                }),
            ),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    let mut r_buffered = receipt(&a.id, None);
    r_buffered.control_point = grdr_model::ControlPoint::Sensor;
    a.key.sign_receipt(&mut r_buffered).unwrap();
    let attempt2 = ActionAttempt {
        id: r_buffered.attempt_id.clone(),
        session_id: r_buffered.session_id.clone(),
        device_id: a.id.clone(),
        device_name: "a".into(),
        agent_name: r_buffered.agent_name.clone(),
        action_class: r_buffered.action_class,
        control_point: r_buffered.control_point,
        target: r_buffered.target.clone(),
        timestamp: r_buffered.decided_at,
        ..Default::default()
    };

    let k2 = TestEndpoint::with_key(&state, test_key("k2"), a.id.clone());
    let k2_info = k2
        .key
        .public_info_for(&grdr_model::KeyPurpose::DEVICE_REPORTED);
    let payload = next_device_key_payload(
        state.fleet_replies.deployment_id(),
        &a.id,
        a.key.key_id(),
        &k2_info,
    )
    .unwrap();
    assert_eq!(
        post(
            &app,
            a.request(
                ROTATE_DEVICE_KEY_PATH,
                &json!({
                    "deviceId": a.id,
                    "newKey": k2_info,
                    "oldKeySignatureB64": a.key.sign_bytes(NEXT_DEVICE_KEY_DOMAIN, &payload),
                    "newKeySignatureB64": k2.key.sign_bytes(NEXT_DEVICE_KEY_DOMAIN, &payload),
                }),
                None,
            ),
        )
        .await
        .0,
        StatusCode::OK
    );

    let (status, reply) = post(
        &app,
        k2.request(
            PUSH_BATCH_PATH,
            &next_window(&state, &k2.id, json!({"deviceId": a.id, "receipts": [r1]})),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    let (status, reply) = post(
        &app,
        k2.request(
            PUSH_BATCH_PATH,
            &next_window(
                &state,
                &k2.id,
                json!({
                    "deviceId": a.id,
                    "attempts": [attempt_to_proto(&attempt2)],
                    "receipts": [r_buffered],
                }),
            ),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    let detail = state.session_detail("sess-test").await.unwrap();
    assert_eq!(detail.receipts.len(), 2);
    assert!(
        detail
            .receipts
            .iter()
            .all(|item| item.signature_verified == Some(true))
    );
    assert!(
        detail
            .attempts
            .iter()
            .all(|attempt| attempt.provenance == ProvenanceSource::Observed)
    );
    drop(app);
    drop(state);

    let state = open();
    let detail = state.session_detail("sess-test").await.unwrap();
    assert_eq!(detail.receipts.len(), 2);
    assert!(
        detail
            .receipts
            .iter()
            .all(|item| item.signature_verified == Some(true))
    );
    assert!(
        detail
            .attempts
            .iter()
            .all(|attempt| attempt.provenance == ProvenanceSource::Observed)
    );
    drop(state);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn enrol_device_rejects_replayed_nonce() {
    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = crate::routes::build_router(state.clone(), None);
    let key = deployment_key(&state, 2).await;
    let a = TestEndpoint::named(&state, "a");

    let body_a = serde_json::to_vec(&a.report("a")).unwrap();
    let reused_nonce = grdr_wire::generate_nonce().unwrap();
    let proof_a = a
        .signer
        .sign_enrolment(
            &format!("https://{HOST}{ENROL_DEVICE_PATH}"),
            &body_a,
            Timestamp::now().as_second(),
            &reused_nonce,
            &key.plaintext_token,
        )
        .unwrap();
    assert_eq!(
        post(
            &app,
            request_with_proof(
                ENROL_DEVICE_PATH,
                body_a,
                &proof_a,
                Some(&key.plaintext_token)
            ),
        )
        .await
        .0,
        StatusCode::OK
    );

    assert_eq!(
        console(
            &app,
            REVOKE_DEVICE,
            "test-console-token",
            &json!({"deviceId": a.id}),
        )
        .await,
        StatusCode::OK
    );
    let replacement = TestEndpoint::with_key(&state, test_key("replacement-nonce"), a.id.clone());
    let replacement_report = replacement.report("replacement");
    assert_eq!(
        console(
            &app,
            REENROL_DEVICE,
            "test-console-token",
            &json!({"deviceId": a.id, "replacementKey": replacement_report["devicePublicKey"]}),
        )
        .await,
        StatusCode::OK
    );

    let body_r = serde_json::to_vec(&replacement_report).unwrap();
    let replay_proof = replacement
        .signer
        .sign_enrolment(
            &format!("https://{HOST}{ENROL_DEVICE_PATH}"),
            &body_r,
            Timestamp::now().as_second(),
            &reused_nonce,
            &key.plaintext_token,
        )
        .unwrap();
    assert_eq!(
        post(
            &app,
            request_with_proof(
                ENROL_DEVICE_PATH,
                body_r.clone(),
                &replay_proof,
                Some(&key.plaintext_token),
            ),
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let keys_before = state.deployment_keys(crate::auth::DEFAULT_TENANT).unwrap();
    assert_eq!(keys_before[0].used_count, 1);

    let fresh_proof = replacement
        .signer
        .sign_enrolment(
            &format!("https://{HOST}{ENROL_DEVICE_PATH}"),
            &body_r,
            Timestamp::now().as_second(),
            &grdr_wire::generate_nonce().unwrap(),
            &key.plaintext_token,
        )
        .unwrap();
    assert_eq!(
        post(
            &app,
            request_with_proof(
                ENROL_DEVICE_PATH,
                body_r,
                &fresh_proof,
                Some(&key.plaintext_token),
            ),
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn device_routes_throttle_unauthenticated_flood_without_evicting_authenticated_denials() {
    let state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    a.enrol(&app, &state, "a").await;

    let mut wrong_body = a.report("a");
    wrong_body["deviceId"] = json!("dev-mismatched");
    assert_eq!(
        post(&app, a.request(CHECKIN_PATH, &wrong_body, None))
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    let limit = state
        .limits
        .server
        .rest
        .rate_limit_default_per_min
        .saturating_add(state.limits.server.rest.rate_limit_burst) as usize;
    for _ in 0..limit {
        let req = Request::post(CHECKIN_PATH)
            .header("host", HOST)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(post(&app, req).await.0, StatusCode::UNAUTHORIZED);
    }

    let throttled = Request::post(CHECKIN_PATH)
        .header("host", HOST)
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    assert_eq!(post(&app, throttled).await.0, StatusCode::TOO_MANY_REQUESTS);

    let guard = state.inner.read().await;
    assert!(
        guard
            .audit
            .iter()
            .any(|entry| entry.kind == "device.checkin_denied" && entry.actor == "device")
    );
}

#[tokio::test]
async fn enrolment_rollback_removes_orphan_inventory_row_on_audit_failure() {
    let dir = std::env::temp_dir().join(format!("grdr-b1-rollback-{}", uuid::Uuid::now_v7()));
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(crate::store::StorageBackend::Disk(dir.clone()), false).unwrap();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    let key = deployment_key(&state, 1).await;

    state.kv.delete("server_state", "audit").unwrap();
    state
        .kv
        .put(
            "server_state",
            "audit",
            crate::store::kv::Expect::Any,
            &"corrupt-audit-payload",
        )
        .unwrap();

    let (status, reply) = post(
        &app,
        a.request(
            ENROL_DEVICE_PATH,
            &a.report("a"),
            Some(&key.plaintext_token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{reply}");

    let stored = state
        .storage
        .as_ref()
        .unwrap()
        .inventory_device(&a.id)
        .unwrap();
    assert!(stored.is_none(), "orphan inventory row left after rollback");
    let keys = state.deployment_keys(crate::auth::DEFAULT_TENANT).unwrap();
    assert_eq!(keys[0].used_count, 0);

    state.kv.delete("server_state", "audit").unwrap();
    let (status, reply) = post(
        &app,
        a.request(
            ENROL_DEVICE_PATH,
            &a.report("a"),
            Some(&key.plaintext_token),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(
        state
            .storage
            .as_ref()
            .unwrap()
            .inventory_device(&a.id)
            .unwrap()
            .is_some()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ingest_dedup_survives_500_event_eviction_and_connect_enforces_max_batch_events() {
    use grdr_model::GrantScope;
    use grdr_wire::device_request::PUSH_BATCH_PATH;

    let dir = std::env::temp_dir().join(format!("grdr-dedup-500-{}", uuid::Uuid::now_v7()));
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(crate::store::StorageBackend::Disk(dir.clone()), false).unwrap();
    let app = crate::routes::build_router(state.clone(), None);
    let a = TestEndpoint::named(&state, "a");
    let b = TestEndpoint::named(&state, "b");
    a.enrol(&app, &state, "a").await;
    b.enrol(&app, &state, "b").await;

    let now = Timestamp::now();
    let session_grant = signed_grant_with(
        &state,
        &a.id,
        "grant-session-2uses",
        GrantScope::Session,
        ts_offset(now, -60),
        None,
        Some(2),
    );
    state.inner.write().await.grants = vec![session_grant];
    state.persist_store(&*state.inner.read().await).unwrap();

    let mut r_grant = receipt(&a.id, Some("grant-session-2uses"));
    r_grant.decided_at = now;
    a.key.sign_receipt(&mut r_grant).unwrap();
    let (status, reply) = post(
        &app,
        a.request(
            PUSH_BATCH_PATH,
            &next_window(
                &state,
                &a.id,
                json!({"deviceId": a.id, "receipts": [r_grant]}),
            ),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(state.inner.read().await.grants[0].remaining_uses, Some(1));

    let mut filler = Vec::with_capacity(520);
    for idx in 0..520 {
        let mut r = receipt(&b.id, None);
        r.receipt_id = format!("rcpt-fill-{idx}");
        r.attempt_id = format!("att-fill-{idx}");
        b.key.sign_receipt(&mut r).unwrap();
        filler.push(r);
    }
    let (status, reply) = post(
        &app,
        b.request(
            PUSH_BATCH_PATH,
            &next_window(&state, &b.id, json!({"deviceId": b.id, "receipts": filler})),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");

    drop(app);
    drop(state);
    let reopened = AppState::init(crate::store::StorageBackend::Disk(dir.clone()), false).unwrap();
    let reopened_app = crate::routes::build_router(reopened.clone(), None);
    let (status, reply) = post(
        &reopened_app,
        a.request(
            PUSH_BATCH_PATH,
            &next_window(
                &reopened,
                &a.id,
                json!({"deviceId": a.id, "receipts": [r_grant]}),
            ),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(
        reopened.inner.read().await.grants[0].remaining_uses,
        Some(1),
        "spooled retry after >500 global events must not re-consume grant"
    );

    let over_limit = reopened
        .limits
        .server
        .rest
        .max_batch_events
        .saturating_add(1);
    let too_many: Vec<_> = (0..over_limit)
        .map(|_| serde_json::json!({ "id": "a", "deviceId": a.id }))
        .collect();
    let (status, _) = post(
        &reopened_app,
        a.request(
            PUSH_BATCH_PATH,
            &next_window(
                &reopened,
                &a.id,
                json!({"deviceId": a.id, "attempts": too_many, "receipts": []}),
            ),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn audit_endpoint_preserves_concurrent_in_memory_audit_entries() {
    let dir = std::env::temp_dir().join(format!("grdr-audit-merge-{}", uuid::Uuid::now_v7()));
    crate::fleet_key::ensure_online_keys(&dir);
    let state = AppState::init(crate::store::StorageBackend::Disk(dir.clone()), false).unwrap();
    state
        .audit_endpoint("device.seed", "a", "a", "seed")
        .await
        .unwrap();
    state.inner.write().await.audit.insert(
        0,
        grdr_model::AuditEntry {
            id: "aud-concurrent-mem".into(),
            timestamp: Timestamp::now(),
            kind: "policy.rule.mode_updated".into(),
            actor: "console-admin".into(),
            summary: "concurrent in-memory mutation".into(),
            target: "rule-1".into(),
            org_id: None,
            policy_change: None,
        },
    );
    state
        .audit_endpoint("device.after", "a", "a", "after")
        .await
        .unwrap();
    let guard = state.inner.read().await;
    assert!(guard.audit.iter().any(|e| e.id == "aud-concurrent-mem"));
    assert!(guard.audit.iter().any(|e| e.kind == "device.after"));
    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn trusted_proxy_isolates_client_ips_and_ingest_bypasses_enrolment_hourly_cap() {
    use axum::extract::ConnectInfo;
    use grdr_wire::device_request::PUSH_BATCH_PATH;
    use std::net::SocketAddr;

    let mut state = AppState::init(crate::store::StorageBackend::Memory, false)
        .unwrap()
        .with_placed_fleet_key();
    let mut limits = (*state.limits).clone();
    limits.server.enrolment.default_rate_per_hour = 2;
    state.limits = std::sync::Arc::new(limits);

    let security = crate::auth::ServerSecurityConfig {
        api_token: Some("test-console-token".into()),
        operator_token: Some("test-operator-token".into()),
        enroll_token: Some("test-enroll-token".into()),
        trusted_proxies: vec!["10.0.0.0/8".into()],
        ..Default::default()
    };
    let app = crate::routes::build_console_router_with_security(state.clone(), None, security);
    let a = TestEndpoint::named(&state, "a");
    a.enrol(&app, &state, "a").await;

    let proxy_addr: SocketAddr = "10.0.0.5:44321".parse().unwrap();
    let untrusted_addr: SocketAddr = "203.0.113.7:44321".parse().unwrap();
    let unauth_limit = state
        .limits
        .server
        .rest
        .rate_limit_default_per_min
        .saturating_add(state.limits.server.rest.rate_limit_burst) as usize;

    for _ in 0..unauth_limit {
        let mut req = Request::post(CHECKIN_PATH)
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-forwarded-for", "198.51.100.9, 10.0.0.2")
            .body(Body::from("{}"))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(proxy_addr));
        assert_eq!(post(&app, req).await.0, StatusCode::UNAUTHORIZED);
    }

    let mut blocked_req = Request::post(CHECKIN_PATH)
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("x-forwarded-for", "198.51.100.9")
        .body(Body::from("{}"))
        .unwrap();
    blocked_req.extensions_mut().insert(ConnectInfo(proxy_addr));
    assert_eq!(
        post(&app, blocked_req).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    let mut valid_behind_proxy = a.request(CHECKIN_PATH, &a.report("ok"), None);
    valid_behind_proxy
        .headers_mut()
        .insert("x-forwarded-for", "198.51.100.2, 10.0.0.2".parse().unwrap());
    valid_behind_proxy
        .extensions_mut()
        .insert(ConnectInfo(proxy_addr));
    assert_eq!(post(&app, valid_behind_proxy).await.0, StatusCode::OK);

    for _ in 0..unauth_limit {
        let mut spoofed = Request::post(CHECKIN_PATH)
            .header("host", HOST)
            .header("content-type", "application/json")
            .header("x-forwarded-for", "198.51.100.55")
            .body(Body::from("{}"))
            .unwrap();
        spoofed.extensions_mut().insert(ConnectInfo(untrusted_addr));
        assert_eq!(post(&app, spoofed).await.0, StatusCode::UNAUTHORIZED);
    }
    let mut spoofed_rotated = Request::post(CHECKIN_PATH)
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("x-forwarded-for", "198.51.100.88")
        .body(Body::from("{}"))
        .unwrap();
    spoofed_rotated
        .extensions_mut()
        .insert(ConnectInfo(untrusted_addr));
    assert_eq!(
        post(&app, spoofed_rotated).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );

    for _ in 0..4 {
        let req = a.request(
            PUSH_BATCH_PATH,
            &next_window(
                &state,
                &a.id,
                json!({"deviceId": a.id, "attempts": [], "receipts": []}),
            ),
            None,
        );
        assert_eq!(post(&app, req).await.0, StatusCode::OK);
    }
}
