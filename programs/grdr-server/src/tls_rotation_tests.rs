// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A new key behind the device listener's certificate is served only after the devices that pin
//! the server accept it, or after an Operator approves the switch (#348).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use grdr_crypto::FipsStartupMode;
use grdr_proto::api::operator::{
    ApproveServerCertificateSwitchResponse, GetServerCertificateRotationResponse,
    ServerCertificateRotation,
};
use grdr_wire::checkin_reply::decode_checkin_reply;
use grdr_wire::device_request::CHECKIN_PATH;
use rcgen::{Certificate, ExtendedKeyUsagePurpose, KeyPair};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tower::ServiceExt as _;

use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
use crate::device_auth_tests::{TestEndpoint, post};
use crate::routes;
use crate::store::tls_pins::run_server_certificate_gate;
use crate::store::{AppState, StorageBackend};
use crate::tls_listener::Transport;
use crate::tls_rotation::CertificateKey;
use crate::tls_tests::{HOST, TestFiles, bind, issuer, leaf, open_tls};

const CONSOLE_TOKEN: &str = "rotation-console-token";
const OPERATOR_TOKEN: &str = "rotation-operator-token";
const ROTATION_RPC: &str = "/grdr.operator.v1alpha1.OperatorService/GetServerCertificateRotation";
const APPROVE_RPC: &str = "/grdr.operator.v1alpha1.OperatorService/ApproveServerCertificateSwitch";

struct PinnedServer {
    files: TestFiles,
    state: AppState,
    app: Router,
    address: std::net::SocketAddr,
    roots: RootCertStore,
    tasks: Vec<JoinHandle<()>>,
}

impl PinnedServer {
    async fn start(
        ca: &rcgen::CertifiedIssuer<'_, KeyPair>,
        first: &(Certificate, KeyPair),
    ) -> Self {
        let files = TestFiles::new();
        let state = AppState::init(StorageBackend::Memory, false).expect("state");
        let (tcp, address) = bind().await;
        let transport = Transport::configure(
            address,
            Some(files.write("tls.crt", first.0.pem())),
            Some(files.write("tls.key", first.1.serialize_pem())),
            None,
            Some(ServerName::try_from(HOST).expect("server name")),
            None,
            FipsStartupMode::BestEffort,
        )
        .expect("TLS")
        .with_rotation(Arc::clone(&state.tls_rotation));
        let listener = Router::new().route("/", get(|| async { StatusCode::NO_CONTENT }));
        let serve = tokio::spawn(async move {
            let _ = transport.serve(tcp, listener, "console").await;
        });
        let gate = tokio::spawn(run_server_certificate_gate(state.clone()));
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).expect("root store");
        let app = routes::build_router(state.clone(), None);
        Self {
            files,
            state,
            app,
            address,
            roots,
            tasks: vec![serve, gate],
        }
    }

    fn install(&self, next: &(Certificate, KeyPair)) {
        self.files.write("tls.key", next.1.serialize_pem());
        self.files.write("tls.crt", next.0.pem());
    }

    async fn served(&self) -> Vec<u8> {
        let stream = open_tls(self.address, &self.roots).await;
        stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| cert.as_ref().to_vec())
            .expect("server certificate")
    }

    async fn wait_until_served(&self, cert: &Certificate) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.served().await != cert.der().as_ref() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the server switched to the new certificate");
    }

    async fn wait_until_waiting(&self, pin: &str) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self.state.tls_rotation.next_pin().as_deref() != Some(pin) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the new certificate waits to be served");
    }

    async fn enrol(&self, name: &str) -> TestEndpoint {
        let endpoint = TestEndpoint::named(&self.state, name);
        endpoint.enrol(&self.app, &self.state, name).await;
        endpoint
    }

    /// Checks in reporting the pins the device enforces and returns the pins the reply publishes.
    async fn check_in(&self, device: &TestEndpoint, pins: &[&str]) -> Vec<String> {
        let (status, body) = self.check_in_raw(device, json!(pins)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        decode_checkin_reply(&serde_json::to_vec(&body).expect("reply bytes"))
            .expect("reply")
            .tls_pins
    }

    async fn check_in_raw(&self, device: &TestEndpoint, pins: Value) -> (StatusCode, Value) {
        let mut report = device.report("rotation");
        report["tlsPins"] = pins;
        post(&self.app, device.request(CHECKIN_PATH, &report, None)).await
    }
}

impl Drop for PinnedServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn server_leaf(ca: &rcgen::CertifiedIssuer<'_, KeyPair>) -> (Certificate, KeyPair) {
    leaf(ca, HOST, ExtendedKeyUsagePurpose::ServerAuth)
}

fn pin(cert: &(Certificate, KeyPair)) -> String {
    CertificateKey::of_leaf(cert.0.der()).expect("leaf").pin
}

fn operator_router(state: &AppState) -> Router {
    let mut principal_tokens = BTreeMap::new();
    principal_tokens.insert(
        OPERATOR_TOKEN.to_owned(),
        PrincipalIdentity {
            principal_id: "op-rotation@acme.example".to_owned(),
            tenant_id: "operator-realm".to_owned(),
            plane: AuthPlane::Operator,
            scopes: vec!["operator:*".into()],
            assurance: ConfirmAssertion::StepUpVerified,
        },
    );
    routes::build_operator_router_with_security(
        state.clone(),
        None,
        ServerSecurityConfig {
            api_token: Some(CONSOLE_TOKEN.into()),
            enroll_token: Some("rotation-enrol-token".into()),
            max_body_bytes: 1024 * 1024,
            principal_tokens,
            ..Default::default()
        },
    )
}

async fn operator_call(app: &Router, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header("connect-protocol-version", "1")
                .header("x-grdr-confirm", "confirmed")
                .body(Body::from(body.to_string()))
                .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn rotation_of(body: Value) -> ServerCertificateRotation {
    serde_json::from_value::<GetServerCertificateRotationResponse>(body)
        .expect("rotation response")
        .rotation
        .expect("rotation")
}

#[tokio::test]
async fn the_server_switches_its_key_only_after_every_pinning_device_confirms() {
    let ca = issuer("pinned fleet CA");
    let old = server_leaf(&ca);
    let new = server_leaf(&ca);
    let (old_pin, new_pin) = (pin(&old), pin(&new));
    let server = PinnedServer::start(&ca, &old).await;
    let laptop_a = server.enrol("rotation-a").await;
    let laptop_b = server.enrol("rotation-b").await;
    let unpinned = server.enrol("rotation-unpinned").await;

    assert_eq!(
        server.check_in(&laptop_a, &[&old_pin]).await,
        std::slice::from_ref(&old_pin)
    );
    assert_eq!(
        server.check_in(&laptop_b, &[&old_pin]).await,
        std::slice::from_ref(&old_pin)
    );
    server.check_in(&unpinned, &[]).await;

    server.install(&new);
    server.wait_until_waiting(&new_pin).await;
    let both = vec![old_pin.clone(), new_pin.clone()];
    assert_eq!(server.served().await, old.0.der().as_ref());
    assert_eq!(
        server.check_in(&laptop_a, &[&old_pin, &new_pin]).await,
        both
    );
    assert_eq!(server.check_in(&laptop_b, &[&old_pin]).await, both);

    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        server.served().await,
        old.0.der().as_ref(),
        "one pinning device has not confirmed, so the old key is still served"
    );
    let progress = server
        .state
        .server_certificate_rotation()
        .await
        .expect("progress");
    assert_eq!(
        (
            progress.pinning_devices,
            progress.confirmed_devices,
            progress.required_devices
        ),
        (2, 1, 2),
        "a device that does not pin is not waited for"
    );

    server.check_in(&laptop_b, &[&old_pin, &new_pin]).await;
    server.wait_until_served(&new.0).await;
    assert_eq!(
        server.check_in(&laptop_a, &[&old_pin, &new_pin]).await,
        std::slice::from_ref(&new_pin),
        "after the switch only the new key is published"
    );
    assert_eq!(server.state.tls_rotation.next_pin(), None);
}

#[tokio::test]
async fn an_operator_can_switch_before_the_last_device_confirms() {
    let ca = issuer("approved fleet CA");
    let old = server_leaf(&ca);
    let new = server_leaf(&ca);
    let (old_pin, new_pin) = (pin(&old), pin(&new));
    let server = PinnedServer::start(&ca, &old).await;
    let laptop = server.enrol("rotation-offline").await;
    server.check_in(&laptop, &[&old_pin]).await;
    let operator = operator_router(&server.state);

    server.install(&new);
    server.wait_until_waiting(&new_pin).await;

    let (status, body) = operator_call(&operator, ROTATION_RPC, OPERATOR_TOKEN, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rotation = rotation_of(body);
    assert_eq!(rotation.serving_pin, old_pin);
    assert_eq!(rotation.next_pin, new_pin);
    assert_eq!(
        (
            rotation.pinning_devices,
            rotation.confirmed_devices,
            rotation.required_devices
        ),
        (1, 0, 1)
    );
    assert!(!rotation.switch_approved);

    let (status, _) = operator_call(&operator, ROTATION_RPC, CONSOLE_TOKEN, json!({})).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a Console credential has no route to the Operator plane"
    );
    let (status, _) = operator_call(
        &operator,
        APPROVE_RPC,
        OPERATOR_TOKEN,
        json!({ "nextPin": "c".repeat(64) }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PRECONDITION_FAILED,
        "only the waiting key can be approved"
    );
    assert_eq!(server.served().await, old.0.der().as_ref());

    let (status, body) = operator_call(
        &operator,
        APPROVE_RPC,
        OPERATOR_TOKEN,
        json!({ "nextPin": new_pin }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let approved = serde_json::from_value::<ApproveServerCertificateSwitchResponse>(body)
        .expect("approve response")
        .rotation
        .expect("rotation");
    assert!(approved.switch_approved);
    server.wait_until_served(&new.0).await;
    let audit = server.state.inner.read().await.audit.clone();
    assert!(
        audit.iter().any(
            |entry| entry.kind == "operator.server_certificate.switch_approved"
                && entry.target == new_pin
        ),
        "the approval is audited"
    );
}

#[tokio::test]
async fn a_check_in_with_malformed_or_too_many_pins_is_refused() {
    let ca = issuer("refusing fleet CA");
    let first = server_leaf(&ca);
    let server = PinnedServer::start(&ca, &first).await;
    let laptop = server.enrol("rotation-malformed").await;
    for pins in [
        json!(["not-a-pin"]),
        json!((0..64).map(|i| format!("{i:064x}")).collect::<Vec<_>>()),
    ] {
        let (status, body) = server.check_in_raw(&laptop, pins).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let progress = server
        .state
        .server_certificate_rotation()
        .await
        .expect("progress");
    assert_eq!(progress.pinning_devices, 0);
}
