// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A staged key behind the device listener's certificate is served only after the devices that
//! pin the server accept it, or after an Operator approves the switch (#348). The decision lives in
//! the shared store, so restarts and other replicas serve the same key.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use grdr_crypto::FipsStartupMode;
use grdr_ports::operator_namespaces::SERVER_TLS_ROTATION;
use grdr_proto::api::operator::{
    ApproveServerCertificateSwitchResponse, GetServerCertificateRotationResponse,
};
use grdr_wire::checkin_reply::decode_checkin_reply;
use grdr_wire::device_request::CHECKIN_PATH;
use rcgen::{Certificate, CertifiedIssuer, ExtendedKeyUsagePurpose, KeyPair};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tower::ServiceExt as _;

use crate::auth::{AuthPlane, ConfirmAssertion, PrincipalIdentity, ServerSecurityConfig};
use crate::device_auth_tests::{TestEndpoint, post};
use crate::routes;
use crate::store::{AppState, StorageBackend};
use crate::tls_identity::KeyPairFiles;
use crate::tls_listener::Transport;
use crate::tls_rotation::{CertificateKey, ServedKeys};
use crate::tls_tests::{HOST, TestFiles, bind, issuer, leaf, open_tls};

const CONSOLE_TOKEN: &str = "rotation-console-token";
const OPERATOR_TOKEN: &str = "rotation-operator-token";
const READER_TOKEN: &str = "rotation-reader-token";
const NO_STEP_UP_TOKEN: &str = "rotation-no-step-up-token";
const ROTATION_RPC: &str = "/grdr.operator.v1alpha1.OperatorService/GetServerCertificateRotation";
const APPROVE_RPC: &str = "/grdr.operator.v1alpha1.OperatorService/ApproveServerCertificateSwitch";

type Leaf = (Certificate, KeyPair);

/// One server replica: a device listener over the shared certificate files and its own state.
struct Replica {
    state: AppState,
    app: Router,
    address: std::net::SocketAddr,
    roots: RootCertStore,
    serve: JoinHandle<()>,
}

/// The certificate files every replica reads, as a mounted secret would provide them.
struct Files {
    dir: TestFiles,
}

impl Files {
    fn new(current: &Leaf) -> Self {
        let dir = TestFiles::new();
        dir.write("tls.crt", current.0.pem());
        dir.write("tls.key", current.1.serialize_pem());
        Self { dir }
    }

    fn stage(&self, next: &Leaf) {
        self.dir.write("next.key", next.1.serialize_pem());
        self.dir.write("next.crt", next.0.pem());
    }

    fn unstage(&self) {
        std::fs::remove_file(self.dir.path("next.crt")).expect("remove staged certificate");
        std::fs::remove_file(self.dir.path("next.key")).expect("remove staged key");
    }

    fn next(&self) -> KeyPairFiles {
        KeyPairFiles {
            cert: self.dir.path("next.crt"),
            key: self.dir.path("next.key"),
        }
    }

    fn current(&self) -> (PathBuf, PathBuf) {
        (self.dir.path("tls.crt"), self.dir.path("tls.key"))
    }
}

impl Replica {
    async fn start(ca: &CertifiedIssuer<'static, KeyPair>, files: &Files, state: AppState) -> Self {
        let (tcp, address) = bind().await;
        let (cert, key) = files.current();
        state.load_server_certificate_switch().expect("switch");
        let transport = Transport::configure(
            address,
            Some(cert),
            Some(key),
            None,
            Some(ServerName::try_from(HOST).expect("server name")),
            None,
            FipsStartupMode::BestEffort,
        )
        .expect("TLS")
        .with_rotation(Arc::clone(&state.tls_rotation), Some(files.next()))
        .expect("staged TLS");
        let listener = Router::new().route("/", get(|| async { StatusCode::NO_CONTENT }));
        let serve = tokio::spawn(async move {
            let _ = transport
                .serve(tcp, listener, "console", std::future::pending())
                .await;
        });
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).expect("root store");
        let app = routes::build_router(state.clone(), None);
        Self {
            state,
            app,
            address,
            roots,
            serve,
        }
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
        .expect("the listener serves the expected certificate");
    }

    async fn wait_until_staged(&self, pin: &str) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while self
                .state
                .tls_rotation
                .staged()
                .map(|(_, next)| next)
                .as_deref()
                != Some(pin)
            {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("the new certificate is staged");
    }

    async fn wait_until_single(&self) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !matches!(self.state.tls_rotation.keys(), Some(ServedKeys::Single(_))) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("nothing is staged any more");
    }

    fn refresh(&self) {
        self.state
            .refresh_server_certificate_gate()
            .expect("gate refresh");
    }

    fn progress(&self) -> (u64, u64, u64, u64) {
        self.state.tls_rotation.forget_progress();
        let progress = self.state.server_certificate_rotation().expect("progress");
        (
            progress.pinning_devices,
            progress.confirmed_devices,
            progress.unreported_devices,
            progress.required_devices,
        )
    }

    async fn enrol(&self, name: &str) -> TestEndpoint {
        let endpoint = TestEndpoint::named(&self.state, name);
        endpoint.enrol(&self.app, &self.state, name).await;
        endpoint
    }

    /// Checks in reporting the published keys the device accepts; returns the published pins.
    async fn check_in(&self, device: &TestEndpoint, accepted: &[&str]) -> Vec<String> {
        let report = json!({ "pinning": true, "acceptedPins": accepted });
        let (status, body) = self.check_in_raw(device, Some(report)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        decode_checkin_reply(&serde_json::to_vec(&body).expect("reply bytes"))
            .expect("reply")
            .response
            .tls_pins
    }

    async fn check_in_raw(
        &self,
        device: &TestEndpoint,
        report: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut body = device.report("rotation");
        if let Some(report) = report {
            body["serverTls"] = report;
        }
        post(&self.app, device.request(CHECKIN_PATH, &body, None)).await
    }
}

impl Drop for Replica {
    fn drop(&mut self) {
        self.serve.abort();
    }
}

fn server_leaf(ca: &CertifiedIssuer<'_, KeyPair>) -> Leaf {
    leaf(ca, HOST, ExtendedKeyUsagePurpose::ServerAuth)
}

fn pin(cert: &Leaf) -> String {
    CertificateKey::of_leaf(cert.0.der()).expect("leaf").pin
}

fn memory() -> AppState {
    AppState::init(StorageBackend::Memory, false)
        .expect("state")
        .with_placed_fleet_key()
}

/// A store directory that successive server processes open, one at a time.
fn shared_store() -> (PathBuf, impl Fn() -> AppState) {
    let dir = std::env::temp_dir().join(format!("grdr-rotation-{}", uuid::Uuid::now_v7()));
    let open_dir = dir.clone();
    (dir, move || {
        crate::fleet_key::ensure_online_keys(&open_dir);
        AppState::init(StorageBackend::Disk(open_dir.clone()), false).expect("state")
    })
}

fn principal(roles: &[&str], assurance: ConfirmAssertion) -> PrincipalIdentity {
    PrincipalIdentity {
        principal_id: "op-rotation@acme.example".to_owned(),
        tenant_id: "operator-realm".to_owned(),
        plane: AuthPlane::Operator,
        kind: crate::auth::PrincipalKind::ServiceAccount,
        roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        assurance,
    }
}

fn operator_router(state: &AppState) -> Router {
    let principal_tokens = BTreeMap::from([
        (
            OPERATOR_TOKEN.to_owned(),
            principal(&["platform-operator"], ConfirmAssertion::StepUpVerified),
        ),
        (
            READER_TOKEN.to_owned(),
            principal(&["platform-observer"], ConfirmAssertion::StepUpVerified),
        ),
        (
            NO_STEP_UP_TOKEN.to_owned(),
            principal(&["platform-operator"], ConfirmAssertion::None),
        ),
    ]);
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

async fn operator_call(
    app: &Router,
    path: &str,
    token: &str,
    confirm: bool,
    body: Value,
) -> (StatusCode, Value) {
    let auth_header = format!("Bearer {token}");
    let raw = body.to_string();
    let confirm_hdrs = if confirm {
        let src = crate::confirm::test_support::pair_headers(&[
            ("authorization", &auth_header),
            ("content-type", "application/json"),
            ("connect-protocol-version", "1"),
        ]);
        crate::confirm::test_support::preview_confirm_headers(
            app,
            axum::http::Method::POST,
            path,
            &src,
            raw.as_bytes(),
        )
        .await
    } else {
        Vec::new()
    };
    let mut request = Request::post(path)
        .header(header::AUTHORIZATION, auth_header)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    for (k, v) in confirm_hdrs {
        request = request.header(k, v);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(raw)).expect("request"))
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

#[tokio::test]
async fn the_server_switches_its_key_only_after_every_pinning_device_confirms() {
    let ca = issuer("pinned fleet CA");
    let (old, new) = (server_leaf(&ca), server_leaf(&ca));
    let (old_pin, new_pin) = (pin(&old), pin(&new));
    let files = Files::new(&old);
    let server = Replica::start(&ca, &files, memory()).await;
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
    let report = json!({ "pinning": false, "acceptedPins": [] });
    let (status, body) = server.check_in_raw(&unpinned, Some(report)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    files.stage(&new);
    server.wait_until_staged(&new_pin).await;
    let both = vec![old_pin.clone(), new_pin.clone()];
    assert_eq!(
        server.check_in(&laptop_a, &[&old_pin, &new_pin]).await,
        both
    );
    assert_eq!(server.check_in(&laptop_b, &[&old_pin]).await, both);

    server.refresh();
    assert_eq!(
        server.served().await,
        old.0.der().as_ref(),
        "one pinning device has not confirmed, so the old key is still served"
    );
    assert_eq!(
        server.progress(),
        (2, 1, 0, 2),
        "a device that does not pin is not waited for"
    );
    let unconfirmed = server
        .state
        .server_certificate_rotation()
        .expect("progress")
        .unconfirmed;
    assert_eq!(unconfirmed.len(), 1);
    assert_eq!(
        unconfirmed.first().map(|d| d.device_id.as_str()),
        Some(laptop_b.id.as_str())
    );

    server.check_in(&laptop_b, &[&old_pin, &new_pin]).await;
    server.refresh();
    server.wait_until_served(&new.0).await;
    assert_eq!(
        server.check_in(&laptop_a, &[&old_pin, &new_pin]).await,
        std::slice::from_ref(&new_pin),
        "after the switch only the new key is published"
    );
    assert_eq!(server.state.tls_rotation.staged(), None);
}

#[tokio::test]
async fn a_restart_while_a_key_waits_keeps_the_old_key_and_a_decided_switch_survives_it() {
    let ca = issuer("restarted fleet CA");
    let (old, new) = (server_leaf(&ca), server_leaf(&ca));
    let (old_pin, new_pin) = (pin(&old), pin(&new));
    let files = Files::new(&old);
    let (dir, open) = shared_store();
    let server = Replica::start(&ca, &files, open()).await;
    let laptop = server.enrol("rotation-restart").await;
    server.check_in(&laptop, &[&old_pin]).await;
    files.stage(&new);
    server.wait_until_staged(&new_pin).await;
    drop(server);

    let restarted = Replica::start(&ca, &files, open()).await;
    assert_eq!(
        restarted.served().await,
        old.0.der().as_ref(),
        "a restarted server keeps the old key while the device has not confirmed"
    );
    assert_eq!(
        restarted.state.tls_rotation.published_pins(),
        vec![old_pin.clone(), new_pin.clone()]
    );
    assert_eq!(restarted.progress(), (1, 0, 0, 1));

    restarted.check_in(&laptop, &[&old_pin, &new_pin]).await;
    restarted.refresh();
    restarted.wait_until_served(&new.0).await;
    drop(restarted);

    let again = Replica::start(&ca, &files, open()).await;
    assert_eq!(
        again.served().await,
        new.0.der().as_ref(),
        "a restart after the switch keeps serving the new key"
    );
    assert_eq!(again.state.tls_rotation.published_pins(), vec![new_pin]);
    drop(again);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_replacement_server_counts_the_same_devices_and_switches() {
    // One server writes a store at a time, so a replacement (an upgrade or a reschedule)
    // must reach the same rotation decision from the store alone.
    let ca = issuer("replicated fleet CA");
    let (old, new) = (server_leaf(&ca), server_leaf(&ca));
    let (old_pin, new_pin) = (pin(&old), pin(&new));
    let files = Files::new(&old);
    let (dir, open) = shared_store();
    let first = Replica::start(&ca, &files, open()).await;
    let laptop_a = first.enrol("rotation-replica-a").await;
    let laptop_b = first.enrol("rotation-replica-b").await;
    files.stage(&new);
    first.wait_until_staged(&new_pin).await;
    first.check_in(&laptop_a, &[&old_pin, &new_pin]).await;
    first.check_in(&laptop_b, &[&old_pin]).await;
    first.refresh();
    let counted = first.progress();
    drop(first);

    let second = Replica::start(&ca, &files, open()).await;
    second.wait_until_staged(&new_pin).await;
    second.refresh();
    assert_eq!(
        second.progress(),
        counted,
        "a server that never saw the devices counts the same"
    );
    assert_eq!(second.progress(), (2, 1, 0, 2));
    assert_eq!(second.served().await, old.0.der().as_ref());

    second.check_in(&laptop_b, &[&old_pin, &new_pin]).await;
    second.refresh();
    second.wait_until_served(&new.0).await;
    drop(second);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn revoked_devices_are_not_waited_for_and_unreported_ones_are() {
    let ca = issuer("revoking fleet CA");
    let (old, new) = (server_leaf(&ca), server_leaf(&ca));
    let (old_pin, new_pin) = (pin(&old), pin(&new));
    let files = Files::new(&old);
    let server = Replica::start(&ca, &files, memory()).await;
    let lost = server.enrol("rotation-lost").await;
    let silent = server.enrol("rotation-silent").await;
    server.check_in(&lost, &[&old_pin]).await;
    let (status, body) = server.check_in_raw(&silent, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    files.stage(&new);
    server.wait_until_staged(&new_pin).await;

    server.refresh();
    assert_eq!(
        server.progress(),
        (1, 0, 1, 2),
        "a device that never reported counts as one that must confirm"
    );

    server
        .state
        .revoke_endpoint(crate::auth::DEFAULT_TENANT, &lost.id)
        .await
        .expect("revoke");
    server.refresh();
    assert_eq!(
        server.progress(),
        (0, 0, 1, 1),
        "a revoked device is not waited for"
    );
    assert_eq!(server.served().await, old.0.der().as_ref());

    let report = json!({ "pinning": false, "acceptedPins": [] });
    let (status, body) = server.check_in_raw(&silent, Some(report)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    server.refresh();
    server.wait_until_served(&new.0).await;
}

#[tokio::test]
async fn an_operator_with_step_up_can_switch_before_the_last_device_confirms() {
    let ca = issuer("approved fleet CA");
    let (old, new) = (server_leaf(&ca), server_leaf(&ca));
    let (old_pin, new_pin) = (pin(&old), pin(&new));
    let files = Files::new(&old);
    let server = Replica::start(&ca, &files, memory()).await;
    let laptop = server.enrol("rotation-offline").await;
    server.check_in(&laptop, &[&old_pin]).await;
    let operator = operator_router(&server.state);
    files.stage(&new);
    server.wait_until_staged(&new_pin).await;

    let (status, body) =
        operator_call(&operator, ROTATION_RPC, READER_TOKEN, false, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let progress = serde_json::from_value::<GetServerCertificateRotationResponse>(body)
        .expect("rotation response");
    let rotation = progress.rotation.expect("rotation");
    assert_eq!(
        (rotation.serving_pin.as_str(), rotation.next_pin.as_str()),
        (old_pin.as_str(), new_pin.as_str())
    );
    assert_eq!(
        (
            rotation.pinning_devices,
            rotation.confirmed_devices,
            rotation.required_devices
        ),
        (1, 0, 1)
    );
    assert!(!rotation.switch_approved);
    assert_eq!(
        progress
            .unconfirmed_devices
            .iter()
            .map(|d| d.device_id.as_str())
            .collect::<Vec<_>>(),
        [laptop.id.as_str()]
    );

    let approve = json!({ "nextPin": new_pin.to_ascii_uppercase() });
    for (token, confirm, expected, why) in [
        (
            CONSOLE_TOKEN,
            true,
            StatusCode::UNAUTHORIZED,
            "a Console credential has no route to the Operator plane",
        ),
        (
            READER_TOKEN,
            true,
            StatusCode::FORBIDDEN,
            "a platform observer cannot approve",
        ),
        (
            NO_STEP_UP_TOKEN,
            false,
            StatusCode::PRECONDITION_FAILED,
            "an unconfirmed request is refused",
        ),
        (
            NO_STEP_UP_TOKEN,
            true,
            StatusCode::BAD_REQUEST,
            "step-up verification is required",
        ),
    ] {
        let (status, body) =
            operator_call(&operator, APPROVE_RPC, token, confirm, approve.clone()).await;
        assert_eq!(status, expected, "{why}: {body}");
    }
    let (status, _) = operator_call(
        &operator,
        APPROVE_RPC,
        OPERATOR_TOKEN,
        true,
        json!({ "nextPin": "c".repeat(64) }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::PRECONDITION_FAILED,
        "only the staged key can be approved"
    );
    let (status, _) = operator_call(
        &operator,
        APPROVE_RPC,
        OPERATOR_TOKEN,
        true,
        json!({ "nextPin": "not-a-pin" }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a malformed key hash is invalid input"
    );
    assert_eq!(server.served().await, old.0.der().as_ref());
    assert!(
        server
            .state
            .operator_audit_entries()
            .expect("operator audit")
            .iter()
            .all(|entry| entry.kind != "operator.server_certificate.switch_approved")
    );

    let (status, body) = operator_call(&operator, APPROVE_RPC, OPERATOR_TOKEN, true, approve).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let approved = serde_json::from_value::<ApproveServerCertificateSwitchResponse>(body)
        .expect("approve response")
        .rotation
        .expect("rotation");
    assert!(
        approved.switch_approved,
        "upper-case hex names the same key"
    );
    server.wait_until_served(&new.0).await;
    let audit = server
        .state
        .operator_audit_entries()
        .expect("operator audit");
    assert!(
        audit.iter().any(
            |entry| entry.kind == "operator.server_certificate.switch_approved"
                && entry.target == new_pin
        ),
        "the approval is audited in the operator chain"
    );
    assert!(
        server
            .state
            .inner
            .read()
            .await
            .audit
            .iter()
            .all(|entry| !entry.kind.starts_with("operator.")),
        "the approval never reaches the tenant audit log"
    );
}

/// Reads the rotation over Connect GET, revalidating with `if_none_match` when given.
async fn read_rotation(app: &Router, if_none_match: Option<&str>) -> (StatusCode, String) {
    let mut request = Request::get(format!("{ROTATION_RPC}?encoding=json"))
        .header(header::AUTHORIZATION, format!("Bearer {READER_TOKEN}"));
    if let Some(tag) = if_none_match {
        request = request.header(header::IF_NONE_MATCH, tag);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let etag = response
        .headers()
        .get(header::ETAG)
        .and_then(|tag| tag.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    (response.status(), etag)
}

async fn approve_if_match(
    app: &Router,
    next_pin: &str,
    if_match: &str,
) -> (StatusCode, Value, String) {
    let auth_header = format!("Bearer {OPERATOR_TOKEN}");
    let raw = json!({ "nextPin": next_pin }).to_string();
    let src = crate::confirm::test_support::pair_headers(&[
        ("authorization", &auth_header),
        ("content-type", "application/json"),
        ("connect-protocol-version", "1"),
    ]);
    let confirm = crate::confirm::test_support::preview_confirm_headers(
        app,
        axum::http::Method::POST,
        APPROVE_RPC,
        &src,
        raw.as_bytes(),
    )
    .await;
    let mut request = Request::post(APPROVE_RPC)
        .header(header::AUTHORIZATION, auth_header)
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1")
        .header(header::IF_MATCH, if_match);
    for (k, v) in confirm {
        request = request.header(k, v);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(raw)).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let etag = response
        .headers()
        .get(header::ETAG)
        .and_then(|tag| tag.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        etag,
    )
}

#[tokio::test]
async fn an_approval_honours_if_match_and_changes_the_rotation_etag() {
    let ca = issuer("etag fleet CA");
    let (old, new) = (server_leaf(&ca), server_leaf(&ca));
    let (old_pin, new_pin) = (pin(&old), pin(&new));
    let files = Files::new(&old);
    let server = Replica::start(&ca, &files, memory()).await;
    let laptop = server.enrol("rotation-etag").await;
    server.check_in(&laptop, &[&old_pin]).await;
    let operator = operator_router(&server.state);
    files.stage(&new);
    server.wait_until_staged(&new_pin).await;

    let (status, before) = read_rotation(&operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!before.is_empty(), "the rotation read carries an ETag");
    let (status, _) = read_rotation(&operator, Some(&before)).await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);

    let (status, body, _) = approve_if_match(&operator, &new_pin, "\"0000000000000000-v0\"").await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a stale If-Match is refused: {body}"
    );
    assert!(
        !server
            .state
            .server_certificate_rotation()
            .expect("progress")
            .switch_approved
    );

    let (status, body, approved) = approve_if_match(&operator, &new_pin, &before).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, after) = read_rotation(&operator, Some(&before)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a cached read does not outlive the approval"
    );
    assert_ne!(after, before);
    assert_eq!(approved, after, "the approval returns the new ETag");
    let (status, body, _) = approve_if_match(&operator, &new_pin, &before).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the earlier ETag is stale: {body}"
    );

    let stored = |kv: &crate::store::kv::DurableKv| {
        kv.get::<Value>(SERVER_TLS_ROTATION, "switch")
            .expect("read switch")
            .is_some()
    };
    assert!(
        stored(&server.state.operator_kv),
        "the decision is operator state"
    );
    assert!(
        server
            .state
            .kv
            .get::<Value>(SERVER_TLS_ROTATION, "switch")
            .is_err(),
        "the tenant realm cannot reach the decision"
    );
}

#[tokio::test]
async fn removing_a_staged_key_withdraws_its_switch_so_staging_it_again_waits_again() {
    let ca = issuer("withdrawn fleet CA");
    let (old, new) = (server_leaf(&ca), server_leaf(&ca));
    let (old_pin, new_pin) = (pin(&old), pin(&new));
    let files = Files::new(&old);
    let server = Replica::start(&ca, &files, memory()).await;
    let laptop = server.enrol("rotation-withdrawn").await;
    server.check_in(&laptop, &[&old_pin]).await;
    let operator = operator_router(&server.state);
    files.stage(&new);
    server.wait_until_staged(&new_pin).await;
    let (status, body) = operator_call(
        &operator,
        APPROVE_RPC,
        OPERATOR_TOKEN,
        true,
        json!({ "nextPin": new_pin }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    server.wait_until_served(&new.0).await;

    files.unstage();
    server.wait_until_single().await;
    server.refresh();
    server.wait_until_served(&old.0).await;

    files.stage(&new);
    server.wait_until_staged(&new_pin).await;
    server.refresh();
    assert_eq!(
        server.served().await,
        old.0.der().as_ref(),
        "the earlier approval does not open the gate for the key staged again"
    );
    assert!(
        !server
            .state
            .server_certificate_rotation()
            .expect("progress")
            .switch_approved
    );
}

#[tokio::test]
async fn a_check_in_with_malformed_or_too_many_pins_is_refused() {
    let ca = issuer("refusing fleet CA");
    let first = server_leaf(&ca);
    let files = Files::new(&first);
    let server = Replica::start(&ca, &files, memory()).await;
    let laptop = server.enrol("rotation-malformed").await;
    for accepted in [
        json!(["not-a-pin"]),
        json!((0..64).map(|i| format!("{i:064x}")).collect::<Vec<_>>()),
    ] {
        let report = json!({ "pinning": true, "acceptedPins": accepted });
        let (status, body) = server.check_in_raw(&laptop, Some(report)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
}
