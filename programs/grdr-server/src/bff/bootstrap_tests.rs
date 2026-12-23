// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::http::{Method, StatusCode};
use grdr_crypto::{
    KeyFileScope, MAX_KEY_FILE_BYTES, read_verified_key_bytes, write_private_key_bytes,
};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::auth::{AuthPlane, ServerSecurityConfig};
use crate::bff::bootstrap_delivery::TOKEN_FILE;
use crate::bff::soft_passkey_tests::SoftPasskey;
use crate::routes;
use crate::store::{AppState, StorageBackend};

use super::*;

const OPERATOR: &str = "operator.example.test";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("grdr-bootstrap-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn token_file(&self) -> PathBuf {
        self.0.join(TOKEN_FILE)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn operator(delivery: Delivery) -> (AppState, Arc<Bff>) {
    let app = AppState::init(StorageBackend::Memory, false).unwrap();
    let bff = replica(&app, delivery);
    (app, bff)
}

/// Another server over the same store, as a second replica would be.
fn replica(app: &AppState, delivery: Delivery) -> Arc<Bff> {
    let mut bff = Bff::new(
        app.clone(),
        AuthPlane::Operator,
        format!("https://{OPERATOR}").parse().unwrap(),
    )
    .unwrap();
    bff.bootstrap = Some(delivery);
    Arc::new(bff)
}

fn replica_file(dir: &TempDir, host: &str) -> Delivery {
    Delivery::replica(dir.token_file(), host.into()).unwrap()
}

fn operator_router(app: AppState, bff: &Arc<Bff>) -> Router {
    routes::build_operator_router_with_security(
        app,
        None,
        ServerSecurityConfig {
            bff: Some(bff.clone()),
            ..Default::default()
        },
    )
}

fn terminal_token(bff: &Bff) -> Zeroizing<String> {
    match bff.bootstrap_notice().unwrap() {
        Some(Notice::Terminal { token, .. }) => token,
        _ => panic!("expected a newly printed token"),
    }
}

fn file_token(path: &Path) -> String {
    let bytes = read_verified_key_bytes(path, MAX_KEY_FILE_BYTES, KeyFileScope::User)
        .unwrap()
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn write_token(path: &Path, token: &str) {
    write_private_key_bytes(path, token.as_bytes(), KeyFileScope::User, true).unwrap();
}

fn shows_file(bff: &Bff) -> bool {
    matches!(bff.bootstrap_notice().unwrap(), Some(Notice::File { .. }))
}

fn names_replica(bff: &Bff) -> String {
    match bff.bootstrap_notice().unwrap() {
        Some(Notice::Replica { host, .. }) => host,
        _ => panic!("a replica without the token names the one that holds it"),
    }
}

fn expire(bff: &Bff) {
    let record = bff.kv.get::<Bootstrap>(bff.realm, SLOT).unwrap().unwrap();
    let Bootstrap::Available { digest, holder, .. } = record.value else {
        panic!("the bootstrap slot is still open");
    };
    let expired = Bootstrap::Available {
        digest,
        expires_at: Timestamp::now().as_second(),
        holder,
    };
    bff.kv
        .put(bff.realm, SLOT, Expect::Version(record.version), &expired)
        .unwrap();
}

async fn post(router: &Router, path: &str, cookie: &str, body: Value) -> Response {
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::HOST, OPERATOR)
        .header(header::ORIGIN, format!("https://{OPERATOR}"))
        .header(super::super::FETCH_SITE, "same-origin")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_string()))
        .unwrap();
    router.clone().oneshot(request).await.unwrap()
}

async fn start(router: &Router, token: &str) -> Response {
    post(
        router,
        "/auth/operator/bootstrap/start",
        "",
        json!({ "token": token }),
    )
    .await
}

fn flow_cookie(response: &Response) -> String {
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn refusal_code(response: Response) -> String {
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    body["code"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn an_expired_bootstrap_token_cannot_begin_enrolment() {
    let (app, bff) = operator(Delivery::Terminal);
    let token = terminal_token(&bff);
    let router = operator_router(app, &bff);
    expire(&bff);

    let response = start(&router, token.as_str()).await;
    assert_eq!(refusal_code(response).await, CODE_BOOTSTRAP_TOKEN);

    let wrong = sha256_hex(b"not the issued token");
    let response = start(&router, &wrong).await;
    assert_eq!(
        refusal_code(response).await,
        grdr_model::error::CODE_UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_enrolment_begun_before_expiry_cannot_finish_after_it() {
    let (app, bff) = operator(Delivery::Terminal);
    let token = terminal_token(&bff);
    let router = operator_router(app, &bff);
    let response = start(&router, token.as_str()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = flow_cookie(&response);
    let challenge: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65_536).await.unwrap()).unwrap();
    expire(&bff);

    let credential = json!({
        "id": "AAAA",
        "rawId": "AAAA",
        "type": "public-key",
        "response": { "attestationObject": "AAAA", "clientDataJSON": "AAAA" },
        "extensions": {},
    });
    let response = post(
        &router,
        "/auth/operator/bootstrap/finish",
        &cookie,
        json!({ "id": challenge["id"], "credential": credential }),
    )
    .await;
    assert_eq!(refusal_code(response).await, CODE_BOOTSTRAP_TOKEN);
    assert!(matches!(
        bff.kv
            .get::<Bootstrap>(bff.realm, SLOT)
            .unwrap()
            .unwrap()
            .value,
        Bootstrap::Available { .. }
    ));
}

#[tokio::test]
async fn startup_replaces_an_expired_bootstrap_token() {
    let (app, bff) = operator(Delivery::Terminal);
    let first = terminal_token(&bff);
    assert!(bff.bootstrap_notice().unwrap().is_none());
    expire(&bff);
    let second = terminal_token(&bff);
    assert_ne!(first.as_str(), second.as_str());

    let router = operator_router(app, &bff);
    let response = start(&router, first.as_str()).await;
    assert_eq!(
        refusal_code(response).await,
        grdr_model::error::CODE_UNAUTHORIZED
    );
    assert_eq!(
        start(&router, second.as_str()).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_state_directory_keeps_the_token_in_an_owner_only_file() {
    let dir = TempDir::new();
    let path = dir.token_file();
    let (app, bff) = operator(Delivery::LocalFile(path.clone()));

    let Some(Notice::File { path: shown, .. }) = bff.bootstrap_notice().unwrap() else {
        panic!("a state directory keeps the token out of the terminal");
    };
    assert_eq!(shown, path);
    let first = file_token(&path);

    let Some(Notice::File { path: shown, .. }) = bff.bootstrap_notice().unwrap() else {
        panic!("a restart points at the pending token again");
    };
    assert_eq!(shown, path);
    assert_eq!(file_token(&path), first);

    expire(&bff);
    assert!(shows_file(&bff));
    let second = file_token(&path);
    assert_ne!(first, second);

    let router = operator_router(app, &bff);
    let response = start(&router, &first).await;
    assert_eq!(
        refusal_code(response).await,
        grdr_model::error::CODE_UNAUTHORIZED
    );
    assert_eq!(start(&router, &second).await.status(), StatusCode::OK);
}

#[test]
fn a_lost_or_replaced_token_file_is_reissued_on_a_single_server() {
    let dir = TempDir::new();
    let path = dir.token_file();
    let (_app, bff) = operator(Delivery::LocalFile(path.clone()));
    assert!(shows_file(&bff));
    let first = file_token(&path);

    std::fs::remove_file(&path).unwrap();
    assert!(shows_file(&bff));
    let second = file_token(&path);
    assert_ne!(first, second);

    write_token(&path, &first);
    assert!(shows_file(&bff));
    let third = file_token(&path);
    assert_ne!(third, first);
    assert_ne!(third, second);
}

#[test]
fn replicas_name_the_one_holding_the_token_instead_of_a_stale_file() {
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let (app, pod_a) = operator(replica_file(&dir_a, "pod-a"));
    let pod_b = replica(&app, replica_file(&dir_b, "pod-b"));
    write_token(&dir_b.token_file(), "an-earlier-token");

    assert!(shows_file(&pod_a));
    let first = file_token(&dir_a.token_file());
    assert_eq!(names_replica(&pod_b), "pod-a");
    assert!(!dir_b.token_file().exists());
    assert_eq!(file_token(&dir_a.token_file()), first);

    std::fs::remove_file(dir_a.token_file()).unwrap();
    assert_eq!(names_replica(&pod_b), "pod-a");
    assert!(shows_file(&pod_a));
    assert_ne!(file_token(&dir_a.token_file()), first);

    expire(&pod_a);
    assert!(shows_file(&pod_b));
    assert_eq!(names_replica(&pod_a), "pod-b");
    assert!(!dir_a.token_file().exists());
}

#[tokio::test]
async fn registration_and_restart_remove_the_token_file() {
    let dir = TempDir::new();
    let path = dir.token_file();
    let (app, bff) = operator(Delivery::LocalFile(path.clone()));
    assert!(shows_file(&bff));
    let router = operator_router(app, &bff);

    let response = start(&router, &file_token(&path)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = flow_cookie(&response);
    let challenge: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65_536).await.unwrap()).unwrap();
    let credential = SoftPasskey::generate().registration_json(
        challenge["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap(),
        OPERATOR,
        &format!("https://{OPERATOR}"),
    );
    let response = post(
        &router,
        "/auth/operator/bootstrap/finish",
        &cookie,
        json!({ "id": challenge["id"], "credential": credential }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(!path.exists());

    write_token(&path, "a-leftover-token");
    assert!(bff.bootstrap_notice().unwrap().is_none());
    assert!(!path.exists());
}

#[test]
fn a_token_that_cannot_be_written_is_never_left_valid() {
    let dir = TempDir::new();
    let blocker = dir.0.join("not-a-directory");
    std::fs::write(&blocker, b"").unwrap();
    let (_app, bff) = operator(Delivery::LocalFile(blocker.join(TOKEN_FILE)));
    assert_eq!(bff.bootstrap_notice().err(), Some(Error::Unavailable));
    assert!(bff.kv.get::<Bootstrap>(bff.realm, SLOT).unwrap().is_none());
}

#[test]
fn only_a_loopback_listener_without_a_state_directory_prints_the_token() {
    let public: SocketAddr = "0.0.0.0:44444".parse().unwrap();
    let loopback: SocketAddr = "127.0.0.1:44444".parse().unwrap();
    let state = PathBuf::from("grdr-state");
    let host = || Some(String::from("grdr-server-0"));

    assert!(matches!(
        Delivery::for_listener(&StorageBackend::Memory, public, host()),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        Delivery::for_listener(&StorageBackend::Memory, loopback, host()),
        Ok(Delivery::Terminal)
    ));
    let disk = StorageBackend::Disk(state.clone());
    let shared = StorageBackend::Ha {
        postgres_dsn: Zeroizing::new(String::new()),
        operator_postgres_dsn: Zeroizing::new(String::new()),
        lake: grdr_server_config::ClusterLake::Dir(PathBuf::from("grdr-blobs")),
        state_dir: state.clone(),
    };
    for listen in [public, loopback] {
        assert!(matches!(
            Delivery::for_listener(&disk, listen, None),
            Ok(Delivery::LocalFile(path)) if path == state.join(TOKEN_FILE)
        ));
        assert!(matches!(
            Delivery::for_listener(&shared, listen, host()),
            Ok(Delivery::ReplicaFile { path, holder })
                if path == state.join(TOKEN_FILE) && holder.host == "grdr-server-0"
        ));
        assert!(matches!(
            Delivery::for_listener(&shared, listen, None),
            Err(Error::Invalid)
        ));
    }
}

fn version(bff: &Bff) -> u64 {
    bff.kv
        .get::<Bootstrap>(bff.realm, SLOT)
        .unwrap()
        .unwrap()
        .version
}

fn digest(bff: &Bff) -> String {
    match bff
        .kv
        .get::<Bootstrap>(bff.realm, SLOT)
        .unwrap()
        .unwrap()
        .value
    {
        Bootstrap::Available { digest, .. } => digest,
        Bootstrap::Enrolled(_) => panic!("the bootstrap slot is still open"),
    }
}

/// As if `watch` first saw the current record a whole lease ago.
fn lapse(bff: &Bff, watch: &mut lease::Watch) {
    let lease = Duration::from_secs(bff.app.limits.server.operator.bootstrap_holder_lease_s);
    watch.observed = Some((version(bff), Instant::now().checked_sub(lease).unwrap()));
}

fn tended(bff: &Bff, watch: &mut lease::Watch) -> Option<Notice> {
    match lease::tend(bff, watch).unwrap() {
        lease::Tended::Open(notice) => notice,
        lease::Tended::Enrolled => panic!("the token is still open"),
    }
}

async fn begin(router: &Router, token: &str) -> (String, Value) {
    let response = start(router, token).await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = flow_cookie(&response);
    let challenge: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65_536).await.unwrap()).unwrap();
    (cookie, challenge)
}

async fn finish(router: &Router, cookie: &str, challenge: &Value) -> Response {
    let credential = SoftPasskey::generate().registration_json(
        challenge["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap(),
        OPERATOR,
        &format!("https://{OPERATOR}"),
    );
    post(
        router,
        "/auth/operator/bootstrap/finish",
        cookie,
        json!({ "id": challenge["id"], "credential": credential }),
    )
    .await
}

async fn register(router: &Router, token: &str) -> Response {
    let (cookie, challenge) = begin(router, token).await;
    finish(router, &cookie, &challenge).await
}

async fn enrolled_passkey() -> Passkey {
    let (app, bff) = operator(Delivery::Terminal);
    let token = terminal_token(&bff);
    let response = register(&operator_router(app, &bff), token.as_str()).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    passkey(&bff).unwrap().value
}

async fn eventually(check: impl Fn() -> bool) -> bool {
    for _ in 0..50 {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    check()
}

#[test]
fn the_holder_renews_its_lease_and_other_replicas_leave_the_token_alone() {
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let (app, pod_a) = operator(replica_file(&dir_a, "pod-a"));
    let pod_b = replica(&app, replica_file(&dir_b, "pod-b"));
    assert!(shows_file(&pod_a));
    let token = file_token(&dir_a.token_file());
    let issued = version(&pod_a);

    let (mut seen_a, mut seen_b) = (Default::default(), Default::default());
    assert!(tended(&pod_b, &mut seen_b).is_none());
    assert!(tended(&pod_a, &mut seen_a).is_none());
    assert!(version(&pod_a) > issued);
    assert!(tended(&pod_b, &mut seen_b).is_none());
    assert!(!dir_b.token_file().exists());
    assert_eq!(file_token(&dir_a.token_file()), token);
}

#[test]
fn a_running_replica_takes_over_a_token_whose_holder_is_gone() {
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let (app, pod_a) = operator(replica_file(&dir_a, "pod-a"));
    let pod_b = replica(&app, replica_file(&dir_b, "pod-b"));
    assert!(shows_file(&pod_a));
    let first = file_token(&dir_a.token_file());
    let (mut seen_a, mut seen_b) = (Default::default(), Default::default());
    assert!(tended(&pod_a, &mut seen_a).is_none());
    assert!(tended(&pod_b, &mut seen_b).is_none());

    lapse(&pod_b, &mut seen_b);
    assert!(matches!(
        tended(&pod_b, &mut seen_b),
        Some(Notice::File { path, .. }) if path == dir_b.token_file()
    ));
    let second = file_token(&dir_b.token_file());
    assert_ne!(first, second);

    assert!(matches!(
        tended(&pod_a, &mut seen_a),
        Some(Notice::Replica { host, .. }) if host == "pod-b"
    ));
    assert!(!dir_a.token_file().exists());
    assert!(tended(&pod_a, &mut seen_a).is_none());
    assert_eq!(file_token(&dir_b.token_file()), second);
}

#[test]
fn a_replica_that_loses_the_takeover_names_the_new_holder_once() {
    let (dir_a, dir_b, dir_c) = (TempDir::new(), TempDir::new(), TempDir::new());
    let (app, pod_a) = operator(replica_file(&dir_a, "pod-a"));
    let pod_b = replica(&app, replica_file(&dir_b, "pod-b"));
    let pod_c = replica(&app, replica_file(&dir_c, "pod-c"));
    assert!(shows_file(&pod_a));
    let (mut seen_b, mut seen_c) = (Default::default(), Default::default());
    assert!(tended(&pod_b, &mut seen_b).is_none());
    assert!(tended(&pod_c, &mut seen_c).is_none());
    let stale = version(&pod_a);

    lapse(&pod_b, &mut seen_b);
    assert!(matches!(
        tended(&pod_b, &mut seen_b),
        Some(Notice::File { .. })
    ));
    let delivery = pod_c.bootstrap.as_ref().unwrap();
    assert!(matches!(
        lease::reissue(&pod_c, delivery, Expect::Version(stale), &mut seen_c).unwrap(),
        lease::Tended::Open(Some(Notice::Replica { host, .. })) if host == "pod-b"
    ));
    assert!(tended(&pod_c, &mut seen_c).is_none());
    assert!(!dir_c.token_file().exists());
}

#[test]
fn a_replica_started_after_the_holder_left_reissues_after_one_lease() {
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let (app, pod_a) = operator(replica_file(&dir_a, "pod-a"));
    assert!(shows_file(&pod_a));
    let first = file_token(&dir_a.token_file());

    let pod_b = replica(&app, replica_file(&dir_b, "pod-b"));
    assert_eq!(names_replica(&pod_b), "pod-a");
    let mut seen_b = Default::default();
    assert!(tended(&pod_b, &mut seen_b).is_none());
    lapse(&pod_b, &mut seen_b);
    assert!(matches!(
        tended(&pod_b, &mut seen_b),
        Some(Notice::File { .. })
    ));
    assert_ne!(file_token(&dir_b.token_file()), first);
    assert_eq!(names_replica(&pod_a), "pod-b");
    assert!(!dir_a.token_file().exists());
}

#[test]
fn a_running_server_reissues_an_expired_or_deleted_token() {
    let dir = TempDir::new();
    let path = dir.token_file();
    let (_app, bff) = operator(Delivery::LocalFile(path.clone()));
    assert!(shows_file(&bff));
    let first = file_token(&path);
    let mut seen = Default::default();
    assert!(tended(&bff, &mut seen).is_none());
    assert_eq!(file_token(&path), first);

    expire(&bff);
    assert!(matches!(tended(&bff, &mut seen), Some(Notice::File { .. })));
    let second = file_token(&path);
    assert_ne!(first, second);

    std::fs::remove_file(&path).unwrap();
    assert!(matches!(tended(&bff, &mut seen), Some(Notice::File { .. })));
    assert_ne!(file_token(&path), second);
}

#[test]
fn an_expired_token_is_not_offered_for_sign_in() {
    let (_app, bff) = operator(Delivery::Terminal);
    terminal_token(&bff);
    assert_eq!(availability(&bff).unwrap(), (true, false));
    expire(&bff);
    assert_eq!(availability(&bff).unwrap(), (false, false));
}

#[tokio::test]
async fn the_holder_removes_its_token_file_after_another_replica_registers() {
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let (app, pod_a) = operator(replica_file(&dir_a, "pod-a"));
    let pod_b = replica(&app, replica_file(&dir_b, "pod-b"));
    assert!(shows_file(&pod_a));
    let mut seen_a = Default::default();
    assert!(tended(&pod_a, &mut seen_a).is_none());

    let router = operator_router(app, &pod_b);
    let response = register(&router, &file_token(&dir_a.token_file())).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(dir_a.token_file().exists());

    assert!(matches!(
        lease::tend(&pod_a, &mut seen_a).unwrap(),
        lease::Tended::Enrolled
    ));
    assert!(!dir_a.token_file().exists());
    assert_eq!(availability(&pod_a).unwrap(), (false, true));
}

#[test]
fn replicas_sharing_a_host_name_keep_one_token() {
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let (app, vm_a) = operator(replica_file(&dir_a, "vm-1"));
    let vm_b = replica(&app, replica_file(&dir_b, "vm-1"));
    assert!(shows_file(&vm_a));
    let token = file_token(&dir_a.token_file());
    assert_eq!(names_replica(&vm_b), "vm-1");

    let (mut seen_a, mut seen_b) = (Default::default(), Default::default());
    for _ in 0..3 {
        assert!(tended(&vm_a, &mut seen_a).is_none());
        assert!(tended(&vm_b, &mut seen_b).is_none());
    }
    assert_eq!(file_token(&dir_a.token_file()), token);
    assert!(!dir_b.token_file().exists());

    std::fs::remove_file(dir_a.token_file()).unwrap();
    assert!(matches!(
        tended(&vm_a, &mut seen_a),
        Some(Notice::File { .. })
    ));
    assert_ne!(file_token(&dir_a.token_file()), token);
}

#[test]
fn a_holder_that_keeps_renewing_is_never_taken_over() {
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let (app, pod_a) = operator(replica_file(&dir_a, "pod-a"));
    let pod_b = replica(&app, replica_file(&dir_b, "pod-b"));
    assert!(shows_file(&pod_a));
    let token = file_token(&dir_a.token_file());

    let (mut seen_a, mut seen_b) = (Default::default(), Default::default());
    assert!(tended(&pod_b, &mut seen_b).is_none());
    lapse(&pod_b, &mut seen_b);
    assert!(tended(&pod_a, &mut seen_a).is_none());
    assert!(tended(&pod_b, &mut seen_b).is_none());
    assert!(!dir_b.token_file().exists());
    assert_eq!(file_token(&dir_a.token_file()), token);
}

#[test]
fn a_running_server_reissues_a_token_whose_record_was_removed() {
    let dir = TempDir::new();
    let path = dir.token_file();
    let (_app, bff) = operator(Delivery::LocalFile(path.clone()));
    assert!(shows_file(&bff));
    let first = file_token(&path);

    bff.kv.delete(bff.realm, SLOT).unwrap();
    assert!(matches!(
        tended(&bff, &mut Default::default()),
        Some(Notice::File { .. })
    ));
    let second = file_token(&path);
    assert_ne!(second, first);
    assert_eq!(digest(&bff), sha256_hex(second.as_bytes()));
}

#[tokio::test]
async fn a_lease_renewal_during_enrolment_keeps_the_registration() {
    let dir = TempDir::new();
    let (app, bff) = operator(replica_file(&dir, "pod-a"));
    assert!(shows_file(&bff));
    let router = operator_router(app, &bff);
    let (cookie, challenge) = begin(&router, &file_token(&dir.token_file())).await;
    let issued = version(&bff);
    assert!(tended(&bff, &mut Default::default()).is_none());
    assert_ne!(version(&bff), issued);

    let response = finish(&router, &cookie, &challenge).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(availability(&bff).unwrap(), (false, true));
}

#[tokio::test]
async fn a_renewal_between_the_token_check_and_the_write_keeps_the_registration() {
    let passkey = enrolled_passkey().await;
    let dir = TempDir::new();
    let (_app, bff) = operator(replica_file(&dir, "pod-a"));
    assert!(shows_file(&bff));
    let (read, token) = (version(&bff), digest(&bff));
    assert!(tended(&bff, &mut Default::default()).is_none());
    assert_ne!(version(&bff), read);

    enroll(&bff, read, &token, passkey).unwrap();
    assert_eq!(availability(&bff).unwrap(), (false, true));
}

#[tokio::test]
async fn a_reissue_between_the_token_check_and_the_write_refuses_the_registration() {
    let passkey = enrolled_passkey().await;
    let dir = TempDir::new();
    let (_app, bff) = operator(replica_file(&dir, "pod-a"));
    assert!(shows_file(&bff));
    let (read, token) = (version(&bff), digest(&bff));
    expire(&bff);
    assert!(matches!(
        tended(&bff, &mut Default::default()),
        Some(Notice::File { .. })
    ));

    assert_eq!(
        enroll(&bff, read, &token, passkey).err(),
        Some(Error::Invalid)
    );
    assert_ne!(digest(&bff), token);
    assert_eq!(availability(&bff).unwrap(), (true, false));
}

#[tokio::test]
async fn the_worker_reissues_a_lost_token_and_stops_after_registration() {
    let dir = TempDir::new();
    let path = dir.token_file();
    let mut app = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut limits = (*app.limits).clone();
    limits.server.operator.bootstrap_holder_lease_s = 3;
    app.limits = Arc::new(limits);
    let bff = replica(&app, Delivery::LocalFile(path.clone()));
    assert!(shows_file(&bff));
    let first = file_token(&path);
    std::fs::remove_file(&path).unwrap();

    bff.start_bootstrap_worker();
    assert!(
        eventually(|| {
            let Ok(Some(bytes)) =
                read_verified_key_bytes(&path, MAX_KEY_FILE_BYTES, KeyFileScope::User)
            else {
                return false;
            };
            matches!(
                read(&bff),
                Ok(Some(Versioned {
                    value: Bootstrap::Available { digest, .. },
                    ..
                })) if digest == sha256_hex(&bytes)
            )
        })
        .await
    );
    let second = file_token(&path);
    assert_ne!(second, first);

    let response = register(&operator_router(app, &bff), &second).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(eventually(|| Arc::weak_count(&bff) == 0).await);
}

#[test]
fn a_replica_names_the_token_file_in_the_holders_own_state_directory() {
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let (app, pod_a) = operator(replica_file(&dir_a, "pod-a"));
    assert!(shows_file(&pod_a));
    let pod_b = replica(&app, replica_file(&dir_b, "pod-b"));
    assert!(matches!(
        pod_b.bootstrap_notice().unwrap(),
        Some(Notice::Replica { host, path, .. })
            if host == "pod-a" && path == dir_a.token_file()
    ));
}

#[test]
fn a_replica_that_loses_the_takeover_to_a_late_renewal_stays_quiet() {
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let (app, pod_a) = operator(replica_file(&dir_a, "pod-a"));
    let pod_b = replica(&app, replica_file(&dir_b, "pod-b"));
    assert!(shows_file(&pod_a));
    let token = file_token(&dir_a.token_file());
    let (mut seen_a, mut seen_b) = (Default::default(), Default::default());
    assert!(tended(&pod_b, &mut seen_b).is_none());
    let stale = version(&pod_a);

    assert!(tended(&pod_a, &mut seen_a).is_none());
    let delivery = pod_b.bootstrap.as_ref().unwrap();
    assert!(matches!(
        lease::reissue(&pod_b, delivery, Expect::Version(stale), &mut seen_b).unwrap(),
        lease::Tended::Open(None)
    ));
    assert!(!dir_b.token_file().exists());
    assert_eq!(file_token(&dir_a.token_file()), token);
}

#[test]
fn the_next_pass_runs_no_later_than_the_token_expiry() {
    let interval = Duration::from_secs(1_200);
    let now = Timestamp::now().as_second();
    let watching = |expires_at| lease::Watch {
        live: Some(Live {
            digest: String::new(),
            expires_at,
        }),
        observed: None,
    };
    assert_eq!(lease::Watch::default().next_pass(interval, false), interval);
    assert_eq!(watching(now + 5_000).next_pass(interval, false), interval);
    assert!(watching(now + 5).next_pass(interval, false) <= Duration::from_secs(5));
    assert_eq!(
        watching(now - 1).next_pass(interval, false),
        Duration::from_secs(1)
    );
    assert_eq!(watching(now - 1).next_pass(interval, true), interval);
    assert!(watching(now + 5).next_pass(interval, true) <= Duration::from_secs(5));
}

#[test]
fn a_replica_that_cannot_write_its_token_file_is_never_named_as_holder() {
    let dir = TempDir::new();
    let blocker = dir.0.join("not-a-directory");
    std::fs::write(&blocker, b"").unwrap();
    let (_app, bff) =
        operator(Delivery::replica(blocker.join(TOKEN_FILE), "pod-a".into()).unwrap());
    let mut watch = lease::Watch::default();
    for _ in 0..2 {
        assert!(lease::tend(&bff, &mut watch).is_err());
        assert!(bff.kv.get::<Bootstrap>(bff.realm, SLOT).unwrap().is_none());
    }
}

#[test]
fn a_takeover_lost_to_a_renewal_after_expiry_still_replaces_the_token() {
    let (dir_a, dir_b) = (TempDir::new(), TempDir::new());
    let (app, pod_a) = operator(replica_file(&dir_a, "pod-a"));
    let pod_b = replica(&app, replica_file(&dir_b, "pod-b"));
    assert!(shows_file(&pod_a));
    expire(&pod_a);
    let expired = digest(&pod_a);
    let stale = version(&pod_a);
    // The holder's renewal lands after expiry: the version moves, the expired token stays.
    expire(&pod_a);

    let mut seen_b = lease::Watch::default();
    let delivery = pod_b.bootstrap.as_ref().unwrap();
    assert!(matches!(
        lease::reissue(&pod_b, delivery, Expect::Version(stale), &mut seen_b).unwrap(),
        lease::Tended::Open(Some(Notice::File { .. }))
    ));
    assert_ne!(digest(&pod_b), expired);
    assert_eq!(
        sha256_hex(file_token(&dir_b.token_file()).as_bytes()),
        digest(&pod_b)
    );
    assert_eq!(availability(&pod_b).unwrap(), (true, false));
}

#[test]
fn the_holder_does_not_renew_an_expired_token() {
    let dir = TempDir::new();
    let (_app, pod_a) = operator(replica_file(&dir, "pod-a"));
    assert!(shows_file(&pod_a));
    expire(&pod_a);
    let before = version(&pod_a);
    let delivery = pod_a.bootstrap.as_ref().unwrap();
    let expires_at = Timestamp::now().as_second();
    lease::renew(&pod_a, delivery, before, digest(&pod_a), expires_at).unwrap();
    assert_eq!(version(&pod_a), before);
}

#[tokio::test]
async fn the_worker_replaces_a_token_as_soon_as_it_expires() {
    let dir = TempDir::new();
    let path = dir.token_file();
    let mut app = AppState::init(StorageBackend::Memory, false).unwrap();
    let mut limits = (*app.limits).clone();
    limits.server.operator.bootstrap_ttl_s = 2;
    limits.server.operator.bootstrap_holder_lease_s = 3_600;
    app.limits = Arc::new(limits);
    let bff = replica(&app, Delivery::LocalFile(path.clone()));
    assert!(shows_file(&bff));
    let first = file_token(&path);

    bff.start_bootstrap_worker();
    assert!(
        eventually(|| {
            file_token(&path) != first && availability(&bff).ok() == Some((true, false))
        })
        .await
    );
    assert_eq!(availability(&bff).unwrap(), (true, false));
}
