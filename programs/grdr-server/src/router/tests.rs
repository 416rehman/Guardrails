// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::post;
use grdr_crypto::FipsStartupMode;
use grdr_model::CodedError;
use grdr_proto::canonical::fleet::{
    LookupOrganisationRouteResponse, LookupProviderRoutesResponse, Route,
};
use grdr_schema::limits::{LimitsConfig, load_embedded_limits};
use tower::ServiceExt as _;

use super::client::{RouterClient, RouterClientConfig};
use super::declaration::{DirectoryDeclaration, ShardState, validate_origin};
use super::directory::{Directory, OrganisationRoute, ReadOp};
use super::fanout::{DirectoryShard, FanOut, FanOutBounds};
use super::flags::RouterFlags;
use super::guard::{CellGuard, ORGANISATION_HEADER};
use super::route::{RouteRefusal, RouteSigner, verify_route};
use super::serve::build_app;
use super::service::{LOOKUP_ORGANISATION_ROUTE_PATH, LOOKUP_PROVIDER_ROUTES_PATH};
use crate::auth::{AuthContext, AuthPlane, ConfirmAssertion, PrincipalKind};

const TEST_PROVIDER_TOKEN: &str = "provider-router-secret-token-for-tests-1234";

const DECLARATION: &str = r#"
[[cell]]
id = "cell-a"
origin = "https://cell-a.example"
region = "eu"

[[cell]]
id = "cell-b"
origin = "https://cell-b.example"
region = "us"

[[organisation]]
id = "org-a"
providers = ["prov-1"]
[[organisation.shard]]
cell = "cell-a"
buckets = [0, 4095]

[[organisation]]
id = "org-b"
providers = ["prov-1", "prov-2"]
[[organisation.shard]]
cell = "cell-b"
buckets = [0, 2047]
[[organisation.shard]]
cell = "cell-a"
buckets = [2048, 4095]
state = "draining"

[[organisation]]
id = "org-c"
providers = ["prov-1"]
[[organisation.shard]]
cell = "cell-b"
buckets = [0, 4095]
"#;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = crate::boot_config::private_test_base_dir().join(format!(
            "grdr-router-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        crate::boot_config::create_private_scratch_dir(&dir);
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write_secret(&self, name: &str, content: &str) -> PathBuf {
        let path = self.path(name);
        grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(&path, content.as_bytes())
            .expect("write secret");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn limits() -> LimitsConfig {
    load_embedded_limits().expect("embedded limits")
}

fn declaration() -> DirectoryDeclaration {
    DirectoryDeclaration::parse(DECLARATION, usize::MAX, true).expect("declaration")
}

fn directory(scratch: &Scratch, name: &str) -> Directory {
    let directory = Directory::open(&scratch.path(name)).expect("directory");
    directory.replace(&declaration()).expect("import");
    directory
}

fn flags(scratch: &Scratch, shards: &[&str]) -> RouterFlags {
    let token_file = scratch.write_secret("provider.token", TEST_PROVIDER_TOKEN);
    RouterFlags {
        router_bind: None,
        router_directory: shards.iter().map(|name| scratch.path(name)).collect(),
        router_key_file: Some(scratch.path("router.key")),
        router_directory_import: None,
        router_tls_host: None,
        router_tls_cert_file: None,
        router_tls_key_file: None,
        router_client_ca_file: None,
        router_provider_token_file: Some(token_file),
        cell_id: None,
        cell_router_url: None,
        cell_router_key: None,
        cell_router_client_cert_file: None,
        cell_router_client_key_file: None,
    }
}

fn router_public_key(scratch: &Scratch) -> String {
    RouteSigner::open(&scratch.path("router.key"), 1)
        .expect("signing key")
        .public_key_b64()
}

fn lookup(path: &str, body: &str) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .expect("request")
}

fn lookup_authed(path: &str, body: &str, token: &str) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body.to_owned()))
        .expect("request")
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = app.clone().oneshot(request).await.expect("response");
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20).await.expect("body");
    (parts.status, parts.headers, bytes.to_vec())
}

fn now_s() -> i64 {
    jiff::Timestamp::now().as_second()
}

fn auth_for(tenant_id: &str) -> AuthContext {
    AuthContext {
        principal_id: "usr-1".to_owned(),
        tenant_id: tenant_id.to_owned(),
        plane: AuthPlane::Console,
        kind: PrincipalKind::Person,
        roles: Vec::new(),
        token_scopes: None,
        sponsor: None,
        confirmation: ConfirmAssertion::None,
    }
}

#[test]
fn router_flags_reject_partial_configurations() {
    let scratch = Scratch::new();
    let partial_cell = RouterFlags {
        cell_router_url: Some("https://router.example".to_owned()),
        ..flags(&scratch, &[])
    };
    let mut partial_cell = partial_cell;
    partial_cell.router_key_file = None;
    partial_cell.router_provider_token_file = None;
    assert_eq!(
        partial_cell.validate_partial().unwrap_err().code,
        super::CODE_ROUTER_CONFIG
    );

    let mut partial_router = flags(&scratch, &["eu.db"]);
    partial_router.router_bind = None;
    assert_eq!(
        partial_router.validate_partial().unwrap_err().code,
        super::CODE_ROUTER_CONFIG
    );

    let mut partial_tls = flags(&scratch, &["eu.db"]);
    partial_tls.router_bind = Some("127.0.0.1:0".to_owned());
    partial_tls.router_tls_cert_file = Some(scratch.path("cert.pem"));
    assert_eq!(
        partial_tls.validate_partial().unwrap_err().code,
        super::CODE_ROUTER_CONFIG
    );

    let mut partial_mtls = flags(&scratch, &["eu.db"]);
    partial_mtls.router_bind = Some("127.0.0.1:0".to_owned());
    partial_mtls.cell_id = Some("cell-a".to_owned());
    partial_mtls.cell_router_url = Some("https://router.example".to_owned());
    partial_mtls.cell_router_key = Some(router_public_key(&scratch));
    partial_mtls.cell_router_client_cert_file = Some(scratch.path("client.pem"));
    assert_eq!(
        partial_mtls.validate_partial().unwrap_err().code,
        super::CODE_ROUTER_CONFIG
    );

    let mut mtls_without_cell = flags(&scratch, &[]);
    mtls_without_cell.router_key_file = None;
    mtls_without_cell.router_provider_token_file = None;
    mtls_without_cell.cell_router_client_cert_file = Some(scratch.path("client.pem"));
    mtls_without_cell.cell_router_client_key_file = Some(scratch.path("client.key"));
    assert_eq!(
        mtls_without_cell.validate_partial().unwrap_err().code,
        super::CODE_ROUTER_CONFIG
    );
}

#[test]
fn router_client_rejects_mtls_identity_over_plaintext_http() {
    let scratch = Scratch::new();
    let key = router_public_key(&scratch);
    let result = RouterClient::new(RouterClientConfig {
        origin: "http://127.0.0.1:8787",
        public_key_b64: &key,
        timeout: Duration::from_millis(200),
        max_response_bytes: 4096,
        max_clock_skew_secs: 60,
        max_ttl_secs: 300,
        negative_ttl_secs: 30,
        capacity: 16,
        stale_if_error_s: 60,
        ca_pem: None,
        client_identity: Some(grdr_egress::ClientIdentityPem {
            cert_pem: b"cert",
            key_pem: b"key",
        }),
        fips_mode: FipsStartupMode::BestEffort,
        allow_plaintext_loopback: true,
    });
    assert!(result.is_err());
}

#[test]
fn router_origin_validation_enforces_canonical_https_outside_loopback() {
    assert!(validate_origin("https://cell-a.example", false).is_ok());
    assert!(validate_origin("http://127.0.0.1:8787", true).is_ok());
    assert!(validate_origin("http://127.0.0.1:8787", false).is_err());
    for bad in [
        "http://cell-a.example",
        "https://user:pass@cell-a.example",
        "https://cell-a.example/path",
        "https://cell-a.example?a=1",
        "https://cell-a.example#frag",
        "ftp://cell-a.example",
    ] {
        assert!(validate_origin(bad, true).is_err(), "{bad} was accepted");
    }
}

#[test]
fn router_declaration_refuses_what_the_directory_cannot_serve() {
    let cell = r#"[[cell]]
id = "c"
origin = "https://c.example"
region = "eu"
"#;
    for (broken, why) in [
        (
            format!("{cell}[[organisation]]\nid = \"o\"\n"),
            "an organisation without shards",
        ),
        (
            format!(
                "{cell}[[organisation]]\nid = \"o\"\n[[organisation.shard]]\ncell = \"nope\"\nbuckets = [0, 1]\n"
            ),
            "a shard on an undeclared cell",
        ),
        (
            format!(
                "{cell}[[organisation]]\nid = \"o\"\n[[organisation.shard]]\ncell = \"c\"\nbuckets = [5, 1]\n"
            ),
            "an inverted bucket range",
        ),
        (
            format!(
                "{cell}[[organisation]]\nid = \"o\"\n[[organisation.shard]]\ncell = \"c\"\nbuckets = [0, 1]\n[[organisation]]\nid = \"o\"\n[[organisation.shard]]\ncell = \"c\"\nbuckets = [0, 1]\n"
            ),
            "an organisation declared twice",
        ),
        (
            "[[cell]]\nid = \"c\"\norigin = \"ftp://c.example\"\nregion = \"eu\"\n".to_owned(),
            "a cell without an http origin",
        ),
        (
            "[[cell]]\nid = \"c\"\norigin = \"http://c.example\"\nregion = \"eu\"\n".to_owned(),
            "a non-loopback plaintext origin",
        ),
        (
            "[[cell]]\nid = \"c\"\norigin = \"https://c.example\"\nregion = \"eu\"\nsurprise = 1\n"
                .to_owned(),
            "an unknown key",
        ),
    ] {
        assert!(
            DirectoryDeclaration::parse(&broken, usize::MAX, true).is_err(),
            "{why} was accepted"
        );
    }
    assert!(
        DirectoryDeclaration::parse(
            "[[cell]]\nid = \"c\"\norigin = \"http://127.0.0.1:8787\"\nregion = \"eu\"\n",
            usize::MAX,
            false
        )
        .is_err(),
        "loopback plaintext must be rejected when allow_plaintext_loopback is false"
    );
    assert!(
        DirectoryDeclaration::parse(DECLARATION, 2, true).is_err(),
        "more organisations than the limit were accepted"
    );
}

#[test]
fn router_directory_prefers_active_home_shard_and_counts_revisions() {
    let scratch = Scratch::new();
    let directory = Directory::open(&scratch.path("eu.db")).expect("directory");
    let draining_first = r#"
[[cell]]
id = "cell-a"
origin = "https://cell-a.example"
region = "eu"
[[cell]]
id = "cell-b"
origin = "https://cell-b.example"
region = "us"
[[organisation]]
id = "org-move"
providers = ["prov-1"]
[[organisation.shard]]
cell = "cell-a"
buckets = [0, 2047]
state = "draining"
[[organisation.shard]]
cell = "cell-b"
buckets = [2048, 4095]
state = "active"
"#;
    assert_eq!(
        directory
            .replace(&DirectoryDeclaration::parse(draining_first, usize::MAX, true).expect("decl")),
        Ok(1)
    );
    let moved = directory
        .home_route("org-move")
        .expect("read")
        .expect("route");
    assert_eq!(
        (moved.cell_id.as_str(), moved.state),
        ("cell-b", ShardState::Active)
    );

    assert_eq!(directory.replace(&declaration()), Ok(2));
    let home = directory
        .home_route("org-b")
        .expect("read")
        .expect("org-b is routed");
    assert_eq!(
        (
            home.cell_id.as_str(),
            home.region.as_str(),
            home.directory_rev
        ),
        ("cell-b", "us", 2)
    );
    assert_eq!(directory.home_route("org-nope"), Ok(None));
    let provider: Vec<String> = directory
        .provider_routes("prov-1", 10)
        .expect("provider")
        .into_iter()
        .map(|route| route.organisation_id)
        .collect();
    assert_eq!(provider, ["org-a", "org-b", "org-c"]);
    assert_eq!(
        directory
            .provider_routes("prov-1", 2)
            .expect("capped")
            .len(),
        3,
        "fetch cap returns limit + 1 rows so overflow is detected"
    );
    assert_eq!(
        directory.replace(&DirectoryDeclaration::parse("", usize::MAX, true).expect("empty")),
        Ok(3)
    );
    assert_eq!(
        directory.home_route("org-a"),
        Ok(None),
        "an import replaces the whole directory"
    );
}

#[test]
fn router_directory_refuses_non_regular_path() {
    let scratch = Scratch::new();
    let dir_path = scratch.path("as-dir");
    std::fs::create_dir(&dir_path).expect("create dir");
    assert!(
        Directory::open(&dir_path).is_err(),
        "a directory path must be refused"
    );
}

#[cfg(unix)]
#[test]
fn router_directory_refuses_dangling_symlink_without_creating_target() {
    let scratch = Scratch::new();
    let target = scratch.path("missing-target.db");
    let link = scratch.path("dangling.db");
    std::os::unix::fs::symlink(&target, &link).expect("create symlink");
    assert!(
        Directory::open(&link).is_err(),
        "a dangling symlink must be refused before SQLite opens it"
    );
    assert!(
        !target.exists(),
        "refusing a dangling symlink must not create its target"
    );
}

#[test]
fn router_directory_interrupt_only_cancels_active_op_owner() {
    let scratch = Scratch::new();
    let dir = Arc::new(directory(&scratch, "eu.db"));
    let op_a = Arc::new(ReadOp::new(dir.next_op_id()));
    let op_b = Arc::new(ReadOp::new(dir.next_op_id()));
    let (holding_tx, holding_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();

    let holder_dir = Arc::clone(&dir);
    let holder_op = Arc::clone(&op_a);
    let holder = std::thread::spawn(move || {
        holder_dir.hold_connection_for_test(&holder_op, || {
            holding_tx.send(()).expect("signal holding");
            release_rx.recv().expect("wait release");
        })
    });

    holding_rx.recv().expect("holder entered");
    let waiter_dir = Arc::clone(&dir);
    let waiter_op = Arc::clone(&op_b);
    let waiter = std::thread::spawn(move || waiter_dir.home_route_op("org-a", &waiter_op));

    std::thread::sleep(Duration::from_millis(50));
    op_b.cancelled.store(true, Ordering::Release);
    dir.interrupt_op(op_b.id);
    assert_eq!(
        dir.interrupt_calls(),
        0,
        "a timed-out waiter must not interrupt the active connection holder"
    );

    release_tx.send(()).expect("release holder");
    assert!(holder.join().expect("holder join").is_ok());
    assert!(
        waiter.join().expect("waiter join").is_err(),
        "a cancelled waiter must fail without running SQL"
    );
    assert_eq!(
        dir.home_route_op("org-a", &op_a)
            .expect("holder follow-up read")
            .expect("route")
            .cell_id,
        "cell-a"
    );

    let op_c = Arc::new(ReadOp::new(dir.next_op_id()));
    let active_dir = Arc::clone(&dir);
    let active_op = Arc::clone(&op_c);
    active_dir
        .hold_connection_for_test(&active_op, || {
            active_op.cancelled.store(true, Ordering::Release);
            active_dir.interrupt_op(active_op.id);
        })
        .expect("active op test");
    assert_eq!(
        dir.interrupt_calls(),
        1,
        "interrupting the active op owner must invoke SQLite interrupt"
    );
}

#[test]
fn router_signed_routes_bind_the_organisation_reject_future_skew_and_expire() {
    let scratch = Scratch::new();
    let signer = RouteSigner::open(&scratch.path("k"), 300).expect("key");
    let key = signer.public_key_b64();
    let home = directory(&scratch, "eu.db")
        .home_route("org-a")
        .expect("read")
        .expect("route");
    let route = signer.sign(&home, 1_000);
    assert_eq!(verify_route(&key, "org-a", &route, 1_100, 60, 300), Ok(()));
    assert_eq!(
        verify_route(&key, "org-b", &route, 1_100, 60, 300),
        Err(RouteRefusal::Organisation)
    );
    assert_eq!(
        verify_route(&key, "org-a", &route, 1_301, 60, 300),
        Err(RouteRefusal::Expired)
    );
    assert_eq!(
        verify_route(&key, "org-a", &route, 900, 60, 300),
        Err(RouteRefusal::FutureIssued)
    );
    assert_eq!(
        verify_route(&key, "org-a", &route, 1_100, 60, 120),
        Err(RouteRefusal::TtlInvalid)
    );
    let moved = Route {
        cell_origin: "https://elsewhere.example".into(),
        ..route.clone()
    };
    assert_eq!(
        verify_route(&key, "org-a", &moved, 1_100, 60, 300),
        Err(RouteRefusal::Signature)
    );
    let other = RouteSigner::open(&scratch.path("other"), 300).expect("other key");
    assert_eq!(
        verify_route(&other.public_key_b64(), "org-a", &route, 1_100, 60, 300),
        Err(RouteRefusal::Signature)
    );
}

#[tokio::test]
async fn router_lookup_returns_a_signed_cacheable_route() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits(), Vec::new()).expect("router");
    let (status, headers, body) = send(
        &app,
        lookup(
            LOOKUP_ORGANISATION_ROUTE_PATH,
            r#"{"organisationId":"org-a"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cache = headers
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert_eq!(cache, "public, max-age=300, stale-if-error=604800");
    let answer: LookupOrganisationRouteResponse = serde_json::from_slice(&body).expect("answer");
    let route = answer.route.expect("route");
    assert_eq!(
        (route.cell_id.as_str(), route.cell_origin.as_str()),
        ("cell-a", "https://cell-a.example")
    );
    assert_eq!(
        verify_route(
            &router_public_key(&scratch),
            "org-a",
            &route,
            now_s(),
            60,
            300
        ),
        Ok(())
    );
}

#[tokio::test]
async fn router_lookup_rejects_malformed_ids_before_querying() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits(), Vec::new()).expect("router");
    let (status, headers, _) = send(
        &app,
        lookup(
            LOOKUP_ORGANISATION_ROUTE_PATH,
            r#"{"organisationId":"bad org!"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

#[tokio::test]
async fn router_lookup_accepts_the_cacheable_get_form() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits(), Vec::new()).expect("router");
    let uri = format!(
        "{LOOKUP_ORGANISATION_ROUTE_PATH}?encoding=json&message=%7B%22organisationId%22%3A%22org-c%22%7D"
    );
    let (status, _, body) = send(
        &app,
        Request::get(uri).body(Body::empty()).expect("request"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let answer: LookupOrganisationRouteResponse = serde_json::from_slice(&body).expect("answer");
    assert_eq!(answer.route.expect("route").cell_id, "cell-b");
}

#[tokio::test]
async fn router_lookup_of_an_unknown_organisation_is_not_cached() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits(), Vec::new()).expect("router");
    let (status, headers, body) = send(
        &app,
        lookup(
            LOOKUP_ORGANISATION_ROUTE_PATH,
            r#"{"organisationId":"org-nope"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert!(String::from_utf8_lossy(&body).contains("GRDR-ROUTER-0002"));
}

#[tokio::test]
async fn router_lookup_is_rate_limited_with_no_store() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let limits = limits();
    let allowed = limits.server.router.lookup_rate_per_window;
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits, Vec::new()).expect("router");
    let mut last = (StatusCode::OK, HeaderMap::new());
    for _ in 0..=allowed {
        let (status, headers, _) = send(
            &app,
            lookup(
                LOOKUP_ORGANISATION_ROUTE_PATH,
                r#"{"organisationId":"org-a"}"#,
            ),
        )
        .await;
        last = (status, headers);
    }
    assert_eq!(last.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        last.1
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
}

struct SlowShard {
    interrupted: AtomicBool,
}

impl SlowShard {
    fn new() -> Self {
        Self {
            interrupted: AtomicBool::new(false),
        }
    }
}

impl DirectoryShard for SlowShard {
    fn name(&self) -> &str {
        "slow"
    }

    fn home_route(&self, _: &str) -> Result<Option<OrganisationRoute>, CodedError> {
        std::thread::sleep(Duration::from_millis(400));
        Ok(None)
    }

    fn provider_routes(&self, _: &str, _: usize) -> Result<Vec<OrganisationRoute>, CodedError> {
        std::thread::sleep(Duration::from_millis(400));
        Ok(Vec::new())
    }

    fn interrupt(&self) {
        self.interrupted.store(true, Ordering::Release);
    }
}

fn fan_out(shards: Vec<Arc<dyn DirectoryShard>>) -> FanOut {
    FanOut::new(
        shards,
        FanOutBounds {
            timeout: Duration::from_millis(100),
            parallel_max: 4,
        },
    )
}

fn shard_with(
    scratch: &Scratch,
    name: &str,
    text: &str,
    imports: usize,
) -> Arc<dyn DirectoryShard> {
    let shard = Directory::open(&scratch.path(name)).expect("shard");
    let decl = DirectoryDeclaration::parse(text, usize::MAX, true).expect("declaration");
    for _ in 0..imports {
        shard.replace(&decl).expect("import");
    }
    Arc::new(shard)
}

#[tokio::test]
async fn router_provider_read_prefers_highest_revision_across_shards() {
    let scratch = Scratch::new();
    let eu = shard_with(
        &scratch,
        "eu.db",
        "[[cell]]\nid = \"cell-a\"\norigin = \"https://cell-a.example\"\nregion = \"eu\"\n[[organisation]]\nid = \"org-z\"\nproviders = [\"prov-9\"]\n[[organisation.shard]]\ncell = \"cell-a\"\nbuckets = [0, 4095]\n[[organisation]]\nid = \"org-m\"\nproviders = [\"prov-9\"]\n[[organisation.shard]]\ncell = \"cell-a\"\nbuckets = [0, 4095]\n",
        1,
    );
    let us = shard_with(
        &scratch,
        "us.db",
        "[[cell]]\nid = \"cell-b\"\norigin = \"https://cell-b.example\"\nregion = \"us\"\n[[organisation]]\nid = \"org-a\"\nproviders = [\"prov-9\"]\n[[organisation.shard]]\ncell = \"cell-b\"\nbuckets = [0, 4095]\n[[organisation]]\nid = \"org-m\"\nproviders = [\"prov-9\"]\n[[organisation.shard]]\ncell = \"cell-b\"\nbuckets = [0, 4095]\n",
        2,
    );
    let gathered = fan_out(vec![eu, us]).provider("prov-9", 10).await;
    let merged: Vec<(&str, &str)> = gathered
        .routes
        .iter()
        .map(|route| (route.organisation_id.as_str(), route.cell_id.as_str()))
        .collect();
    assert_eq!(
        merged,
        [
            ("org-a", "cell-b"),
            ("org-m", "cell-b"),
            ("org-z", "cell-a")
        ]
    );
    assert!(gathered.unavailable.is_empty());
}

#[tokio::test]
async fn router_provider_read_names_a_shard_that_did_not_answer() {
    let scratch = Scratch::new();
    let eu = shard_with(
        &scratch,
        "eu.db",
        "[[cell]]\nid = \"cell-a\"\norigin = \"https://cell-a.example\"\nregion = \"eu\"\n[[organisation]]\nid = \"org-a\"\nproviders = [\"prov-9\"]\n[[organisation.shard]]\ncell = \"cell-a\"\nbuckets = [0, 4095]\n",
        1,
    );
    let slow = Arc::new(SlowShard::new());
    let fan_out = fan_out(vec![eu, Arc::clone(&slow) as Arc<dyn DirectoryShard>]);
    let gathered = fan_out.provider("prov-9", 10).await;
    assert!(
        slow.interrupted.load(Ordering::Acquire),
        "timed-out shard reads must trigger interrupt"
    );
    assert_eq!(gathered.unavailable, ["slow"]);
    assert_eq!(
        gathered.routes.len(),
        1,
        "the shard that answered still contributes"
    );
    let lost = fan_out.organisation("org-nope").await;
    assert!(
        lost.routes.is_empty() && lost.unavailable == ["slow"],
        "an absent organisation is not told apart from an unreachable shard"
    );
}

#[tokio::test]
async fn router_provider_lookup_requires_token_and_never_caches() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits(), Vec::new()).expect("router");
    let (status, headers, _) = send(
        &app,
        lookup(LOOKUP_PROVIDER_ROUTES_PATH, r#"{"providerId":"prov-2"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    let (status, headers, body) = send(
        &app,
        lookup_authed(
            LOOKUP_PROVIDER_ROUTES_PATH,
            r#"{"providerId":"prov-2"}"#,
            TEST_PROVIDER_TOKEN,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let answer: LookupProviderRoutesResponse = serde_json::from_slice(&body).expect("answer");
    assert_eq!(answer.routes.len(), 1);
    assert_eq!(
        answer.routes.first().map(|r| r.cell_id.as_str()),
        Some("cell-b")
    );
    assert!(answer.unavailable_shards.is_empty());
}

async fn serve_loopback(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let origin = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    origin
}

fn cell(id: &str, router_origin: &str, key: &str) -> Router {
    let client = RouterClient::new(RouterClientConfig {
        origin: router_origin,
        public_key_b64: key,
        timeout: Duration::from_millis(500),
        max_response_bytes: 65_536,
        max_clock_skew_secs: 60,
        max_ttl_secs: 300,
        negative_ttl_secs: 30,
        capacity: 16,
        stale_if_error_s: 60,
        ca_pem: None,
        client_identity: None,
        fips_mode: FipsStartupMode::BestEffort,
        allow_plaintext_loopback: true,
    })
    .expect("client");
    let hosted = id.to_owned();
    let app = Router::new().fallback(post(move || {
        let hosted = hosted.clone();
        async move { format!("served by {hosted}") }
    }));
    CellGuard::new(id, Arc::new(client)).wrap(app)
}

fn call(organisation: Option<&str>, tenant: Option<&str>) -> Request<Body> {
    let mut request = Request::post("/grdr.api.overview.v1alpha1.OverviewService/GetOverview");
    if let Some(organisation) = organisation {
        request = request.header(ORGANISATION_HEADER, organisation);
    }
    let mut request = request.body(Body::empty()).expect("request");
    if let Some(tenant) = tenant {
        request.extensions_mut().insert(auth_for(tenant));
    }
    request
}

#[tokio::test]
async fn router_two_cells_answer_421_and_hide_metadata_without_auth() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits(), Vec::new()).expect("router");
    let key = router_public_key(&scratch);
    let origin = serve_loopback(app).await;
    let cell_a = cell("cell-a", &origin, &key);
    let cell_b = cell("cell-b", &origin, &key);

    let (status, _, body) = send(&cell_a, call(Some("org-a"), Some("org-a"))).await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, b"served by cell-a".as_slice())
    );
    let (status, headers, body) = send(&cell_b, call(Some("org-a"), Some("org-a"))).await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("WRONG_CELL")
            && text.contains("GRDR-ROUTER-0004")
            && text.contains("https://cell-a.example"),
        "authenticated 421 includes authoritative route: {text}"
    );

    let (status, _, body) = send(&cell_b, call(Some("org-a"), None)).await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    let unauth_text = String::from_utf8_lossy(&body);
    assert!(
        unauth_text.contains("WRONG_CELL")
            && !unauth_text.contains("https://cell-a.example")
            && !unauth_text.contains("directory_rev"),
        "unauthenticated 421 must not leak signed routing metadata: {unauth_text}"
    );

    let (status, _, body) = send(&cell_b, call(Some("org-a"), Some("org-other"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("ORGANISATION_MISMATCH"));

    let (status, _, _) = send(&cell_b, call(Some("org-c"), Some("org-c"))).await;
    assert_eq!(status, StatusCode::OK, "cell-b hosts org-c");
    assert_eq!(
        send(&cell_b, call(None, Some("org-c"))).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send(&cell_b, call(Some("org-nope"), Some("org-nope")))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        send(&cell_b, call(Some("not an id!"), None)).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn router_cell_ignores_a_route_the_router_did_not_sign() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits(), Vec::new()).expect("router");
    let origin = serve_loopback(app).await;
    let forged_key = RouteSigner::open(&scratch.path("forger"), 300)
        .expect("key")
        .public_key_b64();
    let cell_b = cell("cell-b", &origin, &forged_key);
    let (status, _, _) = send(&cell_b, call(Some("org-a"), Some("org-a"))).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an unverified route never turns a request away"
    );
}

#[tokio::test]
async fn router_cell_lets_a_request_through_when_the_router_cannot_be_reached() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let _router = build_app(&flags(&scratch, &["eu.db"]), &limits(), Vec::new()).expect("router");
    let key = router_public_key(&scratch);
    let unused = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let origin = format!("http://{}", unused.local_addr().expect("address"));
    drop(unused);
    let cell_b = cell("cell-b", &origin, &key);
    let (status, _, _) = send(&cell_b, call(Some("org-a"), Some("org-a"))).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the cell's own tenancy checks still decide access"
    );
}
