// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::post;
use grdr_model::CodedError;
use grdr_proto::canonical::fleet::{
    LookupOrganisationRouteResponse, LookupProviderRoutesResponse, Route,
};
use grdr_schema::limits::{LimitsConfig, load_embedded_limits};
use tower::ServiceExt as _;

use super::client::RouterClient;
use super::declaration::DirectoryDeclaration;
use super::directory::{Directory, OrganisationRoute};
use super::fanout::{DirectoryShard, FanOut, FanOutBounds};
use super::flags::RouterFlags;
use super::guard::{CellGuard, ORGANISATION_HEADER};
use super::route::{RouteRefusal, RouteSigner, verify_route};
use super::serve::build_app;
use super::service::{LOOKUP_ORGANISATION_ROUTE_PATH, LOOKUP_PROVIDER_ROUTES_PATH};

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
    DirectoryDeclaration::parse(DECLARATION, usize::MAX).expect("declaration")
}

fn directory(scratch: &Scratch, name: &str) -> Directory {
    let directory = Directory::open(&scratch.path(name)).expect("directory");
    directory.replace(&declaration()).expect("import");
    directory
}

fn flags(scratch: &Scratch, shards: &[&str]) -> RouterFlags {
    RouterFlags {
        router_bind: None,
        router_directory: shards.iter().map(|name| scratch.path(name)).collect(),
        router_key_file: Some(scratch.path("router.key")),
        router_directory_import: None,
        cell_id: None,
        cell_router_url: None,
        cell_router_key: None,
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

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = app.clone().oneshot(request).await.expect("response");
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 1 << 20).await.expect("body");
    (parts.status, parts.headers, bytes.to_vec())
}

fn now_s() -> i64 {
    jiff::Timestamp::now().as_second()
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
            "[[cell]]\nid = \"c\"\norigin = \"https://c.example\"\nregion = \"eu\"\nsurprise = 1\n"
                .to_owned(),
            "an unknown key",
        ),
    ] {
        assert!(
            DirectoryDeclaration::parse(&broken, usize::MAX).is_err(),
            "{why} was accepted"
        );
    }
    assert!(
        DirectoryDeclaration::parse(DECLARATION, 2).is_err(),
        "more organisations than the limit were accepted"
    );
}

#[test]
fn router_directory_answers_the_home_shard_and_counts_revisions() {
    let scratch = Scratch::new();
    let directory = Directory::open(&scratch.path("eu.db")).expect("directory");
    assert_eq!(directory.replace(&declaration()), Ok(1));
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
        ("cell-b", "us", 1)
    );
    assert_eq!(directory.home_route("org-nope"), Ok(None));
    let provider: Vec<String> = directory
        .provider_routes("prov-1")
        .expect("provider")
        .into_iter()
        .map(|route| route.organisation_id)
        .collect();
    assert_eq!(provider, ["org-a", "org-b", "org-c"]);
    assert_eq!(
        directory.replace(&DirectoryDeclaration::parse("", usize::MAX).expect("empty")),
        Ok(2)
    );
    assert_eq!(
        directory.home_route("org-a"),
        Ok(None),
        "an import replaces the whole directory"
    );
}

#[test]
fn router_signed_routes_bind_the_organisation_and_expire() {
    let scratch = Scratch::new();
    let signer = RouteSigner::open(&scratch.path("k"), 300).expect("key");
    let key = signer.public_key_b64();
    let home = directory(&scratch, "eu.db")
        .home_route("org-a")
        .expect("read")
        .expect("route");
    let route = signer.sign(&home, 1_000);
    assert_eq!(verify_route(&key, "org-a", &route, 1_100), Ok(()));
    assert_eq!(
        verify_route(&key, "org-b", &route, 1_100),
        Err(RouteRefusal::Organisation)
    );
    assert_eq!(
        verify_route(&key, "org-a", &route, 1_301),
        Err(RouteRefusal::Expired)
    );
    let moved = Route {
        cell_origin: "https://elsewhere.example".into(),
        ..route.clone()
    };
    assert_eq!(
        verify_route(&key, "org-a", &moved, 1_100),
        Err(RouteRefusal::Signature)
    );
    let other = RouteSigner::open(&scratch.path("other"), 300).expect("other key");
    assert_eq!(
        verify_route(&other.public_key_b64(), "org-a", &route, 1_100),
        Err(RouteRefusal::Signature)
    );
}

#[tokio::test]
async fn router_lookup_returns_a_signed_cacheable_route() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits()).expect("router");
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
        verify_route(&router_public_key(&scratch), "org-a", &route, now_s()),
        Ok(())
    );
}

#[tokio::test]
async fn router_lookup_accepts_the_cacheable_get_form() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits()).expect("router");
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
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits()).expect("router");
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
async fn router_lookup_is_rate_limited_per_client_network() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let limits = limits();
    let allowed = limits.server.router.lookup_rate_per_window;
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits).expect("router");
    let mut last = StatusCode::OK;
    for _ in 0..=allowed {
        last = send(
            &app,
            lookup(
                LOOKUP_ORGANISATION_ROUTE_PATH,
                r#"{"organisationId":"org-a"}"#,
            ),
        )
        .await
        .0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

struct SlowShard;

impl DirectoryShard for SlowShard {
    fn name(&self) -> &str {
        "slow"
    }

    fn home_route(&self, _: &str) -> Result<Option<OrganisationRoute>, CodedError> {
        std::thread::sleep(Duration::from_millis(400));
        Ok(None)
    }

    fn provider_routes(&self, _: &str) -> Result<Vec<OrganisationRoute>, CodedError> {
        std::thread::sleep(Duration::from_millis(400));
        Ok(Vec::new())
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

fn shard_with(scratch: &Scratch, name: &str, text: &str) -> Arc<dyn DirectoryShard> {
    let shard = Directory::open(&scratch.path(name)).expect("shard");
    shard
        .replace(&DirectoryDeclaration::parse(text, usize::MAX).expect("declaration"))
        .expect("import");
    Arc::new(shard)
}

#[tokio::test]
async fn router_provider_read_merges_every_shard_on_organisation_id() {
    let scratch = Scratch::new();
    let eu = shard_with(
        &scratch,
        "eu.db",
        "[[cell]]\nid = \"cell-a\"\norigin = \"https://cell-a.example\"\nregion = \"eu\"\n[[organisation]]\nid = \"org-z\"\nproviders = [\"prov-9\"]\n[[organisation.shard]]\ncell = \"cell-a\"\nbuckets = [0, 4095]\n[[organisation]]\nid = \"org-m\"\nproviders = [\"prov-9\"]\n[[organisation.shard]]\ncell = \"cell-a\"\nbuckets = [0, 4095]\n",
    );
    let us = shard_with(
        &scratch,
        "us.db",
        "[[cell]]\nid = \"cell-b\"\norigin = \"https://cell-b.example\"\nregion = \"us\"\n[[organisation]]\nid = \"org-a\"\nproviders = [\"prov-9\"]\n[[organisation.shard]]\ncell = \"cell-b\"\nbuckets = [0, 4095]\n[[organisation]]\nid = \"org-m\"\nproviders = [\"prov-9\"]\n[[organisation.shard]]\ncell = \"cell-b\"\nbuckets = [0, 4095]\n",
    );
    let gathered = fan_out(vec![eu, us]).provider("prov-9").await;
    let merged: Vec<(&str, &str)> = gathered
        .routes
        .iter()
        .map(|route| (route.organisation_id.as_str(), route.cell_id.as_str()))
        .collect();
    assert_eq!(
        merged,
        [
            ("org-a", "cell-b"),
            ("org-m", "cell-a"),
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
    );
    let fan_out = fan_out(vec![eu, Arc::new(SlowShard)]);
    let gathered = fan_out.provider("prov-9").await;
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
async fn router_provider_lookup_returns_one_signed_route_per_member() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits()).expect("router");
    let (status, _, body) = send(
        &app,
        lookup(LOOKUP_PROVIDER_ROUTES_PATH, r#"{"providerId":"prov-2"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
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
    let client =
        RouterClient::new(router_origin, key, Duration::from_millis(500), 16, 60).expect("client");
    let hosted = id.to_owned();
    let app = Router::new().fallback(post(move || {
        let hosted = hosted.clone();
        async move { format!("served by {hosted}") }
    }));
    CellGuard::new(id, Arc::new(client)).wrap(app)
}

fn call(organisation: Option<&str>) -> Request<Body> {
    let mut request = Request::post("/grdr.api.overview.v1alpha1.OverviewService/GetOverview");
    if let Some(organisation) = organisation {
        request = request.header(ORGANISATION_HEADER, organisation);
    }
    request.body(Body::empty()).expect("request")
}

#[tokio::test]
async fn router_two_cells_answer_421_for_an_organisation_the_other_hosts() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits()).expect("router");
    let key = router_public_key(&scratch);
    let origin = serve_loopback(app).await;
    let cell_a = cell("cell-a", &origin, &key);
    let cell_b = cell("cell-b", &origin, &key);

    let (status, _, body) = send(&cell_a, call(Some("org-a"))).await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, b"served by cell-a".as_slice())
    );
    let (status, _, body) = send(&cell_b, call(Some("org-a"))).await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("WRONG_CELL") && text.contains("GRDR-ROUTER-0004"),
        "{text}"
    );
    assert!(
        text.contains("https://cell-a.example"),
        "the 421 names the authoritative cell: {text}"
    );

    let (status, _, _) = send(&cell_b, call(Some("org-c"))).await;
    assert_eq!(status, StatusCode::OK, "cell-b hosts org-c");
    let (status, _, _) = send(&cell_a, call(Some("org-c"))).await;
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(
        send(&cell_b, call(None)).await.0,
        StatusCode::OK,
        "a request that names no organisation is the cell's own business"
    );
    assert_eq!(
        send(&cell_b, call(Some("org-nope"))).await.0,
        StatusCode::OK,
        "an organisation the router does not know is left to the cell"
    );
    assert_eq!(
        send(&cell_b, call(Some("not an id!"))).await.0,
        StatusCode::OK,
        "a malformed name never reaches the router"
    );
}

#[tokio::test]
async fn router_cell_ignores_a_route_the_router_did_not_sign() {
    let scratch = Scratch::new();
    directory(&scratch, "eu.db");
    let app = build_app(&flags(&scratch, &["eu.db"]), &limits()).expect("router");
    let origin = serve_loopback(app).await;
    let forged_key = RouteSigner::open(&scratch.path("forger"), 300)
        .expect("key")
        .public_key_b64();
    let cell_b = cell("cell-b", &origin, &forged_key);
    let (status, _, _) = send(&cell_b, call(Some("org-a"))).await;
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
    let _router = build_app(&flags(&scratch, &["eu.db"]), &limits()).expect("router");
    let key = router_public_key(&scratch);
    let unused = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let origin = format!("http://{}", unused.local_addr().expect("address"));
    drop(unused);
    let cell_b = cell("cell-b", &origin, &key);
    let (status, _, _) = send(&cell_b, call(Some("org-a"))).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the cell's own tenancy checks still decide access"
    );
}
