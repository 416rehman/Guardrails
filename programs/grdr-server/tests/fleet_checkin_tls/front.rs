// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A TLS 1.3 front that terminates TLS with the uplink test certificate and relays each request
//! to the server over plain loopback HTTP, the way an ingress does. It can also alter the reply on
//! its way back, as a faulty proxy would.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, StatusCode, header};
use axum::response::Response;
use axum::serve::Listener;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const LEAF_CERT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../grdr-uplink/tests/fixtures/test-leaf.der"
));
const LEAF_KEY_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../grdr-uplink/tests/fixtures/test-leaf.key.der"
));
pub const ROOT_CERT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../grdr-uplink/tests/fixtures/test-root.der"
));

const MAX_RELAYED_BODY_BYTES: usize = 8 * 1024 * 1024;
const HOP_BY_HOP: [&str; 3] = ["connection", "transfer-encoding", "content-length"];

/// What the front does to each reply before the client sees it.
#[derive(Clone, Copy)]
pub enum Interference {
    Relay,
    /// Re-serialises the body: a trailing newline, which changes no field.
    AppendNewline,
    DropHeader(&'static str),
}

struct Relay {
    upstream: SocketAddr,
    client: reqwest::Client,
    interference: Mutex<Interference>,
}

struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

pub struct TlsFront {
    _runtime: Runtime,
    address: SocketAddr,
    relay: Arc<Relay>,
}

impl TlsFront {
    pub fn start(upstream: SocketAddr) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("front runtime");
        let tcp = runtime
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("bind front");
        let address = tcp.local_addr().expect("front address");
        let relay = Arc::new(Relay {
            upstream,
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("relay client"),
            interference: Mutex::new(Interference::Relay),
        });
        let app = Router::new()
            .fallback(forward)
            .with_state(Arc::clone(&relay));
        let listener = TlsListener {
            tcp,
            acceptor: TlsAcceptor::from(tls_config()),
        };
        runtime.spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            _runtime: runtime,
            address,
            relay,
        }
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.address)
    }

    pub fn interfere(&self, interference: Interference) {
        *self.relay.interference.lock().expect("interference") = interference;
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok((stream, peer)) = self.tcp.accept().await else {
                continue;
            };
            if let Ok(tls) = self.acceptor.accept(stream).await {
                return (tls, peer);
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

fn tls_config() -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 server config")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(LEAF_CERT_DER.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY_DER.to_vec())),
        )
        .expect("front certificate");
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

async fn forward(State(relay): State<Arc<Relay>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let Ok(body) = to_bytes(body, MAX_RELAYED_BODY_BYTES).await else {
        return status_only(StatusCode::BAD_REQUEST);
    };
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let authority = parts
        .uri
        .authority()
        .map(|authority| authority.as_str().to_owned())
        .or_else(|| {
            let host = parts.headers.get(header::HOST)?;
            host.to_str().ok().map(str::to_owned)
        });
    let mut upstream = relay
        .client
        .request(parts.method, format!("http://{}{path}", relay.upstream))
        .body(body);
    for (name, value) in &parts.headers {
        if name != header::HOST && !is_hop_by_hop(name) {
            upstream = upstream.header(name, value);
        }
    }
    if let Some(authority) = authority {
        upstream = upstream.header(header::HOST, authority);
    }
    let Ok(reply) = upstream.send().await else {
        return status_only(StatusCode::BAD_GATEWAY);
    };
    let status = reply.status();
    let mut headers: HeaderMap = reply.headers().clone();
    headers.retain(|name, _| !is_hop_by_hop(name));
    let Ok(mut bytes) = reply.bytes().await.map(|b| b.to_vec()) else {
        return status_only(StatusCode::BAD_GATEWAY);
    };
    let interference = *relay.interference.lock().expect("interference");
    match interference {
        Interference::Relay => {}
        Interference::AppendNewline => bytes.push(b'\n'),
        Interference::DropHeader(name) => {
            headers.remove(HeaderName::from_static(name));
        }
    }
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    HOP_BY_HOP.contains(&name.as_str())
}

fn status_only(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}
