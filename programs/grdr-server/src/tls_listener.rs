// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::{Future, ready};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::serve::{IncomingStream, Listener};
use axum::{Extension, Router};
use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use grdr_crypto::FipsStartupMode;
use grdr_schema::limits::{ServerTlsLimits, load_embedded_limits};
use rustls::ServerConfig;
use rustls_pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::info;

use crate::tls_identity::{KeyPairFiles, TlsIdentity};
use crate::tls_rotation::TlsRotation;
use crate::tls_verify::invalid;

#[derive(Clone, Copy)]
pub struct HttpsRequest;

pub enum Transport {
    LoopbackHttp,
    Https { identity: Box<TlsIdentity> },
}

type Handshake =
    futures_util::future::BoxFuture<'static, Option<(TlsStream<TcpStream>, SocketAddr)>>;

struct HandshakeSlot {
    ip: IpAddr,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

struct HttpsListener {
    tcp: TcpListener,
    config: tokio::sync::watch::Receiver<Arc<ServerConfig>>,
    pending: FuturesUnordered<Handshake>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    max_pending: usize,
    max_pending_per_ip: usize,
    handshake_timeout: Duration,
}

struct HttpsMakeService(Router);

pub(crate) fn tls_limits() -> io::Result<&'static ServerTlsLimits> {
    static CACHED: OnceLock<Result<ServerTlsLimits, String>> = OnceLock::new();
    match CACHED.get_or_init(|| {
        load_embedded_limits()
            .map(|cfg| cfg.server.tls)
            .map_err(|e| e.to_string())
    }) {
        Ok(limits) => Ok(limits),
        Err(detail) => Err(invalid(detail)),
    }
}

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.counts.lock()
            && let Some(count) = guard.get_mut(&self.ip)
        {
            if *count <= 1 {
                guard.remove(&self.ip);
            } else {
                *count = count.saturating_sub(1);
            }
        }
    }
}

impl Transport {
    pub fn configure(
        bind: SocketAddr,
        cert: Option<PathBuf>,
        key: Option<PathBuf>,
        client_ca: Option<&Path>,
        name: Option<ServerName<'static>>,
        peer_name: Option<ServerName<'static>>,
        startup_mode: FipsStartupMode,
    ) -> io::Result<Self> {
        match (cert, key) {
            (Some(cert), Some(key)) => Ok(Self::Https {
                identity: Box::new(TlsIdentity::load(
                    KeyPairFiles { cert, key },
                    client_ca,
                    name,
                    peer_name,
                    startup_mode,
                )?),
            }),
            (None, None) if bind.ip().is_loopback() && client_ca.is_none() => {
                Ok(Self::LoopbackHttp)
            }
            _ => Err(invalid(
                "configure a certificate and key together; HTTP requires loopback and no client CA",
            )),
        }
    }

    pub fn is_tls(&self) -> bool {
        matches!(self, Self::Https { .. })
    }

    /// Gates every change of the served key on `rotation`, with `next` as the staged certificate.
    pub fn with_rotation(
        mut self,
        rotation: Arc<TlsRotation>,
        next: Option<KeyPairFiles>,
    ) -> io::Result<Self> {
        if let Self::Https { identity } = &mut self {
            identity.gate(rotation, next)?;
        }
        Ok(self)
    }

    pub async fn serve(
        self,
        tcp: TcpListener,
        router: Router,
        plane: &'static str,
        stop: impl Future<Output = ()> + Send + 'static,
    ) -> io::Result<()> {
        match self {
            Self::LoopbackHttp => {
                info!(plane, "Using loopback HTTP for development");
                axum::serve(
                    tcp,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(stop)
                .await
            }
            Self::Https { identity } => {
                let limits = tls_limits()?;
                let router = router.layer(Extension(HttpsRequest));
                let (sender, config) = tokio::sync::watch::channel(identity.serving_config());
                let listener = HttpsListener {
                    tcp,
                    config,
                    pending: FuturesUnordered::new(),
                    per_ip: Arc::new(Mutex::new(HashMap::new())),
                    max_pending: limits.max_pending_handshakes,
                    max_pending_per_ip: limits.max_pending_handshakes_per_ip,
                    handshake_timeout: Duration::from_millis(limits.handshake_timeout_ms),
                };
                tokio::select! {
                    result = axum::serve(listener, HttpsMakeService(router))
                        .with_graceful_shutdown(stop) => result,
                    never = identity.reload(sender, plane) => match never {},
                }
            }
        }
    }
}

impl HttpsListener {
    fn try_acquire_ip_slot(&self, ip: IpAddr) -> Option<HandshakeSlot> {
        let mut guard = self.per_ip.lock().ok()?;
        let count = guard.get(&ip).copied().unwrap_or(0);
        if count >= self.max_pending_per_ip {
            return None;
        }
        *guard.entry(ip).or_insert(0) = count.saturating_add(1);
        Some(HandshakeSlot {
            ip,
            counts: Arc::clone(&self.per_ip),
        })
    }
}

impl Listener for HttpsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let handshake_timeout = self.handshake_timeout;
        loop {
            tokio::select! {
                (stream, address) = Listener::accept(&mut self.tcp),
                    if self.pending.len() < self.max_pending =>
                {
                    let Some(slot) = self.try_acquire_ip_slot(address.ip()) else {
                        drop(stream);
                        continue;
                    };
                    let acceptor = TlsAcceptor::from(Arc::clone(&self.config.borrow()));
                    self.pending.push(Box::pin(async move {
                        let _slot = slot;
                        let stream = tokio::time::timeout(handshake_timeout, acceptor.accept(stream))
                            .await.ok()?.ok()?;
                        Some((stream, address))
                    }));
                }
                result = self.pending.next(), if !self.pending.is_empty() => {
                    if let Some(Some(connection)) = result {
                        return connection;
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

impl<'a> tower::Service<IncomingStream<'a, HttpsListener>> for HttpsMakeService {
    type Response = Router;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Router, Infallible>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, stream: IncomingStream<'a, HttpsListener>) -> Self::Future {
        let addr = *stream.remote_addr();
        ready(Ok(self.0.clone().layer(Extension(ConnectInfo(addr)))))
    }
}

pub(crate) fn server_crypto_provider(
    startup_mode: FipsStartupMode,
) -> io::Result<Arc<rustls::crypto::CryptoProvider>> {
    grdr_egress::rustls_provider_for_mode(startup_mode).map_err(invalid)
}
