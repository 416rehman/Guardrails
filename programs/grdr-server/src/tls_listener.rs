// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::ready;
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
use rustls::server::{WebPkiClientVerifier, danger::ClientCertVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::tls_rotation::{Admission, CertificateKey, TlsRotation};
use crate::tls_verify::{build_client_verifier, invalid, read_pem_verified, validate_server_chain};

type IdentityDigest = ([u8; 32], [u8; 32], Option<[u8; 32]>);

#[derive(Clone, Copy)]
pub struct HttpsRequest;

pub enum Transport {
    LoopbackHttp,
    Https {
        identity: Box<TlsIdentity>,
        initial: Arc<ServerConfig>,
    },
}

pub struct TlsIdentity {
    cert_path: PathBuf,
    key_path: PathBuf,
    client_ca_path: Option<PathBuf>,
    name: Option<ServerName<'static>>,
    peer_name: Option<ServerName<'static>>,
    startup_mode: FipsStartupMode,
    digest: IdentityDigest,
    serving_key: CertificateKey,
    rotation: Option<Arc<TlsRotation>>,
}

struct IdentityPem {
    cert: Zeroizing<Vec<u8>>,
    key: Zeroizing<Vec<u8>>,
    client_ca: Option<Zeroizing<Vec<u8>>>,
}

struct TlsSnapshot {
    config: Arc<ServerConfig>,
    digest: IdentityDigest,
    key: CertificateKey,
}

/// The certificate files compared with what the listener serves and what it holds back.
enum Replacement {
    Unchanged,
    Held,
    New(TlsSnapshot),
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

fn tls_limits() -> io::Result<&'static ServerTlsLimits> {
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
            (Some(cert), Some(key)) => {
                let (identity, initial) =
                    TlsIdentity::load(cert, key, client_ca, name, peer_name, startup_mode)?;
                Ok(Self::Https {
                    identity: Box::new(identity),
                    initial,
                })
            }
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

    /// Gates every change of the certificate key on `rotation` and reports the serving key to it.
    #[must_use]
    pub fn with_rotation(mut self, rotation: Arc<TlsRotation>) -> Self {
        if let Self::Https { identity, .. } = &mut self {
            rotation.serve(identity.serving_key.clone());
            identity.rotation = Some(rotation);
        }
        self
    }

    pub async fn serve(
        self,
        tcp: TcpListener,
        router: Router,
        plane: &'static str,
    ) -> io::Result<()> {
        match self {
            Self::LoopbackHttp => {
                info!(plane, "Using loopback HTTP for development");
                axum::serve(
                    tcp,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
            }
            Self::Https { identity, initial } => {
                let limits = tls_limits()?;
                let router = router.layer(Extension(HttpsRequest));
                let (sender, config) = tokio::sync::watch::channel(initial);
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
                    result = axum::serve(listener, HttpsMakeService(router)) => result,
                    never = identity.reload(sender, plane) => match never {},
                }
            }
        }
    }
}

impl TlsIdentity {
    fn load(
        cert_path: PathBuf,
        key_path: PathBuf,
        client_ca: Option<&Path>,
        name: Option<ServerName<'static>>,
        peer_name: Option<ServerName<'static>>,
        startup_mode: FipsStartupMode,
    ) -> io::Result<(Self, Arc<ServerConfig>)> {
        let client_ca_path = client_ca.map(Path::to_path_buf);
        let pem = IdentityPem::read(&cert_path, &key_path, client_ca_path.as_deref())?;
        let current = pem.config(name.as_ref(), peer_name.as_ref(), startup_mode)?;
        let identity = Self {
            cert_path,
            key_path,
            client_ca_path,
            name,
            peer_name,
            startup_mode,
            digest: pem.digest(),
            serving_key: pem.leaf_key()?,
            rotation: None,
        };
        Ok((identity, current))
    }

    async fn reload(
        mut self,
        sender: tokio::sync::watch::Sender<Arc<ServerConfig>>,
        plane: &'static str,
    ) -> std::convert::Infallible {
        let interval_ms = tls_limits().map(|l| l.reload_interval_ms).unwrap_or(2_000);
        let mut interval = tokio::time::interval(Duration::from_millis(interval_ms));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_error = None;
        let mut held: Option<TlsSnapshot> = None;
        loop {
            interval.tick().await;
            match self.read_replacement(held.as_ref().map(|s| s.digest)).await {
                Ok(Replacement::New(snapshot)) => {
                    last_error = None;
                    held = self.offer(snapshot, &sender, plane);
                    if held.is_some() {
                        info!(
                            plane,
                            "Holding the new HTTPS certificate until pinned devices accept its key"
                        );
                    }
                }
                Ok(Replacement::Held) => {
                    last_error = None;
                    held = held.and_then(|snapshot| self.offer(snapshot, &sender, plane));
                }
                Ok(Replacement::Unchanged) => {
                    last_error = None;
                    if held.take().is_some()
                        && let Some(rotation) = &self.rotation
                    {
                        rotation.serve(self.serving_key.clone());
                    }
                }
                Err(err) => {
                    let message = err.to_string();
                    if last_error.as_ref() != Some(&message) {
                        warn!(plane, error = %err, "Keeping the last valid HTTPS certificate");
                        last_error = Some(message);
                    }
                }
            }
        }
    }

    /// Serves `snapshot` when the rotation gate admits it, otherwise returns it to be held.
    fn offer(
        &mut self,
        snapshot: TlsSnapshot,
        sender: &tokio::sync::watch::Sender<Arc<ServerConfig>>,
        plane: &'static str,
    ) -> Option<TlsSnapshot> {
        let admission = self.rotation.as_ref().map_or(Admission::Serve, |rotation| {
            rotation.admit(&snapshot.key, jiff::Timestamp::now().as_second())
        });
        if admission == Admission::Wait {
            return Some(snapshot);
        }
        sender.send_replace(snapshot.config);
        self.digest = snapshot.digest;
        if let Some(rotation) = &self.rotation {
            rotation.serve(snapshot.key.clone());
        }
        self.serving_key = snapshot.key;
        info!(plane, "Reloaded HTTPS certificate");
        None
    }

    async fn read_replacement(&self, held: Option<IdentityDigest>) -> io::Result<Replacement> {
        let (cert, key, client_ca) = (
            self.cert_path.clone(),
            self.key_path.clone(),
            self.client_ca_path.clone(),
        );
        let previous = self.digest;
        let name = self.name.clone();
        let peer_name = self.peer_name.clone();
        let startup_mode = self.startup_mode;
        tokio::task::spawn_blocking(move || {
            let pem = IdentityPem::read(&cert, &key, client_ca.as_deref())?;
            let digest = pem.digest();
            if digest == previous {
                return Ok(Replacement::Unchanged);
            }
            if held == Some(digest) {
                return Ok(Replacement::Held);
            }
            Ok(Replacement::New(TlsSnapshot {
                config: pem.config(name.as_ref(), peer_name.as_ref(), startup_mode)?,
                digest,
                key: pem.leaf_key()?,
            }))
        })
        .await
        .map_err(io::Error::other)?
    }
}

impl IdentityPem {
    fn read(cert_path: &Path, key_path: &Path, client_ca_path: Option<&Path>) -> io::Result<Self> {
        let max_bytes = tls_limits()?.max_pem_bytes;
        Ok(Self {
            cert: read_pem_verified(cert_path, max_bytes, false)?,
            key: read_pem_verified(key_path, max_bytes, true)?,
            client_ca: client_ca_path
                .map(|path| read_pem_verified(path, max_bytes, false))
                .transpose()?,
        })
    }

    fn digest(&self) -> IdentityDigest {
        (
            grdr_crypto::sha256_digest(&self.cert),
            grdr_crypto::sha256_digest(&self.key),
            self.client_ca
                .as_deref()
                .map(|pem| grdr_crypto::sha256_digest(pem.as_slice())),
        )
    }

    fn leaf_key(&self) -> io::Result<CertificateKey> {
        let certs = certificates(&self.cert)?;
        let leaf = certs
            .first()
            .ok_or_else(|| invalid("the certificate file holds no certificate"))?;
        CertificateKey::of_leaf(leaf.as_ref()).map_err(invalid)
    }

    fn config(
        &self,
        name: Option<&ServerName<'_>>,
        peer_name: Option<&ServerName<'_>>,
        startup_mode: FipsStartupMode,
    ) -> io::Result<Arc<ServerConfig>> {
        let provider = server_crypto_provider(startup_mode)?;
        let verifier: Arc<dyn ClientCertVerifier> = match self.client_ca.as_deref() {
            Some(pem) => build_client_verifier(certificates(pem)?, Arc::clone(&provider))?,
            None => WebPkiClientVerifier::no_client_auth(),
        };
        let certs = certificates(&self.cert)?;
        validate_server_chain(&certs, name, peer_name, &provider)?;
        let mut keys = PrivateKeyDer::pem_slice_iter(&self.key);
        let key = keys
            .next()
            .ok_or_else(|| invalid("empty TLS private key"))?
            .map_err(invalid)?;
        if keys.next().is_some() {
            return Err(invalid("provide exactly one TLS private key"));
        }
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(invalid)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(invalid)?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(config))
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

fn certificates(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)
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
