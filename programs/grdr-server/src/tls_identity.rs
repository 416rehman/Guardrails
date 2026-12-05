// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The certificate files behind an HTTPS listener, re-read every reload interval. The device
//! listener may also hold a staged certificate with a new key, which it serves once the rotation
//! gate opens.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use grdr_crypto::FipsStartupMode;
use rustls::ServerConfig;
use rustls::server::{WebPkiClientVerifier, danger::ClientCertVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject as _};
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::tls_listener::{server_crypto_provider, tls_limits};
use crate::tls_rotation::{CertificateKey, Choice, TlsRotation};
use crate::tls_verify::{build_client_verifier, invalid, read_pem_verified, validate_server_chain};

type IdentityDigest = [u8; 32];

/// A certificate chain file and its private key file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPairFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// Everything a reload reads, owned so it can move to a blocking thread.
#[derive(Clone)]
struct IdentitySpec {
    current: KeyPairFiles,
    next: Option<KeyPairFiles>,
    client_ca: Option<PathBuf>,
    name: Option<ServerName<'static>>,
    peer_name: Option<ServerName<'static>>,
    startup_mode: FipsStartupMode,
    gated: bool,
}

pub struct TlsIdentity {
    spec: IdentitySpec,
    rotation: Option<Arc<TlsRotation>>,
    digest: IdentityDigest,
    loaded: Loaded,
    served: Choice,
}

/// The configurations built from the files: the current certificate and the staged one.
struct Loaded {
    current: Slot,
    next: Option<Slot>,
}

struct Slot {
    config: Arc<ServerConfig>,
    /// Read only on a gated listener, so other listeners never depend on parsing the leaf.
    key: Option<CertificateKey>,
}

struct KeyPairPem {
    cert: Zeroizing<Vec<u8>>,
    key: Zeroizing<Vec<u8>>,
}

struct IdentityPem {
    current: KeyPairPem,
    next: Option<KeyPairPem>,
    client_ca: Option<Zeroizing<Vec<u8>>>,
}

impl TlsIdentity {
    pub(crate) fn load(
        current: KeyPairFiles,
        client_ca: Option<&Path>,
        name: Option<ServerName<'static>>,
        peer_name: Option<ServerName<'static>>,
        startup_mode: FipsStartupMode,
    ) -> io::Result<Self> {
        let spec = IdentitySpec {
            current,
            next: None,
            client_ca: client_ca.map(Path::to_path_buf),
            name,
            peer_name,
            startup_mode,
            gated: false,
        };
        let (digest, loaded) = spec.load()?;
        Ok(Self {
            spec,
            rotation: None,
            digest,
            loaded,
            served: Choice::Current,
        })
    }

    /// Gates the key the listener serves on `rotation` and stages `next` when its files exist.
    pub(crate) fn gate(
        &mut self,
        rotation: Arc<TlsRotation>,
        next: Option<KeyPairFiles>,
    ) -> io::Result<()> {
        self.spec.next = next;
        self.spec.gated = true;
        let (digest, loaded) = self.spec.load()?;
        self.digest = digest;
        self.loaded = loaded;
        self.rotation = Some(rotation);
        self.served = self.choose();
        Ok(())
    }

    pub(crate) fn serving_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.loaded.slot(self.served).config)
    }

    pub(crate) async fn reload(
        mut self,
        sender: tokio::sync::watch::Sender<Arc<ServerConfig>>,
        plane: &'static str,
    ) -> std::convert::Infallible {
        let interval_ms = tls_limits().map(|l| l.reload_interval_ms).unwrap_or(2_000);
        let mut interval = tokio::time::interval(Duration::from_millis(interval_ms));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_error = None;
        loop {
            interval.tick().await;
            let reloaded = match self.read_replacement().await {
                Ok(replacement) => {
                    last_error = None;
                    replacement.map(|(digest, loaded)| {
                        self.digest = digest;
                        self.loaded = loaded;
                    })
                }
                Err(err) => {
                    let message = err.to_string();
                    if last_error.as_ref() != Some(&message) {
                        warn!(plane, error = %err, "Keeping the last valid HTTPS certificate");
                        last_error = Some(message);
                    }
                    None
                }
            };
            let choice = self.choose();
            if reloaded.is_none() && choice == self.served {
                continue;
            }
            if choice != self.served {
                info!(
                    plane,
                    staged = choice == Choice::Next,
                    "Switching the served HTTPS certificate"
                );
            } else {
                info!(plane, "Reloaded HTTPS certificate");
            }
            self.served = choice;
            sender.send_replace(self.serving_config());
        }
    }

    fn choose(&self) -> Choice {
        let Some(rotation) = &self.rotation else {
            return Choice::Current;
        };
        let Some(current) = &self.loaded.current.key else {
            rotation.clear();
            return Choice::Current;
        };
        let next = self.loaded.next.as_ref().and_then(|slot| slot.key.as_ref());
        rotation.choose(current, next, jiff::Timestamp::now().as_second())
    }

    async fn read_replacement(&self) -> io::Result<Option<(IdentityDigest, Loaded)>> {
        let spec = self.spec.clone();
        let previous = self.digest;
        tokio::task::spawn_blocking(move || {
            let pem = spec.read()?;
            let digest = pem.digest();
            if digest == previous {
                return Ok(None);
            }
            Ok(Some((digest, spec.build(&pem)?)))
        })
        .await
        .map_err(io::Error::other)?
    }
}

impl IdentitySpec {
    fn load(&self) -> io::Result<(IdentityDigest, Loaded)> {
        let pem = self.read()?;
        Ok((pem.digest(), self.build(&pem)?))
    }

    fn read(&self) -> io::Result<IdentityPem> {
        let max_bytes = tls_limits()?.max_pem_bytes;
        let next = match &self.next {
            Some(files) if staged_files_exist(files)? => Some(KeyPairPem::read(files, max_bytes)?),
            _ => None,
        };
        Ok(IdentityPem {
            current: KeyPairPem::read(&self.current, max_bytes)?,
            next,
            client_ca: self
                .client_ca
                .as_deref()
                .map(|path| read_pem_verified(path, max_bytes, false))
                .transpose()?,
        })
    }

    fn build(&self, pem: &IdentityPem) -> io::Result<Loaded> {
        let client_ca = pem.client_ca.as_deref().map(Vec::as_slice);
        let current = self.slot(&pem.current, client_ca)?;
        let next = pem
            .next
            .as_ref()
            .map(|next| self.slot(next, client_ca))
            .transpose()?
            .filter(|slot| slot.key.is_some());
        Ok(Loaded { current, next })
    }

    fn slot(&self, pem: &KeyPairPem, client_ca: Option<&[u8]>) -> io::Result<Slot> {
        let certs = certificates(&pem.cert)?;
        let key = match certs.first() {
            Some(leaf) if self.gated => match CertificateKey::of_leaf(leaf.as_ref()) {
                Ok(key) => Some(key),
                Err(err) => {
                    warn!(error = %err, "The HTTPS certificate's key cannot be pinned");
                    None
                }
            },
            _ => None,
        };
        Ok(Slot {
            config: self.config(certs, &pem.key, client_ca)?,
            key,
        })
    }

    fn config(
        &self,
        certs: Vec<CertificateDer<'static>>,
        key_pem: &[u8],
        client_ca: Option<&[u8]>,
    ) -> io::Result<Arc<ServerConfig>> {
        let provider = server_crypto_provider(self.startup_mode)?;
        let verifier: Arc<dyn ClientCertVerifier> = match client_ca {
            Some(pem) => build_client_verifier(certificates(pem)?, Arc::clone(&provider))?,
            None => WebPkiClientVerifier::no_client_auth(),
        };
        validate_server_chain(
            &certs,
            self.name.as_ref(),
            self.peer_name.as_ref(),
            &provider,
        )?;
        let mut keys = PrivateKeyDer::pem_slice_iter(key_pem);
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

impl Loaded {
    fn slot(&self, choice: Choice) -> &Slot {
        match (choice, &self.next) {
            (Choice::Next, Some(next)) => next,
            _ => &self.current,
        }
    }
}

impl KeyPairPem {
    fn read(files: &KeyPairFiles, max_bytes: u64) -> io::Result<Self> {
        Ok(Self {
            cert: read_pem_verified(&files.cert, max_bytes, false)?,
            key: read_pem_verified(&files.key, max_bytes, true)?,
        })
    }
}

impl IdentityPem {
    /// One hash over every file, so a change to any of them rebuilds the configurations.
    fn digest(&self) -> IdentityDigest {
        let mut parts = Vec::with_capacity(5 * 33);
        let mut add = |pem: Option<&[u8]>| match pem {
            Some(pem) => {
                parts.push(1);
                parts.extend_from_slice(&grdr_crypto::sha256_digest(pem));
            }
            None => parts.push(0),
        };
        add(Some(&self.current.cert));
        add(Some(&self.current.key));
        add(self.next.as_ref().map(|next| next.cert.as_slice()));
        add(self.next.as_ref().map(|next| next.key.as_slice()));
        add(self.client_ca.as_deref().map(Vec::as_slice));
        grdr_crypto::sha256_digest(&parts)
    }
}

/// A staged certificate is optional: with neither file present nothing is staged, and with only
/// one of them the files are being replaced, which a later reload picks up.
fn staged_files_exist(files: &KeyPairFiles) -> io::Result<bool> {
    let present = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    };
    match (present(&files.cert)?, present(&files.key)?) {
        (false, false) => Ok(false),
        (true, true) => Ok(true),
        _ => Err(invalid(
            "the staged certificate needs both `tls.next_cert_file` and `tls.next_key_file`",
        )),
    }
}

pub(crate) fn certificates(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)
}
