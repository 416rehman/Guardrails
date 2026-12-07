// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Ephemeral in-memory ECDSA P-256 CA and NameConstrained leaf certificate cache
//! (`SR-38`, `N-20`), unified 24-hour pinning failure cache, and OS verifier builders.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use grdr_crypto::{fill_random, sha256_digest};
use grdr_strings::BRAND_NAME;
use grdr_wire::peer_auth::Profile;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::CryptoProvider;
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls_platform_verifier::Verifier;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ProxyError;
use crate::peer_provenance::PeerProcess;
use crate::tls_ca_der::{LeafCertSpec, build_ca_cert_der, build_leaf_cert_der};
use crate::tls_policy::{SwgCoexistenceManifest, host_matches_rule};

pub const EPHEMERAL_CA_VALIDITY_SECS: i64 = 7 * 86_400;
pub const EPHEMERAL_LEAF_VALIDITY_SECS: i64 = 24 * 3_600;
pub const LEAF_CACHE_MAX_ENTRIES: usize = 256;
pub const PINNING_FAILURE_TTL_SECS: i64 = 24 * 3_600;
pub const PINNING_CACHE_MAX_ENTRIES: usize = 1_024;
pub const PINNING_COVERAGE_GAP_RULE: &str = "net.pinning.coverage-gap";
const CLOCK_SKEW_LEEWAY_SECS: i64 = 60;
const LEAF_RENEW_SAFETY_SECS: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsInterceptionMode {
    #[default]
    Off,
    Selective,
}

#[derive(Debug, Clone)]
struct LeafCacheEntry {
    certified_key: Arc<CertifiedKey>,
    expires_at_s: i64,
}

#[derive(Debug, Default)]
struct LeafCacheState {
    entries: BTreeMap<(u64, String), LeafCacheEntry>,
    lru_order: VecDeque<(u64, String)>,
}

struct CaState {
    generation: u64,
    ca_signing_key: Arc<dyn SigningKey>,
    ca_cert_der: CertificateDer<'static>,
    ca_ski: [u8; 20],
    ca_cn: String,
    expires_at_s: i64,
    permitted_dns_subtrees: Vec<String>,
}

/// Ephemeral in-memory ECDSA P-256 TLS interception CA. Private keys reside solely in memory
/// and are never written to disk, IPC, or OS certificate stores.
pub struct EphemeralMitmCa {
    ca_state: Mutex<CaState>,
    leaf_cache: Mutex<LeafCacheState>,
}

type PinningKey = (String, String, PeerProcess);

/// Outcome of reporting a client's refusal of the interception leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinningRecord {
    Recorded,
    PeerUnattributed,
}

#[derive(Debug, Default)]
struct PinningCacheState {
    failures: BTreeMap<PinningKey, i64>,
    order: VecDeque<PinningKey>,
}

#[derive(Debug, Default)]
pub struct PinningFailureCache {
    state: Mutex<PinningCacheState>,
}

impl std::fmt::Debug for CaState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaState")
            .field("generation", &self.generation)
            .field("ca_cn", &self.ca_cn)
            .field("expires_at_s", &self.expires_at_s)
            .field("ca_keypair", &"[REDACTED]")
            .finish()
    }
}

impl std::fmt::Debug for EphemeralMitmCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralMitmCa")
            .field("storage", &"in_memory_ephemeral_p256")
            .finish()
    }
}

impl Drop for EphemeralMitmCa {
    fn drop(&mut self) {
        if let Ok(mut cache) = self.leaf_cache.lock() {
            cache.entries.clear();
            cache.lru_order.clear();
        }
    }
}

impl EphemeralMitmCa {
    pub fn generate(
        profile: Profile,
        manifest: &SwgCoexistenceManifest,
        now_s: i64,
    ) -> Result<Self, ProxyError> {
        if profile != Profile::Protected {
            return Err(ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0003: selective TLS interception refused outside Profile::Protected (got {:?})",
                profile
            )));
        }
        let subtrees = collect_permitted_dns_subtrees(manifest)?;
        let initial_ca = build_ca_state(1, subtrees, now_s)?;
        Ok(Self {
            ca_state: Mutex::new(initial_ca),
            leaf_cache: Mutex::new(LeafCacheState::default()),
        })
    }

    pub fn ca_cert_der(&self) -> Result<CertificateDer<'static>, ProxyError> {
        let guard = self
            .ca_state
            .lock()
            .map_err(|_| ProxyError::Transport("CA lock poisoned".into()))?;
        Ok(guard.ca_cert_der.clone())
    }

    pub fn generation(&self) -> Result<u64, ProxyError> {
        let guard = self
            .ca_state
            .lock()
            .map_err(|_| ProxyError::Transport("CA lock poisoned".into()))?;
        Ok(guard.generation)
    }

    pub fn rotate_ca(&self, now_s: i64) -> Result<u64, ProxyError> {
        let next_gen = {
            let mut ca_guard = self
                .ca_state
                .lock()
                .map_err(|_| ProxyError::Transport("CA lock poisoned".into()))?;
            let generation = ca_guard.generation.saturating_add(1);
            let subtrees = ca_guard.permitted_dns_subtrees.clone();
            *ca_guard = build_ca_state(generation, subtrees, now_s)?;
            generation
        };
        if let Ok(mut cache) = self.leaf_cache.lock() {
            cache.entries.clear();
            cache.lru_order.clear();
        }
        Ok(next_gen)
    }

    pub fn leaf_for_host(&self, host: &str, now_s: i64) -> Result<Arc<CertifiedKey>, ProxyError> {
        let normalized = normalize_dns_host(host)?;
        let (generation, ca_signing_key, ca_cert_der, ca_ski, ca_cn, subtrees) = {
            let mut ca_guard = self
                .ca_state
                .lock()
                .map_err(|_| ProxyError::Transport("CA lock poisoned".into()))?;
            if now_s >= ca_guard.expires_at_s.saturating_sub(LEAF_RENEW_SAFETY_SECS) {
                let next_generation = ca_guard.generation.saturating_add(1);
                let subtrees = ca_guard.permitted_dns_subtrees.clone();
                *ca_guard = build_ca_state(next_generation, subtrees, now_s)?;
                if let Ok(mut cache) = self.leaf_cache.lock() {
                    cache.entries.clear();
                    cache.lru_order.clear();
                }
            }
            (
                ca_guard.generation,
                Arc::clone(&ca_guard.ca_signing_key),
                ca_guard.ca_cert_der.clone(),
                ca_guard.ca_ski,
                ca_guard.ca_cn.clone(),
                ca_guard.permitted_dns_subtrees.clone(),
            )
        };

        if !subtrees
            .iter()
            .any(|subtree| host_matches_rule(&normalized, subtree))
        {
            return Err(ProxyError::PolicyDenied(format!(
                "GRDR-PROXY-0003: host `{normalized}` outside permitted CA NameConstraints"
            )));
        }

        let key = (generation, normalized.clone());
        {
            let mut cache = self
                .leaf_cache
                .lock()
                .map_err(|_| ProxyError::Transport("leaf cache lock poisoned".into()))?;
            if let Some(found) = cache.entries.get(&key)
                && now_s < found.expires_at_s.saturating_sub(LEAF_RENEW_SAFETY_SECS)
            {
                let cert = Arc::clone(&found.certified_key);
                cache.lru_order.retain(|existing| existing != &key);
                cache.lru_order.push_back(key);
                return Ok(cert);
            }
            cache.entries.remove(&key);
            cache.lru_order.retain(|existing| existing != &key);
        }

        let (leaf_signing_key, leaf_spki_der) = generate_p256_signing_key()?;
        let not_before_s = now_s.saturating_sub(CLOCK_SKEW_LEEWAY_SECS);
        let not_after_s = now_s.saturating_add(EPHEMERAL_LEAF_VALIDITY_SECS);
        let leaf_cert = build_leaf_cert_der(LeafCertSpec {
            ca_cn: &ca_cn,
            ca_ski: &ca_ski,
            ca_signing_key: ca_signing_key.as_ref(),
            dns_host: &normalized,
            leaf_spki_der: &leaf_spki_der,
            not_before_s,
            not_after_s,
        })?;
        let certified = Arc::new(CertifiedKey::new(
            vec![leaf_cert, ca_cert_der],
            leaf_signing_key,
        ));

        let mut cache = self
            .leaf_cache
            .lock()
            .map_err(|_| ProxyError::Transport("leaf cache lock poisoned".into()))?;
        cache.lru_order.retain(|existing| existing != &key);
        while cache.entries.len() >= LEAF_CACHE_MAX_ENTRIES {
            let Some(evicted) = cache.lru_order.pop_front() else {
                break;
            };
            cache.entries.remove(&evicted);
        }
        cache.entries.insert(
            key.clone(),
            LeafCacheEntry {
                certified_key: Arc::clone(&certified),
                expires_at_s: not_after_s,
            },
        );
        cache.lru_order.push_back(key);
        Ok(certified)
    }

    pub fn server_config_for_host(
        &self,
        host: &str,
        alpn_protocols: Vec<Vec<u8>>,
        now_s: i64,
    ) -> Result<ServerConfig, ProxyError> {
        let certified = self.leaf_for_host(host, now_s)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ProxyError::Transport(format!("rustls server config versions: {e}")))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        cfg.alpn_protocols = alpn_protocols;
        Ok(cfg)
    }
}

impl PinningFailureCache {
    /// Marks `host` as pinned for one OS process only. A session token can be held by several
    /// processes, so a refusal by one of them must never switch inspection off for the others;
    /// a peer the kernel cannot attribute is not recorded.
    pub fn record_failure(
        &self,
        host: &str,
        program: &str,
        peer: PeerProcess,
        now_s: i64,
    ) -> PinningRecord {
        let Some(key) = pinning_key(host, program, peer) else {
            return PinningRecord::PeerUnattributed;
        };
        let Ok(mut state) = self.state.lock() else {
            return PinningRecord::PeerUnattributed;
        };
        state.order.retain(|existing| existing != &key);
        if !state.failures.contains_key(&key) {
            while state.failures.len() >= PINNING_CACHE_MAX_ENTRIES {
                let Some(oldest) = state.order.pop_front() else {
                    break;
                };
                state.failures.remove(&oldest);
            }
        }
        state.failures.insert(key.clone(), now_s);
        state.order.push_back(key);
        PinningRecord::Recorded
    }

    #[must_use]
    pub fn is_degraded(&self, host: &str, program: &str, peer: PeerProcess, now_s: i64) -> bool {
        let Some(key) = pinning_key(host, program, peer) else {
            return false;
        };
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let Some(&failed_at) = state.failures.get(&key) else {
            return false;
        };
        if now_s.saturating_sub(failed_at) < PINNING_FAILURE_TTL_SECS {
            true
        } else {
            state.failures.remove(&key);
            state.order.retain(|existing| existing != &key);
            false
        }
    }
}

fn pinning_key(host: &str, program: &str, peer: PeerProcess) -> Option<PinningKey> {
    let PeerProcess::Attributed { .. } = peer else {
        return None;
    };
    Some((
        host.trim().to_ascii_lowercase(),
        program.trim().to_ascii_lowercase(),
        peer,
    ))
}

pub fn build_upstream_verifier(
    extra_roots_for_harness: &[CertificateDer<'static>],
) -> Result<(Arc<CryptoProvider>, Arc<dyn ServerCertVerifier>), ProxyError> {
    let provider: Arc<CryptoProvider> = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier: Arc<dyn ServerCertVerifier> =
        if extra_roots_for_harness.is_empty() {
            Arc::new(Verifier::new(Arc::clone(&provider)).map_err(|e| {
                ProxyError::Transport(format!("platform verifier init failed: {e}"))
            })?)
        } else {
            let mut store = rustls::RootCertStore::empty();
            for cert in extra_roots_for_harness {
                store
                    .add(cert.clone())
                    .map_err(|e| ProxyError::Transport(format!("invalid harness root CA: {e}")))?;
            }
            WebPkiServerVerifier::builder_with_provider(Arc::new(store), Arc::clone(&provider))
                .build()
                .map_err(|e| ProxyError::Transport(format!("webpki verifier build failed: {e}")))?
        };
    Ok((provider, verifier))
}

pub fn build_upstream_client_config_with_verifier(
    provider: Arc<CryptoProvider>,
    verifier: Arc<dyn ServerCertVerifier>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<ClientConfig, ProxyError> {
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| ProxyError::Transport(format!("rustls versions config: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

pub fn build_upstream_client_config(
    alpn_protocols: Vec<Vec<u8>>,
    extra_roots_for_harness: &[CertificateDer<'static>],
) -> Result<ClientConfig, ProxyError> {
    let (provider, verifier) = build_upstream_verifier(extra_roots_for_harness)?;
    build_upstream_client_config_with_verifier(provider, verifier, alpn_protocols)
}

fn collect_permitted_dns_subtrees(
    manifest: &SwgCoexistenceManifest,
) -> Result<Vec<String>, ProxyError> {
    let mut out = Vec::new();
    for entry in &manifest.intercept_eligible_hosts {
        let raw = entry.host_suffix.trim().to_ascii_lowercase();
        let cleaned = raw.trim_start_matches("*.").trim_start_matches('.');
        let normalized = normalize_dns_host(cleaned)?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    if out.is_empty() {
        return Err(ProxyError::PolicyDenied(
            "GRDR-PROXY-0003: intercept_eligible_hosts cannot be empty when activating selective CA"
                .into(),
        ));
    }
    Ok(out)
}

fn normalize_dns_host(host: &str) -> Result<String, ProxyError> {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.contains('*')
        || trimmed.contains("..")
        || trimmed.contains(':')
        || trimmed.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(ProxyError::Sr39Rejected(format!(
            "invalid DNS host `{host}` for X.509 NameConstraints/SAN"
        )));
    }
    let valid = trimmed.split('.').all(|lbl| {
        !lbl.is_empty()
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    if !valid {
        return Err(ProxyError::Sr39Rejected(format!(
            "invalid DNS label in `{host}`"
        )));
    }
    Ok(trimmed)
}

fn generate_p256_signing_key() -> Result<(Arc<dyn SigningKey>, Vec<u8>), ProxyError> {
    const PKCS8_P256_PREFIX: &[u8] = &[
        0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02,
        0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25,
        0x02, 0x01, 0x01, 0x04, 0x20,
    ];
    for _ in 0..16 {
        let mut scalar = Zeroizing::new([0u8; 32]);
        fill_random(scalar.as_mut())
            .map_err(|e| ProxyError::Transport(format!("P-256 scalar entropy failed: {e}")))?;
        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(
            PKCS8_P256_PREFIX.len().saturating_add(32),
        ));
        pkcs8.extend_from_slice(PKCS8_P256_PREFIX);
        pkcs8.extend_from_slice(scalar.as_ref());
        let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_slice()));
        if let Ok(key) = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&priv_key)
            && let Some(spki_bytes) = key.public_key().map(|s| s.as_ref().to_vec())
        {
            return Ok((key, spki_bytes));
        }
    }
    Err(ProxyError::Transport(
        "ECDSA P-256 key generation exhausted scalar retries".into(),
    ))
}

fn build_ca_state(
    generation: u64,
    permitted_dns_subtrees: Vec<String>,
    now_s: i64,
) -> Result<CaState, ProxyError> {
    let (ca_signing_key, ca_spki_der) = generate_p256_signing_key()?;
    let full_digest = sha256_digest(&ca_spki_der);
    let mut ca_ski = [0u8; 20];
    ca_ski.copy_from_slice(full_digest.get(..20).unwrap_or(&full_digest));
    let [b0, b1, b2, b3, ..] = ca_ski;
    let ski_tag = format!("{b0:02x}{b1:02x}{b2:02x}{b3:02x}");
    let ca_cn = format!("{BRAND_NAME} Proxy CA g{generation}-{ski_tag}");
    let not_before_s = now_s.saturating_sub(CLOCK_SKEW_LEEWAY_SECS);
    let not_after_s = now_s.saturating_add(EPHEMERAL_CA_VALIDITY_SECS);
    let ca_cert_der = build_ca_cert_der(
        &ca_cn,
        &ca_ski,
        ca_signing_key.as_ref(),
        &ca_spki_der,
        &permitted_dns_subtrees,
        not_before_s,
        not_after_s,
    )?;
    Ok(CaState {
        generation,
        ca_signing_key,
        ca_cert_der,
        ca_ski,
        ca_cn,
        expires_at_s: not_after_s,
        permitted_dns_subtrees,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_policy::load_swg_coexistence_manifest;
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::ServerCertVerifier;
    use rustls_pki_types::{ServerName, UnixTime};
    use std::time::Duration;

    #[test]
    fn refuses_user_and_inherited_profiles_and_enforces_p256_name_constraints() {
        let manifest = load_swg_coexistence_manifest(Profile::Protected).unwrap();
        let now_s = 1_760_000_000_i64;
        assert!(EphemeralMitmCa::generate(Profile::User, &manifest, now_s).is_err());
        assert!(EphemeralMitmCa::generate(Profile::Inherited, &manifest, now_s).is_err());

        let ca = EphemeralMitmCa::generate(Profile::Protected, &manifest, now_s).unwrap();
        let ca_der = ca.ca_cert_der().unwrap();
        assert!(!ca_der.as_ref().is_empty());

        assert!(ca.leaf_for_host("evil.example.com", now_s).is_err());

        let leaf = ca.leaf_for_host("api.anthropic.com", now_s).unwrap();
        let mut store = rustls::RootCertStore::empty();
        store.add(ca_der).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider)
            .build()
            .unwrap();

        let unix_now = UnixTime::since_unix_epoch(Duration::from_secs(1_760_000_060));
        let anthropic_sn = ServerName::try_from("api.anthropic.com").unwrap();
        verifier
            .verify_server_cert(&leaf.cert[0], &leaf.cert[1..], &anthropic_sn, &[], unix_now)
            .expect("P-256 leaf must satisfy CA X.509 NameConstraints");

        let evil_cert = {
            let guard = ca.ca_state.lock().unwrap();
            let (_evil_key, evil_spki_der) = generate_p256_signing_key().unwrap();
            build_leaf_cert_der(LeafCertSpec {
                ca_cn: &guard.ca_cn,
                ca_ski: &guard.ca_ski,
                ca_signing_key: guard.ca_signing_key.as_ref(),
                dns_host: "evil.example.com",
                leaf_spki_der: &evil_spki_der,
                not_before_s: now_s - 60,
                not_after_s: now_s + 3600,
            })
            .unwrap()
        };
        let evil_sn = ServerName::try_from("evil.example.com").unwrap();
        assert!(
            verifier
                .verify_server_cert(&evil_cert, &[], &evil_sn, &[], unix_now)
                .is_err(),
            "X.509 NameConstraints must reject non-manifest hostname"
        );

        let g1 = ca.generation().unwrap();
        let g2 = ca.rotate_ca(now_s + 100).unwrap();
        assert!(g2 > g1);
    }

    const PEER_A_KEY: grdr_peer_os::ProcessKey = grdr_peer_os::ProcessKey {
        pid: 4_001,
        started_at_ticks: 1,
    };
    const PEER_A: PeerProcess = attributed(PEER_A_KEY);
    const PEER_B: PeerProcess = attributed(grdr_peer_os::ProcessKey {
        pid: 4_002,
        ..PEER_A_KEY
    });

    const fn attributed(process: grdr_peer_os::ProcessKey) -> PeerProcess {
        PeerProcess::Attributed {
            principal: grdr_peer_os::tcp_peer::LoopbackPrincipal::UnixUid(1000),
            process,
        }
    }

    #[test]
    fn pinning_failure_cache_dedups_and_bounds_eviction() {
        let cache = PinningFailureCache::default();
        let t0 = 1_760_000_000_i64;
        assert!(!cache.is_degraded("api.anthropic.com", "claude-code", PEER_A, t0));
        assert_eq!(
            cache.record_failure("api.anthropic.com", "claude-code", PEER_A, t0),
            PinningRecord::Recorded
        );
        cache.record_failure("api.anthropic.com", "claude-code", PEER_A, t0 + 10);
        {
            let guard = cache.state.lock().unwrap();
            assert_eq!(guard.order.len(), 1);
            assert_eq!(guard.failures.len(), 1);
        }
        assert!(cache.is_degraded("API.Anthropic.com", "Claude-Code", PEER_A, t0 + 3_600));
        assert!(!cache.is_degraded("api.openai.com", "claude-code", PEER_A, t0 + 3_600));
        assert!(!cache.is_degraded(
            "api.anthropic.com",
            "claude-code",
            PEER_A,
            t0 + PINNING_FAILURE_TTL_SECS + 11
        ));

        for idx in 0..(PINNING_CACHE_MAX_ENTRIES + 50) {
            cache.record_failure(&format!("host-{idx}.example"), "agent", PEER_A, t0 + 20_000);
        }
        let guard = cache.state.lock().unwrap();
        assert!(guard.failures.len() <= PINNING_CACHE_MAX_ENTRIES);
        assert_eq!(guard.order.len(), guard.failures.len());
    }

    #[test]
    fn one_refusing_process_cannot_switch_inspection_off_for_another() {
        let cache = PinningFailureCache::default();
        let t0 = 1_760_000_000_i64;
        cache.record_failure("api.anthropic.com", "claude-code", PEER_A, t0);
        assert!(cache.is_degraded("api.anthropic.com", "claude-code", PEER_A, t0 + 1));
        assert!(
            !cache.is_degraded("api.anthropic.com", "claude-code", PEER_B, t0 + 1),
            "a second process of the same session must stay inspected"
        );
        let reused_pid = attributed(grdr_peer_os::ProcessKey {
            started_at_ticks: 2,
            ..PEER_A_KEY
        });
        assert!(!cache.is_degraded("api.anthropic.com", "claude-code", reused_pid, t0 + 1));
        assert_eq!(
            cache.record_failure(
                "api.anthropic.com",
                "claude-code",
                PeerProcess::Unattributed,
                t0
            ),
            PinningRecord::PeerUnattributed
        );
        assert!(!cache.is_degraded(
            "api.anthropic.com",
            "claude-code",
            PeerProcess::Unattributed,
            t0 + 1
        ));
    }

    #[test]
    fn windows_desktop_user_sids_isolate_pinning_failures_across_accounts() {
        let cache = PinningFailureCache::default();
        let t0 = 1_760_000_000_i64;
        let user_a_sid = grdr_peer_os::tcp_peer::WindowsSid::parse("S-1-5-21-10-20-30-1001")
            .expect("valid user A SID");
        let user_b_sid = grdr_peer_os::tcp_peer::WindowsSid::parse("S-1-5-21-10-20-30-1002")
            .expect("valid user B SID");
        let shared_pid_key = PEER_A_KEY;
        let peer_user_a = PeerProcess::Attributed {
            principal: grdr_peer_os::tcp_peer::LoopbackPrincipal::WindowsDesktopUser(user_a_sid),
            process: shared_pid_key,
        };
        let peer_user_b = PeerProcess::Attributed {
            principal: grdr_peer_os::tcp_peer::LoopbackPrincipal::WindowsDesktopUser(user_b_sid),
            process: shared_pid_key,
        };

        assert_eq!(
            cache.record_failure("api.anthropic.com", "claude-code", peer_user_a, t0),
            PinningRecord::Recorded
        );
        assert!(cache.is_degraded("api.anthropic.com", "claude-code", peer_user_a, t0 + 1));
        assert!(
            !cache.is_degraded("api.anthropic.com", "claude-code", peer_user_b, t0 + 1),
            "pinning degradation for one Windows desktop SID must not degrade another user SID"
        );
    }

    #[test]
    fn ca_name_constraints_exclude_the_amazonaws_com_apex() {
        let manifest =
            crate::tls_policy::load_swg_coexistence_manifest(Profile::Protected).unwrap();
        let subtrees = collect_permitted_dns_subtrees(&manifest).unwrap();
        assert!(!subtrees.iter().any(|s| s == "amazonaws.com"));
        assert!(subtrees.contains(&"bedrock-runtime.us-east-1.amazonaws.com".to_owned()));
        assert!(subtrees.contains(&"api.anthropic.com".to_owned()));
    }
}
