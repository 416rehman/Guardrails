// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! X.509 SPKI SHA-256 TLS pinning, certificate pin configuration, and bounded async DNS.

use std::io::Read as _;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use grdr_crypto::sha256_hex;
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::x509_ca::parse_x509_ca_constraints_der;
use reqwest::ClientBuilder;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use zeroize::Zeroizing;

use crate::error::UplinkError;
use crate::tls_verifier::{
    build_tls_client_config, extract_spki_sha256_hex_from_der, parse_offline_crls,
};

const DNS_RESOLVE_TIMEOUT_MS: u64 = 2_000;

/// Minimum TLS protocol policy enforced by `grdr-uplink` (`D-22`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsVersionPolicy {
    /// Enforce TLS 1.3 only (default when direct or SPKI-pinned).
    #[default]
    Tls13Only,
    /// Allow TLS 1.2 fallback strictly when no SPKI pins are configured (e.g. unpinned inspecting middleboxes).
    AllowTls12FallbackWhenUnpinned,
}

/// Optional FIPS validation gate for TLS cipher suites and key exchange groups.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FipsTlsMode {
    #[default]
    Standard,
    RequireValidated,
}

/// Client mTLS identity (certificate chain DER + zeroizing private key DER).
#[derive(Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    cert_chain_der: Vec<Vec<u8>>,
    private_key_der: Zeroizing<Vec<u8>>,
    fingerprint_sha256: String,
}

/// Extended TLS 1.3 transport configuration: protocol version floor, offline CRLs, mTLS identity,
/// and FIPS validation posture (`D-22`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsTransportOptions {
    pub version_policy: TlsVersionPolicy,
    pub offline_crls_der: Vec<Vec<u8>>,
    pub client_identity: Option<ClientIdentity>,
    pub fips_mode: FipsTlsMode,
}

/// TLS certificate and SubjectPublicKeyInfo (SPKI) pinning policy for outbound HTTPS dials.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsPinPolicy {
    pub pinned_spki_sha256: Vec<String>,
    pub pinned_certs_der: Vec<Vec<u8>>,
}

impl std::fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("cert_count", &self.cert_chain_der.len())
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .finish_non_exhaustive()
    }
}

impl ClientIdentity {
    /// Construct a client mTLS identity from DER-encoded certificate chain and private key bytes.
    pub fn from_der(
        cert_chain_der: Vec<Vec<u8>>,
        private_key_der: Vec<u8>,
    ) -> Result<Self, UplinkError> {
        Self::from_der_zeroizing(cert_chain_der, Zeroizing::new(private_key_der))
    }

    fn from_der_zeroizing(
        cert_chain_der: Vec<Vec<u8>>,
        secret: Zeroizing<Vec<u8>>,
    ) -> Result<Self, UplinkError> {
        let Some(leaf_der) = cert_chain_der.first() else {
            return Err(UplinkError::CertificateInvalid {
                reason: "client mTLS identity requires at least one certificate".to_string(),
            });
        };
        for cert in &cert_chain_der {
            if cert.is_empty() || reqwest::Certificate::from_der(cert).is_err() {
                return Err(UplinkError::CertificateInvalid {
                    reason: "invalid DER certificate in client mTLS identity".to_string(),
                });
            }
        }
        let leaf_spki_hash = extract_x509_spki_sha256_hex(leaf_der)?;
        let parsed_key = PrivateKeyDer::try_from(secret.as_slice().to_vec()).map_err(|e| {
            UplinkError::CertificateInvalid {
                reason: format!("invalid DER private key for client mTLS identity: {e}"),
            }
        })?;
        let loaded_key = rustls::crypto::aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(parsed_key)
            .map_err(|e| UplinkError::CertificateInvalid {
                reason: format!("unsupported private key in client mTLS identity: {e}"),
            })?;
        let Some(key_spki) = loaded_key.public_key() else {
            return Err(UplinkError::CertificateInvalid {
                reason: "client mTLS private key does not expose public SPKI for verification"
                    .to_string(),
            });
        };
        if sha256_hex(key_spki.as_ref()) != leaf_spki_hash {
            return Err(UplinkError::CertificateInvalid {
                reason: "client mTLS private key does not match leaf certificate public key"
                    .to_string(),
            });
        }
        let mut digest_input = Vec::new();
        for cert in &cert_chain_der {
            digest_input.extend_from_slice(sha256_hex(cert).as_bytes());
        }
        let fingerprint_sha256 = sha256_hex(&digest_input);
        Ok(Self {
            cert_chain_der,
            private_key_der: secret,
            fingerprint_sha256,
        })
    }

    /// Parse PEM-encoded certificate chain and private key into a [`ClientIdentity`].
    pub fn from_pem(cert_chain_pem: &[u8], private_key_pem: &[u8]) -> Result<Self, UplinkError> {
        let mut certs = Vec::new();
        for item in CertificateDer::pem_slice_iter(cert_chain_pem) {
            let cert = item.map_err(|e| UplinkError::CertificateInvalid {
                reason: format!("invalid PEM certificate in client mTLS identity: {e}"),
            })?;
            certs.push(cert.as_ref().to_vec());
        }
        let key = PrivateKeyDer::from_pem_slice(private_key_pem).map_err(|e| {
            UplinkError::CertificateInvalid {
                reason: format!("invalid PEM private key in client mTLS identity: {e}"),
            }
        })?;
        let secret = Zeroizing::new(key.secret_der().to_vec());
        drop(key);
        Self::from_der_zeroizing(certs, secret)
    }

    /// Stable non-secret fingerprint suffix for connection pool keys.
    #[must_use]
    pub fn fingerprint_sha256(&self) -> &str {
        &self.fingerprint_sha256
    }

    pub(crate) fn to_rustls_parts(
        &self,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), UplinkError> {
        let certs: Vec<CertificateDer<'static>> = self
            .cert_chain_der
            .iter()
            .map(|der| CertificateDer::from(der.clone()))
            .collect();
        let key =
            PrivateKeyDer::try_from(self.private_key_der.as_slice().to_vec()).map_err(|e| {
                UplinkError::CertificateInvalid {
                    reason: format!("invalid DER private key for client mTLS identity: {e}"),
                }
            })?;
        Ok((certs, key))
    }
}

impl TlsTransportOptions {
    /// Validate offline CRLs and optional mTLS client identity before building a client.
    pub fn validate(&self) -> Result<(), UplinkError> {
        let _ = parse_offline_crls(&self.offline_crls_der)?;
        if let Some(ref identity) = self.client_identity {
            let _ = identity.to_rustls_parts()?;
        }
        Ok(())
    }

    /// Stable cache fingerprint covering TLS version policy, CRLs, mTLS, and FIPS mode.
    #[must_use]
    pub fn cache_key(&self) -> String {
        let mut crl_hashes: Vec<String> = self
            .offline_crls_der
            .iter()
            .map(|crl| sha256_hex(crl))
            .collect();
        crl_hashes.sort();
        let id_fp = self
            .client_identity
            .as_ref()
            .map_or("none", ClientIdentity::fingerprint_sha256);
        format!(
            "ver={:?}|fips={:?}|mtls={}|crls={}",
            self.version_policy,
            self.fips_mode,
            id_fp,
            crl_hashes.join(",")
        )
    }
}

impl TlsPinPolicy {
    /// Pins with no CA certificate: the pinned key is the trust anchor, as `grdr join
    /// --server-fingerprint` verified it, and no certificate chain is checked for the server.
    #[must_use]
    pub fn pins_key_only(&self) -> bool {
        !self.pinned_spki_sha256.is_empty() && self.pinned_certs_der.is_empty()
    }

    /// Whether an administrator pinned this server, by CA certificate or by key.
    #[must_use]
    pub fn pins_server(&self) -> bool {
        !self.pinned_spki_sha256.is_empty() || !self.pinned_certs_der.is_empty()
    }

    /// Validate pin hex strings and certificate DER inputs before building an HTTP client.
    pub fn validate(&self) -> Result<(), UplinkError> {
        for raw in &self.pinned_spki_sha256 {
            let trimmed = raw.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(UplinkError::CertificateInvalid {
                    reason: format!("invalid SPKI SHA-256 hex pin length/format: '{trimmed}'"),
                });
            }
        }
        for cert_der in &self.pinned_certs_der {
            parse_x509_ca_constraints_der(cert_der).map_err(|reason| {
                UplinkError::CertificateInvalid {
                    reason: format!("invalid pinned X.509 CA certificate: {reason}"),
                }
            })?;
            let _parsed = reqwest::Certificate::from_der(cert_der).map_err(|e| {
                UplinkError::CertificateInvalid {
                    reason: format!("invalid pinned X.509 DER certificate: {e}"),
                }
            })?;
        }
        Ok(())
    }

    /// Return a normalized cache fingerprint suffix covering active TLS/SPKI pins.
    #[must_use]
    pub fn cache_key(&self) -> String {
        let mut norm_spki: Vec<String> = self
            .pinned_spki_sha256
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        norm_spki.sort();
        let mut cert_hashes: Vec<String> = self
            .pinned_certs_der
            .iter()
            .map(|der| sha256_hex(der))
            .collect();
        cert_hashes.sort();
        format!(
            "spki={}|certs={}",
            norm_spki.join(","),
            cert_hashes.join(",")
        )
    }
}

/// True when both names are the same host: equal by IP value when both are IP literals (any
/// spelling, brackets ignored), otherwise equal ignoring ASCII case.
pub(crate) fn same_host(left: &str, right: &str) -> bool {
    let unbracket = |host: &str| host.trim_matches(|c| c == '[' || c == ']').to_owned();
    let (left, right) = (unbracket(left), unbracket(right));
    match (left.parse::<IpAddr>(), right.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => left.eq_ignore_ascii_case(&right),
    }
}

/// Load trusted X.509 CA certificates from a verified PEM file (`--tls-ca-file`).
pub fn load_tls_ca_file_der(path: &Path) -> Result<Vec<Vec<u8>>, UplinkError> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(UplinkError::CertificateInvalid {
            reason: "TLS CA file path must be non-empty without `..` traversal".to_owned(),
        });
    }
    let abs_path = std::path::absolute(path).map_err(|e| UplinkError::CertificateInvalid {
        reason: format!("normalize TLS CA file path failed: {e}"),
    })?;
    check_no_ancestor_symlinks(&abs_path).map_err(|e| UplinkError::CertificateInvalid {
        reason: format!("unsafe TLS CA file ancestry: {e}"),
    })?;
    let parent = abs_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| UplinkError::CertificateInvalid {
            reason: "TLS CA file path requires a parent directory".to_owned(),
        })?;
    let dir = open_nofollow_dir(parent).map_err(|e| UplinkError::CertificateInvalid {
        reason: format!("open TLS CA parent directory failed: {e}"),
    })?;
    verify_open_dir_trust(&dir, parent, false).map_err(|e| UplinkError::CertificateInvalid {
        reason: format!("untrusted TLS CA parent directory: {e}"),
    })?;
    let file = open_nofollow_file(&abs_path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
        UplinkError::CertificateInvalid {
            reason: format!("open TLS CA file failed: {e}"),
        }
    })?;
    verify_open_file_trust(&file, false).map_err(|e| UplinkError::CertificateInvalid {
        reason: format!("untrusted TLS CA file: {e}"),
    })?;
    let cap = embedded_limits()
        .map_err(|e| UplinkError::CertificateInvalid {
            reason: format!("load limits for TLS CA file: {e}"),
        })?
        .enrolment_credential_max_bytes;
    let mut pem = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut pem)
        .map_err(|e| UplinkError::CertificateInvalid {
            reason: format!("read TLS CA file: {e}"),
        })?;
    if u64::try_from(pem.len()).unwrap_or(u64::MAX) > cap {
        return Err(UplinkError::CertificateInvalid {
            reason: format!("TLS CA file exceeds {cap} byte cap"),
        });
    }
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(&pem) {
        let cert = item.map_err(|e| UplinkError::CertificateInvalid {
            reason: format!("invalid TLS CA PEM certificate: {e}"),
        })?;
        let der = cert.as_ref().to_vec();
        parse_x509_ca_constraints_der(&der).map_err(|reason| UplinkError::CertificateInvalid {
            reason: format!("TLS CA anchor rejected: {reason}"),
        })?;
        reqwest::Certificate::from_der(&der).map_err(|e| UplinkError::CertificateInvalid {
            reason: format!("invalid TLS CA X.509 DER certificate: {e}"),
        })?;
        certs.push(der);
    }
    if certs.is_empty() {
        return Err(UplinkError::CertificateInvalid {
            reason: "TLS CA file contains no certificates".to_owned(),
        });
    }
    Ok(certs)
}

/// Configure `ClientBuilder` with unified TLS 1.3 + `X25519MLKEM768` + SPKI pins using default options.
#[cfg(test)]
pub(crate) fn apply_tls_pins_to_builder(
    builder: ClientBuilder,
    policy: &TlsPinPolicy,
    proxy_host: Option<&str>,
) -> Result<ClientBuilder, UplinkError> {
    apply_tls_options_to_builder(builder, policy, &TlsTransportOptions::default(), proxy_host)
}

/// Configure `ClientBuilder` with unified `rustls` TLS 1.3 + hybrid `X25519MLKEM768`,
/// SPKI pins, optional mTLS client identity, offline CRLs, and FIPS constraints (`D-22`).
pub(crate) fn apply_tls_options_to_builder(
    builder: ClientBuilder,
    policy: &TlsPinPolicy,
    options: &TlsTransportOptions,
    proxy_host: Option<&str>,
) -> Result<ClientBuilder, UplinkError> {
    policy.validate()?;
    options.validate()?;
    Ok(builder.tls_backend_preconfigured(build_tls_client_config(policy, options, proxy_host)?))
}

/// Verify a server leaf certificate's SPKI SHA-256 against the configured SPKI pins.
pub(crate) fn verify_peer_spki_pin(
    policy: &TlsPinPolicy,
    peer_cert_der: Option<&[u8]>,
) -> Result<(), UplinkError> {
    if policy.pinned_spki_sha256.is_empty() {
        return Ok(());
    }
    let Some(der) = peer_cert_der else {
        return Err(UplinkError::CertificateInvalid {
            reason: "TLS peer certificate missing for configured SPKI pin verification".to_string(),
        });
    };
    let actual_spki = extract_x509_spki_sha256_hex(der)?;
    let matched = policy
        .pinned_spki_sha256
        .iter()
        .any(|expected| expected.trim().eq_ignore_ascii_case(&actual_spki));
    if !matched {
        return Err(UplinkError::CertificateInvalid {
            reason: format!("TLS peer SPKI pin mismatch (got {actual_spki})"),
        });
    }
    Ok(())
}

/// Resolve DNS hostnames asynchronously with an explicit timeout (`P16` non-blocking guard).
pub(crate) fn bounded_async_dns_resolve(
    rt: &tokio::runtime::Runtime,
    host: &str,
    port: u16,
) -> Result<Vec<IpAddr>, UplinkError> {
    let host_owned = host.to_owned();
    let resolve_fut = async move {
        let addrs = tokio::time::timeout(
            Duration::from_millis(DNS_RESOLVE_TIMEOUT_MS),
            tokio::net::lookup_host((host_owned.as_str(), port)),
        )
        .await
        .map_err(|_| UplinkError::Transport {
            detail: format!(
                "DNS resolution timed out after {DNS_RESOLVE_TIMEOUT_MS}ms for {host_owned}"
            ),
        })?
        .map_err(|e| UplinkError::Transport {
            detail: format!("DNS resolution failed for {host_owned}: {e}"),
        })?;
        Ok::<Vec<IpAddr>, UplinkError>(addrs.map(|sa| sa.ip()).collect())
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        return std::thread::spawn(move || {
            let temp_rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| UplinkError::Transport {
                    detail: format!("create fallback async DNS runtime: {e}"),
                })?;
            temp_rt.block_on(resolve_fut)
        })
        .join()
        .map_err(|_| UplinkError::Transport {
            detail: "async DNS worker thread panicked".to_string(),
        })?;
    }
    rt.block_on(resolve_fut)
}

/// Resolve a hostname with a bounded async timeout outside a pooled worker runtime.
pub fn resolve_host_bounded(host: &str, port: u16) -> Result<Vec<IpAddr>, UplinkError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| UplinkError::Transport {
            detail: format!("create async DNS runtime: {e}"),
        })?;
    bounded_async_dns_resolve(&rt, host, port)
}

/// Extract canonical RFC 7469 SHA-256 hex digest of X.509 `SubjectPublicKeyInfo` ASN.1 DER TLV.
pub fn extract_x509_spki_sha256_hex(cert_der: &[u8]) -> Result<String, UplinkError> {
    extract_spki_sha256_hex_from_der(cert_der)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(u8::try_from(body.len()).unwrap_or(0));
        } else {
            let len_bytes = (body.len() as u32).to_be_bytes();
            let trimmed: Vec<u8> = len_bytes.into_iter().skip_while(|&b| b == 0).collect();
            out.push(0x80 | u8::try_from(trimmed.len()).unwrap_or(1));
            out.extend_from_slice(&trimmed);
        }
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn extracts_spki_pin_and_rejects_mismatch_or_malformed_der() {
        let spki = der_tlv(0x30, b"ed25519-spki-sample-bytes");
        let expected_hash = sha256_hex(&spki);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&der_tlv(0xA0, &[0x02, 0x01, 0x02]));
        tbs_body.extend_from_slice(&der_tlv(0x02, &[0x01]));
        tbs_body.extend_from_slice(&der_tlv(0x30, &[0x05, 0x00]));
        tbs_body.extend_from_slice(&der_tlv(0x30, b"issuer"));
        tbs_body.extend_from_slice(&der_tlv(0x30, b"valid"));
        tbs_body.extend_from_slice(&der_tlv(0x30, b"subj"));
        tbs_body.extend_from_slice(&spki);

        let tbs = der_tlv(0x30, &tbs_body);
        let mut cert_body = tbs;
        cert_body.extend_from_slice(&der_tlv(0x30, &[0x05, 0x00]));
        cert_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0xaa, 0xbb]));
        let cert_der = der_tlv(0x30, &cert_body);

        let extracted = extract_x509_spki_sha256_hex(&cert_der);
        assert_eq!(extracted.as_deref(), Ok(expected_hash.as_str()));

        let policy = TlsPinPolicy {
            pinned_spki_sha256: vec![expected_hash],
            pinned_certs_der: Vec::new(),
        };
        assert!(verify_peer_spki_pin(&policy, Some(&cert_der)).is_ok());

        let wrong = TlsPinPolicy {
            pinned_spki_sha256: vec!["0".repeat(64)],
            pinned_certs_der: Vec::new(),
        };
        assert!(matches!(
            verify_peer_spki_pin(&wrong, Some(&cert_der)),
            Err(UplinkError::CertificateInvalid { .. })
        ));
        assert!(matches!(
            verify_peer_spki_pin(&wrong, None),
            Err(UplinkError::CertificateInvalid { .. })
        ));
        assert!(matches!(
            extract_x509_spki_sha256_hex(b"\x30\x01"),
            Err(UplinkError::CertificateInvalid { .. })
        ));
    }

    fn private_test_base_dir() -> std::path::PathBuf {
        #[cfg(unix)]
        {
            for key in ["XDG_RUNTIME_DIR", "HOME"] {
                if let Some(val) = std::env::var_os(key) {
                    let candidate = std::path::PathBuf::from(val);
                    if candidate.is_absolute()
                        && check_no_ancestor_symlinks(&candidate).is_ok()
                        && open_nofollow_dir(&candidate)
                            .and_then(|dir| verify_open_dir_trust(&dir, &candidate, false))
                            .is_ok()
                    {
                        return candidate;
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            for key in ["LOCALAPPDATA", "USERPROFILE"] {
                if let Some(val) = std::env::var_os(key) {
                    let candidate = std::path::PathBuf::from(val);
                    if candidate.is_absolute() && candidate.is_dir() {
                        return candidate;
                    }
                }
            }
        }
        std::env::temp_dir()
    }

    #[test]
    fn load_tls_ca_file_der_accepts_pem_and_rejects_empty_or_malformed() {
        let dir = private_test_base_dir().join(format!(
            "grdr-uplink-ca-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        grdr_peer_os::fs_open::create_private_dir_all(&dir).expect("private test dir");
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, b"# comment only\n").expect("write empty");
        let malformed = dir.join("bad.pem");
        std::fs::write(
            &malformed,
            b"-----BEGIN CERTIFICATE-----\nnot-valid-der\n-----END CERTIFICATE-----\n",
        )
        .expect("write bad");
        let oversized = dir.join("big.pem");
        let cap = usize::try_from(
            embedded_limits()
                .expect("limits")
                .enrolment_credential_max_bytes,
        )
        .expect("cap")
        .saturating_add(32);
        std::fs::write(&oversized, vec![b'A'; cap]).expect("write big");

        #[cfg(unix)]
        for p in [&empty, &malformed, &oversized] {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).ok();
        }

        assert!(load_tls_ca_file_der(&empty).is_err());
        assert!(load_tls_ca_file_der(&malformed).is_err());
        assert!(load_tls_ca_file_der(&oversized).is_err());
        assert!(load_tls_ca_file_der(&dir.join("missing.pem")).is_err());

        use base64::Engine as _;
        let valid = dir.join("valid-ca.pem");
        let root_b64 = base64::engine::general_purpose::STANDARD
            .encode(include_bytes!("../tests/fixtures/test-root.der"));
        let pem = format!("-----BEGIN CERTIFICATE-----\n{root_b64}\n-----END CERTIFICATE-----\n");
        std::fs::write(&valid, pem.as_bytes()).expect("write valid");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&valid, std::fs::Permissions::from_mode(0o600)).ok();
        }
        let loaded = load_tls_ca_file_der(&valid).expect("valid CA PEM should load");
        assert_eq!(loaded.len(), 1);
        let policy = TlsPinPolicy {
            pinned_spki_sha256: Vec::new(),
            pinned_certs_der: loaded,
        };
        policy.validate().expect("loaded DER CA validates");

        let leaf_as_ca = dir.join("leaf-as-ca.pem");
        let leaf_b64 = base64::engine::general_purpose::STANDARD
            .encode(include_bytes!("../tests/fixtures/test-leaf.der"));
        let leaf_pem =
            format!("-----BEGIN CERTIFICATE-----\n{leaf_b64}\n-----END CERTIFICATE-----\n");
        std::fs::write(&leaf_as_ca, leaf_pem.as_bytes()).expect("write leaf");
        assert!(load_tls_ca_file_der(&leaf_as_ca).is_err());
        assert!(load_tls_ca_file_der(&dir.join("sub/../valid-ca.pem")).is_err());
        let bad_policy = TlsPinPolicy {
            pinned_spki_sha256: Vec::new(),
            pinned_certs_der: vec![include_bytes!("../tests/fixtures/test-leaf.der").to_vec()],
        };
        assert!(bad_policy.validate().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
