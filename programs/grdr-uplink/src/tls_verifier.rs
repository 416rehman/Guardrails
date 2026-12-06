// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! rustls server certificate verifier that enforces SPKI pins inside the TLS handshake, so a
//! mismatching server is rejected before any request byte (tokens, signature, body) is sent.

use std::sync::Arc;

use grdr_crypto::{
    FipsStartupMode, FipsTlsPolicy, TlsCipherSuite, TlsKeyExchangeGroup,
    run_startup_crypto_self_test, sha256_hex, startup_fips_mode_from_env,
};
use grdr_wire::x509_ca::parse_x509_ca_constraints_der;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};

use crate::error::UplinkError;
use crate::tls_pin::{
    FipsTlsMode, TlsPinPolicy, TlsTransportOptions, TlsVersionPolicy, same_host,
    verify_peer_spki_pin,
};

pub(crate) struct DerTlv<'a> {
    pub(crate) tag: u8,
    pub(crate) full: &'a [u8],
    pub(crate) value: &'a [u8],
    pub(crate) rest: &'a [u8],
}

#[derive(Debug)]
struct SpkiPinVerifier {
    /// `None` when no root certificate is available; only a server pinned by key is reachable then.
    chain: Option<Arc<WebPkiServerVerifier>>,
    signatures: WebPkiSupportedAlgorithms,
    policy: TlsPinPolicy,
    proxy_host: Option<String>,
}

impl SpkiPinVerifier {
    /// reqwest reuses one TLS configuration for an HTTPS proxy hop and the tunnelled target. The
    /// pin applies to every server name except the explicitly configured proxy, so a name that
    /// is spelled differently from what was configured is pinned, never skipped.
    fn pin_applies_to(&self, server_name: &ServerName<'_>) -> bool {
        let Some(proxy) = &self.proxy_host else {
            return true;
        };
        !same_host(&server_name.to_str(), proxy)
    }
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let pinned = self.pin_applies_to(server_name);
        if !(pinned && self.policy.pins_key_only()) {
            let chain = self.chain.as_ref().ok_or_else(|| {
                TlsError::General("no trusted root certificate is available".to_owned())
            })?;
            chain.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        }
        if pinned {
            verify_peer_spki_pin(&self.policy, Some(end_entity.as_ref()))
                .map_err(|err| TlsError::General(err.to_string()))?;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.signatures)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.signatures)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.supported_schemes()
    }
}

/// Build the default TLS 1.3 `CryptoProvider` prioritizing `X25519MLKEM768` hybrid post-quantum
/// key exchange with classical fallback (`X25519`, `SECP256R1`, `SECP384R1`).
pub(crate) fn build_tls_crypto_provider(
    fips_mode: FipsTlsMode,
) -> Result<Arc<CryptoProvider>, UplinkError> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    let require_fips = match fips_mode {
        FipsTlsMode::RequireValidated => true,
        FipsTlsMode::Standard => {
            startup_fips_mode_from_env().map_err(|e| UplinkError::CertificateInvalid {
                reason: format!("invalid FIPS TLS startup mode: {e}"),
            })? == FipsStartupMode::RequireValidated
        }
    };
    if require_fips {
        let _report =
            run_startup_crypto_self_test(FipsStartupMode::RequireValidated).map_err(|e| {
                UplinkError::CertificateInvalid {
                    reason: format!("FIPS 140-3 validated crypto module check failed: {e}"),
                }
            })?;
        let fips_policy = FipsTlsPolicy::for_startup_mode(FipsStartupMode::RequireValidated);
        provider
            .cipher_suites
            .retain(|cs| cs.fips() && fips_cipher_suite_allowed(&fips_policy, cs.suite()));
        provider
            .kx_groups
            .retain(|kx| kx.fips() && fips_kx_group_allowed(&fips_policy, kx.name()));
        if provider.cipher_suites.is_empty() || provider.kx_groups.is_empty() {
            return Err(UplinkError::CertificateInvalid {
                reason: "FIPS TLS mode requested but underlying crypto provider lacks FIPS suites"
                    .to_string(),
            });
        }
    }
    Ok(Arc::new(provider))
}

fn fips_cipher_suite_allowed(policy: &FipsTlsPolicy, suite: rustls::CipherSuite) -> bool {
    let mapped = match suite {
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => Some(TlsCipherSuite::Tls13Aes256GcmSha384),
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => Some(TlsCipherSuite::Tls13Aes128GcmSha256),
        _ => None,
    };
    mapped.is_some_and(|s| policy.allowed_cipher_suites.contains(&s))
}

fn fips_kx_group_allowed(policy: &FipsTlsPolicy, group: rustls::NamedGroup) -> bool {
    let mapped = match group {
        rustls::NamedGroup::secp256r1 => Some(TlsKeyExchangeGroup::Secp256r1),
        rustls::NamedGroup::secp384r1 => Some(TlsKeyExchangeGroup::Secp384r1),
        _ => None,
    };
    mapped.is_some_and(|g| policy.allowed_kx_groups.contains(&g))
}

/// Build a unified `rustls` `ClientConfig` (TLS 1.3 + `X25519MLKEM768`, SPKI pins, optional mTLS,
/// and offline CRLs) for all outbound uplink traffic (`D-22`).
pub(crate) fn build_tls_client_config(
    policy: &TlsPinPolicy,
    options: &TlsTransportOptions,
    proxy_host: Option<&str>,
) -> Result<ClientConfig, UplinkError> {
    policy.validate()?;
    options.validate()?;
    let provider = build_tls_crypto_provider(options.fips_mode)?;
    let roots = trust_roots(policy)?;
    let crls = parse_offline_crls(&options.offline_crls_der)?;
    let chain = if roots.is_empty() {
        None
    } else {
        let mut chain_builder =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider));
        if !crls.is_empty() {
            chain_builder = chain_builder
                .with_crls(crls)
                .allow_unknown_revocation_status();
        }
        Some(
            chain_builder
                .build()
                .map_err(|e| UplinkError::CertificateInvalid {
                    reason: format!("cannot build TLS certificate verifier: {e}"),
                })?,
        )
    };
    let verifier = Arc::new(SpkiPinVerifier {
        chain,
        signatures: provider.signature_verification_algorithms,
        policy: policy.clone(),
        proxy_host: proxy_host.map(str::to_owned),
    });
    let versions: &[&'static rustls::SupportedProtocolVersion] =
        if !policy.pinned_spki_sha256.is_empty()
            || options.version_policy == TlsVersionPolicy::Tls13Only
        {
            &[&rustls::version::TLS13]
        } else {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        };
    client_config_with(
        provider,
        verifier,
        versions,
        options.client_identity.as_ref(),
    )
}

#[cfg(test)]
pub(crate) fn client_crypto_provider_for_mode(
    startup_mode: FipsStartupMode,
) -> Result<Arc<CryptoProvider>, UplinkError> {
    let policy =
        FipsTlsPolicy::validated_for_mode(startup_mode).map_err(|e| UplinkError::Transport {
            detail: format!("FIPS TLS policy error: {e}"),
        })?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if startup_mode == FipsStartupMode::RequireValidated {
        provider
            .cipher_suites
            .retain(|suite| policy.allows_cipher_suite_id(u16::from(suite.suite())));
        provider
            .kx_groups
            .retain(|kx| policy.allows_kx_group_id(u16::from(kx.name())));
        if provider.cipher_suites.is_empty() || provider.kx_groups.is_empty() {
            return Err(UplinkError::Transport {
                detail: "no FIPS-approved TLS cipher suites or key-exchange groups available"
                    .to_owned(),
            });
        }
    }
    Ok(Arc::new(provider))
}

fn client_config_with(
    provider: Arc<CryptoProvider>,
    verifier: Arc<SpkiPinVerifier>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    client_identity: Option<&crate::tls_pin::ClientIdentity>,
) -> Result<ClientConfig, UplinkError> {
    let custom = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| UplinkError::Transport {
            detail: format!("TLS protocol versions unavailable: {e}"),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    if let Some(identity) = client_identity {
        let (cert_chain, key_der) = identity.to_rustls_parts()?;
        custom
            .with_client_auth_cert(cert_chain, key_der)
            .map_err(|e| UplinkError::CertificateInvalid {
                reason: format!("invalid client mTLS certificate or key: {e}"),
            })
    } else {
        Ok(custom.with_no_client_auth())
    }
}

fn trust_roots(policy: &TlsPinPolicy) -> Result<RootCertStore, UplinkError> {
    let mut roots = RootCertStore::empty();
    if policy.pinned_certs_der.is_empty() {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            if let Err(err) = roots.add(cert) {
                tracing::debug!(error = %err, "skipping unparsable system root certificate");
            }
        }
    } else {
        for der in &policy.pinned_certs_der {
            parse_x509_ca_constraints_der(der).map_err(|reason| {
                UplinkError::CertificateInvalid {
                    reason: format!("pinned TLS anchor is not a valid CA: {reason}"),
                }
            })?;
            roots.add(CertificateDer::from(der.clone())).map_err(|e| {
                UplinkError::CertificateInvalid {
                    reason: format!("invalid pinned X.509 DER certificate: {e}"),
                }
            })?;
        }
    }
    if roots.is_empty() && !policy.pins_key_only() {
        return Err(UplinkError::CertificateInvalid {
            reason: "no trusted root certificates available for TLS pin verification".to_string(),
        });
    }
    Ok(roots)
}

pub(crate) fn parse_offline_crls(
    entries: &[Vec<u8>],
) -> Result<Vec<CertificateRevocationListDer<'static>>, UplinkError> {
    let mut parsed = Vec::with_capacity(entries.len());
    for raw in entries {
        if raw.is_empty() {
            return Err(UplinkError::CertificateInvalid {
                reason: "empty offline CRL entry".to_string(),
            });
        }
        let has_pem_marker = raw
            .windows(b"-----BEGIN ".len())
            .any(|w| w == b"-----BEGIN ");
        if has_pem_marker {
            let mut count = 0usize;
            for item in CertificateRevocationListDer::pem_slice_iter(raw) {
                let crl = item.map_err(|e| UplinkError::CertificateInvalid {
                    reason: format!("invalid PEM offline CRL: {e}"),
                })?;
                validate_der_crl_structure(crl.as_ref())?;
                parsed.push(crl);
                count = count.saturating_add(1);
            }
            if count == 0 {
                return Err(UplinkError::CertificateInvalid {
                    reason: "PEM offline CRL contained no CRL section".to_string(),
                });
            }
        } else {
            validate_der_crl_structure(raw)?;
            parsed.push(CertificateRevocationListDer::from(raw.clone()));
        }
    }
    Ok(parsed)
}

fn validate_der_crl_structure(der: &[u8]) -> Result<(), UplinkError> {
    let crl = read_der_tlv(der)?;
    if crl.tag != 0x30 || !crl.rest.is_empty() {
        return Err(UplinkError::CertificateInvalid {
            reason: "offline CRL outer element is not a single DER SEQUENCE".to_string(),
        });
    }
    let tbs = read_der_tlv(crl.value)?;
    if tbs.tag != 0x30 {
        return Err(UplinkError::CertificateInvalid {
            reason: "offline CRL tbsCertList is not a DER SEQUENCE".to_string(),
        });
    }
    let sig_alg = read_der_tlv(tbs.rest)?;
    if sig_alg.tag != 0x30 {
        return Err(UplinkError::CertificateInvalid {
            reason: "offline CRL signatureAlgorithm is not a DER SEQUENCE".to_string(),
        });
    }
    let sig_bits = read_der_tlv(sig_alg.rest)?;
    if sig_bits.tag != 0x03 || !sig_bits.rest.is_empty() {
        return Err(UplinkError::CertificateInvalid {
            reason: "offline CRL signatureValue is not a terminating DER BIT STRING".to_string(),
        });
    }
    let first = read_der_tlv(tbs.value)?;
    let sig_cursor = if first.tag == 0x02 {
        first.rest
    } else {
        tbs.value
    };
    let tbs_sig = read_der_tlv(sig_cursor)?;
    let issuer = read_der_tlv(tbs_sig.rest)?;
    let this_update = read_der_tlv(issuer.rest)?;
    if tbs_sig.tag != 0x30 || issuer.tag != 0x30 || !matches!(this_update.tag, 0x17 | 0x18) {
        return Err(UplinkError::CertificateInvalid {
            reason: "offline CRL tbsCertList missing signature, issuer, or thisUpdate".to_string(),
        });
    }
    Ok(())
}

pub(crate) fn extract_spki_sha256_hex_from_der(cert_der: &[u8]) -> Result<String, UplinkError> {
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 || !cert.rest.is_empty() {
        return Err(UplinkError::CertificateInvalid {
            reason: "X.509 certificate outer element is not a single DER SEQUENCE".to_string(),
        });
    }
    let tbs = read_der_tlv(cert.value)?;
    if tbs.tag != 0x30 {
        return Err(UplinkError::CertificateInvalid {
            reason: "X.509 tbsCertificate is not a DER SEQUENCE".to_string(),
        });
    }
    let first = read_der_tlv(tbs.value)?;
    let mut cursor = if first.tag == 0xA0 {
        first.rest
    } else {
        tbs.value
    };
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let field = read_der_tlv(cursor)?;
        if field.tag != expected_tag {
            return Err(UplinkError::CertificateInvalid {
                reason: format!(
                    "unexpected X.509 tbsCertificate field tag 0x{:02x} (expected 0x{expected_tag:02x})",
                    field.tag
                ),
            });
        }
        cursor = field.rest;
    }
    let spki = read_der_tlv(cursor)?;
    if spki.tag != 0x30 {
        return Err(UplinkError::CertificateInvalid {
            reason: "X.509 SubjectPublicKeyInfo is not a DER SEQUENCE".to_string(),
        });
    }
    Ok(sha256_hex(spki.full))
}

pub(crate) fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, UplinkError> {
    let Some(&tag) = input.first() else {
        return Err(UplinkError::CertificateInvalid {
            reason: "truncated X.509 DER element".to_string(),
        });
    };
    let Some(&len_byte) = input.get(1) else {
        return Err(UplinkError::CertificateInvalid {
            reason: "truncated X.509 DER length".to_string(),
        });
    };
    let (header_len, value_len) = if len_byte < 0x80 {
        (2usize, usize::from(len_byte))
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 {
            return Err(UplinkError::CertificateInvalid {
                reason: "unsupported X.509 DER length encoding".to_string(),
            });
        }
        let len_end = 2usize.saturating_add(num_octets);
        let len_slice = input
            .get(2..len_end)
            .ok_or_else(|| UplinkError::CertificateInvalid {
                reason: "truncated multi-byte X.509 DER length".to_string(),
            })?;
        let mut acc: usize = 0;
        for &b in len_slice {
            acc = acc
                .checked_shl(8)
                .and_then(|v| v.checked_add(usize::from(b)))
                .ok_or_else(|| UplinkError::CertificateInvalid {
                    reason: "X.509 DER length integer overflow".to_string(),
                })?;
        }
        (len_end, acc)
    };
    let total_len =
        header_len
            .checked_add(value_len)
            .ok_or_else(|| UplinkError::CertificateInvalid {
                reason: "X.509 DER element total length overflow".to_string(),
            })?;
    let full_tlv = input
        .get(..total_len)
        .ok_or_else(|| UplinkError::CertificateInvalid {
            reason: "truncated X.509 DER element".to_string(),
        })?;
    let value =
        input
            .get(header_len..total_len)
            .ok_or_else(|| UplinkError::CertificateInvalid {
                reason: "truncated X.509 DER value".to_string(),
            })?;
    let rest = input.get(total_len..).unwrap_or(&[]);
    Ok(DerTlv {
        tag,
        full: full_tlv,
        value,
        rest,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{ServerConfig, ServerConnection, StreamOwned};

    use super::*;
    use crate::tls_pin::{apply_tls_pins_to_builder, extract_x509_spki_sha256_hex};

    const ROOT_DER: &[u8] = include_bytes!("../tests/fixtures/test-root.der");
    const LEAF_DER: &[u8] = include_bytes!("../tests/fixtures/test-leaf.der");
    const LEAF_KEY_DER: &[u8] = include_bytes!("../tests/fixtures/test-leaf.key.der");
    const PROXY_DER: &[u8] = include_bytes!("../tests/fixtures/test-proxy.der");
    const PROXY_KEY_DER: &[u8] = include_bytes!("../tests/fixtures/test-proxy.key.der");
    const SECRET_REQUEST: &str = "Bearer test-secret-token body-payload";
    const TARGET_HOST: &str = "localhost";
    const PROXY_HOST: &str = "127.0.0.1";
    const OK_RESPONSE: &[u8] =
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";

    fn server_config(cert_der: &[u8], key_der: &[u8]) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("server protocol versions")
                .with_no_client_auth()
                .with_single_cert(vec![CertificateDer::from(cert_der.to_vec())], key)
                .expect("server certificate"),
        )
    }

    /// Reads until the request head is complete, answers 200 and returns the bytes received.
    fn serve_one_request<S: Read + Write>(stream: &mut S) -> usize {
        let mut received = 0usize;
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            received = received.saturating_add(n);
            if buf
                .get(..n)
                .is_some_and(|b| b.windows(4).any(|w| w == b"\r\n\r\n"))
            {
                let _ = stream.write_all(OK_RESPONSE);
                let _ = stream.flush();
                break;
            }
        }
        received
    }

    fn spawn_tls_server() -> (u16, JoinHandle<usize>) {
        let config = server_config(LEAF_DER, LEAF_KEY_DER);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let handle = std::thread::spawn(move || {
            let Ok((sock, _)) = listener.accept() else {
                return 0;
            };
            let Ok(conn) = ServerConnection::new(config) else {
                return 0;
            };
            serve_one_request(&mut StreamOwned::new(conn, sock))
        });
        (port, handle)
    }

    /// HTTPS proxy with its own certificate. After `CONNECT` it terminates the tunnelled TLS with the
    /// target certificate and returns the number of request bytes the target received.
    fn spawn_tls_proxy() -> (u16, JoinHandle<usize>) {
        let proxy_config = server_config(PROXY_DER, PROXY_KEY_DER);
        let target_config = server_config(LEAF_DER, LEAF_KEY_DER);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let handle = std::thread::spawn(move || {
            let Ok((sock, _)) = listener.accept() else {
                return 0;
            };
            let Ok(conn) = ServerConnection::new(proxy_config) else {
                return 0;
            };
            let mut outer = StreamOwned::new(conn, sock);
            let mut head = [0u8; 1024];
            if outer.read(&mut head).is_err()
                || outer
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .is_err()
                || outer.flush().is_err()
            {
                return 0;
            }
            let Ok(inner_conn) = ServerConnection::new(target_config) else {
                return 0;
            };
            serve_one_request(&mut StreamOwned::new(inner_conn, &mut outer))
        });
        (port, handle)
    }

    fn post(
        url: &str,
        proxy_port: Option<u16>,
        pins: Vec<String>,
        proxy_host: Option<&str>,
    ) -> Result<reqwest::StatusCode, reqwest::Error> {
        let policy = TlsPinPolicy {
            pinned_spki_sha256: pins,
            pinned_certs_der: vec![ROOT_DER.to_vec()],
        };
        let mut builder = reqwest::Client::builder().no_proxy();
        if let Some(port) = proxy_port {
            let proxy = reqwest::Proxy::all(format!("https://127.0.0.1:{port}")).expect("proxy");
            builder = reqwest::Client::builder().proxy(proxy);
        }
        let client = apply_tls_pins_to_builder(builder, &policy, proxy_host)
            .expect("pinned builder")
            .build()
            .expect("client");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            client
                .post(url)
                .header("authorization", SECRET_REQUEST)
                .body(SECRET_REQUEST)
                .send()
                .await
                .map(|r| r.status())
        })
    }

    fn leaf_pin() -> String {
        extract_x509_spki_sha256_hex(LEAF_DER).expect("leaf spki")
    }

    #[test]
    fn spki_mismatch_fails_the_handshake_before_any_request_byte_is_sent() {
        let (port, server) = spawn_tls_server();
        let url = format!("https://127.0.0.1:{port}/rpc");
        let err = post(&url, None, vec!["0".repeat(64)], None).expect_err("pin mismatch");
        assert!(err.is_connect() || err.is_request(), "{err:?}");
        assert_eq!(server.join().expect("server thread"), 0);
    }

    #[test]
    fn matching_spki_pin_completes_the_request() {
        let (port, server) = spawn_tls_server();
        let url = format!("https://127.0.0.1:{port}/rpc");
        let status = post(&url, None, vec![leaf_pin()], None).expect("pinned request succeeds");
        assert!(status.is_success());
        assert!(server.join().expect("server thread") > 0);
    }

    /// No CA certificate is handed over, so the test root is unknown to the client and only the
    /// pinned key can vouch for the server.
    fn post_key_pinned(url: &str, pin: String) -> Result<reqwest::StatusCode, reqwest::Error> {
        let policy = TlsPinPolicy {
            pinned_spki_sha256: vec![pin],
            pinned_certs_der: Vec::new(),
        };
        let client =
            apply_tls_pins_to_builder(reqwest::Client::builder().no_proxy(), &policy, None)
                .expect("key-pinned builder")
                .build()
                .expect("client");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            client
                .post(url)
                .body(SECRET_REQUEST)
                .send()
                .await
                .map(|r| r.status())
        })
    }

    #[test]
    fn a_key_pin_alone_trusts_a_server_whose_root_the_client_does_not_know() {
        let (port, server) = spawn_tls_server();
        let status = post_key_pinned(&format!("https://127.0.0.1:{port}/rpc"), leaf_pin())
            .expect("the pinned key is the trust anchor");
        assert!(status.is_success());
        assert!(server.join().expect("server thread") > 0);
    }

    #[test]
    fn a_key_pin_alone_refuses_any_other_key_before_a_request_byte_is_sent() {
        let (port, server) = spawn_tls_server();
        let result = post_key_pinned(&format!("https://127.0.0.1:{port}/rpc"), "0".repeat(64));
        assert!(result.is_err(), "{result:?}");
        assert_eq!(server.join().expect("server thread"), 0);
    }

    #[test]
    fn host_comparison_is_by_ip_value_so_spelling_never_skips_a_pin() {
        assert!(same_host("::1", "[0:0:0:0:0:0:0:1]"));
        assert!(same_host("2001:db8::1", "2001:0db8:0:0:0:0:0:1"));
        assert!(same_host("Proxy.Example", "proxy.example"));
        assert!(!same_host("::1", "127.0.0.1"));
        assert!(!same_host("localhost", "127.0.0.1"));
    }

    #[test]
    fn a_non_short_ipv6_target_is_still_pinned() {
        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            return;
        };
        let port = listener.local_addr().expect("addr").port();
        let config = server_config(LEAF_DER, LEAF_KEY_DER);
        let server = std::thread::spawn(move || {
            let Ok((sock, _)) = listener.accept() else {
                return 0;
            };
            let Ok(conn) = ServerConnection::new(config) else {
                return 0;
            };
            serve_one_request(&mut StreamOwned::new(conn, sock))
        });
        let url = format!("https://[0:0:0:0:0:0:0:1]:{port}/rpc");
        let result = post(&url, None, vec!["0".repeat(64)], Some(PROXY_HOST));
        assert!(result.is_err(), "{result:?}");
        assert_eq!(server.join().expect("server thread"), 0);
    }

    #[test]
    fn pin_applies_to_the_target_and_not_to_the_https_proxy_hop() {
        let (proxy_port, proxy) = spawn_tls_proxy();
        let url = format!("https://{TARGET_HOST}:4433/rpc");
        let status = post(&url, Some(proxy_port), vec![leaf_pin()], Some(PROXY_HOST))
            .expect("proxy hop is validated by chain alone, target pin matches");
        assert!(status.is_success());
        assert!(proxy.join().expect("proxy thread") > 0);
    }

    #[test]
    fn target_pin_mismatch_through_a_proxy_sends_no_request_bytes() {
        let (proxy_port, proxy) = spawn_tls_proxy();
        let url = format!("https://{TARGET_HOST}:4433/rpc");
        let result = post(
            &url,
            Some(proxy_port),
            vec!["0".repeat(64)],
            Some(PROXY_HOST),
        );
        assert!(result.is_err());
        assert_eq!(proxy.join().expect("proxy thread"), 0);
    }

    #[test]
    fn fips_client_provider_strips_unapproved_algorithms_and_rejects_tls12() {
        let strict = client_crypto_provider_for_mode(FipsStartupMode::RequireValidated)
            .expect("FIPS client provider");
        assert!(
            !strict
                .cipher_suites
                .iter()
                .any(|s| s.suite() == rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        );
        assert!(
            !strict
                .kx_groups
                .iter()
                .any(|k| k.name() == rustls::NamedGroup::X25519)
        );

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(LEAF_KEY_DER.to_vec()));
        let tls12_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS12])
                .expect("TLS 1.2")
                .with_no_client_auth()
                .with_single_cert(vec![CertificateDer::from(LEAF_DER.to_vec())], key)
                .expect("cert"),
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let Ok((sock, _)) = listener.accept() else {
                return 0;
            };
            let Ok(conn) = ServerConnection::new(tls12_cfg) else {
                return 0;
            };
            serve_one_request(&mut StreamOwned::new(conn, sock))
        });

        let policy = TlsPinPolicy {
            pinned_spki_sha256: Vec::new(),
            pinned_certs_der: vec![ROOT_DER.to_vec()],
        };
        let client =
            apply_tls_pins_to_builder(reqwest::Client::builder().no_proxy(), &policy, None)
                .expect("CA-only builder")
                .build()
                .expect("client");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let res = rt.block_on(client.post(format!("https://127.0.0.1:{port}/rpc")).send());
        assert!(
            res.is_err(),
            "TLS 1.2 must be rejected even without SPKI pins"
        );
        assert_eq!(server.join().expect("thread"), 0);
    }
}
