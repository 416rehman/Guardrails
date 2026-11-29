// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! X.509 SPKI SHA-256 TLS pinning, certificate pin configuration, and bounded async DNS.

use std::net::IpAddr;
use std::time::Duration;

use grdr_crypto::sha256_hex;
use reqwest::ClientBuilder;

use crate::error::UplinkError;
use crate::tls_verifier::pinned_client_config;

const DNS_RESOLVE_TIMEOUT_MS: u64 = 2_000;

/// TLS certificate and SubjectPublicKeyInfo (SPKI) pinning policy for outbound HTTPS dials.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsPinPolicy {
    pub pinned_spki_sha256: Vec<String>,
    pub pinned_certs_der: Vec<Vec<u8>>,
}

struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

impl TlsPinPolicy {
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

/// Apply minimum TLS 1.2 and the pinned root certificates to a `ClientBuilder`; SPKI pins are
/// enforced inside the TLS handshake by a custom verifier, never after the request is sent, and
/// for every server name except `proxy_host` (the proxy hop is validated against the trust roots
/// alone).
pub(crate) fn apply_tls_pins_to_builder(
    mut builder: ClientBuilder,
    policy: &TlsPinPolicy,
    proxy_host: Option<&str>,
) -> Result<ClientBuilder, UplinkError> {
    policy.validate()?;
    if !policy.pinned_spki_sha256.is_empty() {
        return Ok(builder.tls_backend_preconfigured(pinned_client_config(policy, proxy_host)?));
    }
    builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_2);
    if !policy.pinned_certs_der.is_empty() {
        let mut parsed = Vec::with_capacity(policy.pinned_certs_der.len());
        for der in &policy.pinned_certs_der {
            let cert = reqwest::Certificate::from_der(der).map_err(|e| {
                UplinkError::CertificateInvalid {
                    reason: format!("invalid pinned X.509 DER certificate: {e}"),
                }
            })?;
            parsed.push(cert);
        }
        builder = builder.tls_certs_only(parsed);
    }
    Ok(builder)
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

fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, UplinkError> {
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
}
