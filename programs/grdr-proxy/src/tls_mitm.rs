// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Selective TLS MITM session driver: upstream OS platform verification, structural RFC 6960
//! OCSP parsing (`B4`), downstream ECDSA P-256 leaf handshake, authenticated cert-alert pinning
//! failure recording, and ALPN-preserving HTTP/1.1 or HTTP/2 mediation.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use grdr_os_clock::{Clock, SystemClock};
use grdr_wire::peer_auth::Profile;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{
    AlertDescription, CertificateError, DigitallySignedStruct, DistinguishedName,
    Error as RustlsError, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::cred_inject::resolve_tcp_loopback_provenance_for_profile;
use crate::mitm_h2::serve_http2_mitm;
use crate::mitm_http::serve_http1_mitm;
use crate::router::ProxyGatewayState;
use crate::sr39::SessionRegistration;
use crate::tls_ca::{
    EphemeralMitmCa, PINNING_COVERAGE_GAP_RULE, PinningRecord,
    build_upstream_client_config_with_verifier, build_upstream_verifier,
};
use crate::{ProxyDecisionClient, ProxyError};

pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const TLS_REVOCATION_TIMEOUT: Duration = Duration::from_secs(2);
const OID_PKIX_OCSP_BASIC: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRevocationStatus {
    Good,
    Revoked,
    Unknown,
}

#[derive(Debug, Clone, Copy)]
pub struct SelectiveMitmTarget<'a> {
    pub host: &'a str,
    pub port: u16,
    pub client_alpn: &'a [String],
}

#[derive(Debug)]
struct OcspCapturingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    status: Arc<AtomicU8>,
}

impl TlsRevocationStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Revoked => "revoked",
            Self::Unknown => "unknown",
        }
    }

    const fn to_u8(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Good => 1,
            Self::Revoked => 2,
        }
    }

    const fn from_u8(val: u8) -> Self {
        match val {
            1 => Self::Good,
            2 => Self::Revoked,
            _ => Self::Unknown,
        }
    }
}

impl ServerCertVerifier for OcspCapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let stapled = if ocsp_response.is_empty() {
            None
        } else {
            Some(ocsp_response)
        };
        let parsed = parse_stapled_ocsp_status(stapled);
        self.status.store(parsed.to_u8(), Ordering::Release);
        if parsed == TlsRevocationStatus::Revoked {
            return Err(RustlsError::InvalidCertificate(CertificateError::Revoked));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

pub async fn run_selective_tls_mitm<C: ProxyDecisionClient + 'static>(
    client: TcpStream,
    upstream: TcpStream,
    target: SelectiveMitmTarget<'_>,
    reg: SessionRegistration,
    mitm_ca: Arc<EphemeralMitmCa>,
    state: Arc<ProxyGatewayState<C>>,
) -> Result<(), ProxyError> {
    let peer = resolve_tcp_loopback_provenance_for_profile(&client, state.profile)
        .await
        .process();
    let connect_host = target.host;
    let connect_port = target.port;
    let client_alpn = target.client_alpn;
    if state.profile != Profile::Protected {
        return Err(ProxyError::PolicyDenied(format!(
            "GRDR-PROXY-0003: selective TLS interception refused outside Profile::Protected (got {:?})",
            state.profile
        )));
    }

    let offered_alpn: Vec<Vec<u8>> = if client_alpn.is_empty() {
        vec![b"http/1.1".to_vec()]
    } else {
        client_alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };

    let extra_roots = state.extra_upstream_roots.lock().await.clone();
    let (provider, inner_verifier) = build_upstream_verifier(&extra_roots)?;
    let ocsp_status = Arc::new(AtomicU8::new(TlsRevocationStatus::Unknown.to_u8()));
    let capturing_verifier = Arc::new(OcspCapturingVerifier {
        inner: inner_verifier,
        status: Arc::clone(&ocsp_status),
    });
    let upstream_cfg = build_upstream_client_config_with_verifier(
        provider,
        capturing_verifier,
        offered_alpn.clone(),
    )?;
    let server_name = ServerName::try_from(connect_host.to_owned()).map_err(|_| {
        ProxyError::SniMismatch(format!("invalid TLS DNS ServerName `{connect_host}`"))
    })?;

    let upstream_tls = timeout(
        TLS_HANDSHAKE_TIMEOUT,
        TlsConnector::from(Arc::new(upstream_cfg)).connect(server_name, upstream),
    )
    .await
    .map_err(|_| ProxyError::Transport("upstream TLS handshake timed out".into()))?
    .map_err(|e| {
        if ocsp_status.load(Ordering::Acquire) == TlsRevocationStatus::Revoked.to_u8()
            || e.to_string().to_ascii_lowercase().contains("revoked")
        {
            ProxyError::PolicyDenied(
                "GRDR-PROXY-0008: upstream TLS certificate revoked (OCSP/OS verifier)".into(),
            )
        } else {
            ProxyError::Transport(format!("upstream TLS handshake failed: {e}"))
        }
    })?;

    let upstream_alpn = upstream_tls.get_ref().1.alpn_protocol().map(|a| a.to_vec());
    let revocation = TlsRevocationStatus::from_u8(ocsp_status.load(Ordering::Acquire));
    if revocation == TlsRevocationStatus::Revoked {
        return Err(ProxyError::PolicyDenied(
            "GRDR-PROXY-0008: upstream TLS certificate revoked via stapled OCSP".into(),
        ));
    }

    let downstream_alpn = match &upstream_alpn {
        Some(proto) if proto == b"h2" && offered_alpn.iter().any(|p| p == b"h2") => {
            vec![b"h2".to_vec()]
        }
        Some(proto) if offered_alpn.contains(proto) => vec![proto.clone()],
        _ => offered_alpn,
    };

    let now_s = SystemClock::new()
        .now_wall()
        .map_err(|e| ProxyError::Transport(format!("clock unavailable: {e}")))?
        .as_second();

    let server_cfg = mitm_ca.server_config_for_host(connect_host, downstream_alpn, now_s)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let client_tls = match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(client)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            if is_tls_cert_rejection_alert(&err) {
                let title = match state.pinning_cache.record_failure(
                    connect_host,
                    &reg.caller_program,
                    peer,
                    now_s,
                ) {
                    PinningRecord::Recorded => {
                        "TLS inspection lost: client refused the interception certificate; host passes through for this process for 24 hours"
                    }
                    PinningRecord::PeerUnattributed => {
                        "TLS inspection lost: client refused the interception certificate and its process could not be attributed, so the host stays inspected and the client fails"
                    }
                };
                state.controls.lock().await.record_finding(
                    PINNING_COVERAGE_GAP_RULE,
                    &reg.session_id,
                    title,
                    connect_host,
                );
                tracing::warn!(
                    host = connect_host,
                    program = %reg.caller_program,
                    "downstream TLS client sent cert rejection alert: {err}"
                );
            }
            return Err(ProxyError::Transport(format!(
                "downstream TLS MITM handshake failed: {err}"
            )));
        }
        Err(_) => {
            return Err(ProxyError::Transport(
                "downstream TLS MITM handshake timed out".into(),
            ));
        }
    };

    let negotiated_h2 = upstream_alpn.as_deref() == Some(b"h2")
        && client_tls.get_ref().1.alpn_protocol() == Some(b"h2");

    if negotiated_h2 {
        serve_http2_mitm(
            client_tls,
            upstream_tls,
            connect_host.to_owned(),
            connect_port,
            reg,
            revocation,
            state,
        )
        .await
    } else {
        serve_http1_mitm(
            client_tls,
            upstream_tls,
            connect_host.to_owned(),
            connect_port,
            reg,
            revocation,
            state,
        )
        .await
    }
}

fn is_tls_cert_rejection_alert(err: &std::io::Error) -> bool {
    let Some(inner) = err.get_ref() else {
        return false;
    };
    let Some(rustls_err) = inner.downcast_ref::<RustlsError>() else {
        return false;
    };
    matches!(
        rustls_err,
        RustlsError::AlertReceived(
            AlertDescription::BadCertificate
                | AlertDescription::UnsupportedCertificate
                | AlertDescription::CertificateRevoked
                | AlertDescription::CertificateExpired
                | AlertDescription::CertificateUnknown
                | AlertDescription::UnknownCA
                | AlertDescription::AccessDenied
        )
    )
}

/// Structurally parses an RFC 6960 DER `OCSPResponse` down through `ResponseBytes`
/// (`id-pkix-ocsp-basic`), `BasicOCSPResponse`, `ResponseData`, and `SingleResponse.certStatus`.
#[must_use]
pub fn parse_stapled_ocsp_status(stapled: Option<&[u8]>) -> TlsRevocationStatus {
    let Some(raw) = stapled else {
        return TlsRevocationStatus::Unknown;
    };
    let Some((0x30, ocsp_resp_body, rest)) = parse_der_tlv(raw) else {
        return TlsRevocationStatus::Unknown;
    };
    if !rest.is_empty() {
        return TlsRevocationStatus::Unknown;
    }
    let Some((0x0A, status_val, after_status)) = parse_der_tlv(ocsp_resp_body) else {
        return TlsRevocationStatus::Unknown;
    };
    if status_val != [0x00] {
        return TlsRevocationStatus::Unknown;
    }
    let Some((0xA0, resp_bytes_wrap, _)) = parse_der_tlv(after_status) else {
        return TlsRevocationStatus::Unknown;
    };
    let Some((0x30, resp_bytes_seq, _)) = parse_der_tlv(resp_bytes_wrap) else {
        return TlsRevocationStatus::Unknown;
    };
    let Some((0x06, oid_bytes, after_oid)) = parse_der_tlv(resp_bytes_seq) else {
        return TlsRevocationStatus::Unknown;
    };
    if oid_bytes != OID_PKIX_OCSP_BASIC {
        return TlsRevocationStatus::Unknown;
    }
    let Some((0x04, basic_der, _)) = parse_der_tlv(after_oid) else {
        return TlsRevocationStatus::Unknown;
    };
    parse_basic_ocsp_response(basic_der)
}

fn parse_basic_ocsp_response(basic_der: &[u8]) -> TlsRevocationStatus {
    let Some((0x30, basic_seq, rest)) = parse_der_tlv(basic_der) else {
        return TlsRevocationStatus::Unknown;
    };
    if !rest.is_empty() {
        return TlsRevocationStatus::Unknown;
    }
    let Some((0x30, resp_data, _)) = parse_der_tlv(basic_seq) else {
        return TlsRevocationStatus::Unknown;
    };
    let mut cursor = resp_data;
    if let Some((0xA0, _, next)) = parse_der_tlv(cursor) {
        cursor = next;
    }
    let Some((rid_tag, _, next)) = parse_der_tlv(cursor) else {
        return TlsRevocationStatus::Unknown;
    };
    if rid_tag != 0xA1 && rid_tag != 0xA2 {
        return TlsRevocationStatus::Unknown;
    }
    cursor = next;
    let Some((0x18, _, next)) = parse_der_tlv(cursor) else {
        return TlsRevocationStatus::Unknown;
    };
    cursor = next;
    let Some((0x30, mut responses_seq, _)) = parse_der_tlv(cursor) else {
        return TlsRevocationStatus::Unknown;
    };

    let mut aggregate = TlsRevocationStatus::Unknown;
    let mut saw_any = false;
    while !responses_seq.is_empty() {
        let Some((0x30, single_resp, next_sr)) = parse_der_tlv(responses_seq) else {
            return TlsRevocationStatus::Unknown;
        };
        responses_seq = next_sr;
        let Some((0x30, _, after_cert_id)) = parse_der_tlv(single_resp) else {
            return TlsRevocationStatus::Unknown;
        };
        let Some((cert_status_tag, cert_status_val, _)) = parse_der_tlv(after_cert_id) else {
            return TlsRevocationStatus::Unknown;
        };
        saw_any = true;
        match cert_status_tag {
            0xA1 => return TlsRevocationStatus::Revoked,
            0x80 if cert_status_val.is_empty() => aggregate = TlsRevocationStatus::Good,
            0x82 if cert_status_val.is_empty() => return TlsRevocationStatus::Unknown,
            _ => return TlsRevocationStatus::Unknown,
        }
    }
    if saw_any {
        aggregate
    } else {
        TlsRevocationStatus::Unknown
    }
}

fn parse_der_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *buf.first()?;
    let len_byte = *buf.get(1)?;
    let (hdr_len, val_len) = if len_byte < 0x80 {
        (2usize, usize::from(len_byte))
    } else if len_byte == 0x81 {
        let l = usize::from(*buf.get(2)?);
        if l < 0x80 {
            return None;
        }
        (3usize, l)
    } else if len_byte == 0x82 {
        let hi = usize::from(*buf.get(2)?);
        let lo = usize::from(*buf.get(3)?);
        let l = (hi << 8) | lo;
        if l <= 0xFF {
            return None;
        }
        (4usize, l)
    } else if len_byte == 0x83 {
        let b0 = usize::from(*buf.get(2)?);
        let b1 = usize::from(*buf.get(3)?);
        let b2 = usize::from(*buf.get(4)?);
        let l = (b0 << 16) | (b1 << 8) | b2;
        if l <= 0xFFFF {
            return None;
        }
        (5usize, l)
    } else {
        return None;
    };
    let end = hdr_len.checked_add(val_len)?;
    let val = buf.get(hdr_len..end)?;
    let rest = buf.get(end..)?;
    Some((tag, val, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_ca_der::der_tlv;

    fn build_test_ocsp_response(single_statuses: &[(u8, &[u8])]) -> Vec<u8> {
        let mut single_list = Vec::new();
        for &(tag, body) in single_statuses {
            let cert_id = der_tlv(0x30, &[0x05, 0x00]);
            let status_tlv = der_tlv(tag, body);
            let this_update = der_tlv(0x18, b"20261127000000Z");
            let mut single = Vec::new();
            single.extend_from_slice(&cert_id);
            single.extend_from_slice(&status_tlv);
            single.extend_from_slice(&this_update);
            single_list.extend_from_slice(&der_tlv(0x30, &single));
        }
        let responder_id = der_tlv(0xA2, &[0x04, 0x04, 0x80, 0x00, 0x01, 0x02]);
        let produced_at = der_tlv(0x18, b"20261127000000Z");
        let responses = der_tlv(0x30, &single_list);
        let mut resp_data = Vec::new();
        resp_data.extend_from_slice(&responder_id);
        resp_data.extend_from_slice(&produced_at);
        resp_data.extend_from_slice(&responses);
        let basic = der_tlv(0x30, &der_tlv(0x30, &resp_data));
        let mut rb = Vec::new();
        rb.extend_from_slice(&der_tlv(0x06, OID_PKIX_OCSP_BASIC));
        rb.extend_from_slice(&der_tlv(0x04, &basic));
        let mut outer = vec![0x0A, 0x01, 0x00];
        outer.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x30, &rb)));
        der_tlv(0x30, &outer)
    }

    #[test]
    fn parses_rfc6960_stapled_ocsp_structurally_and_rejects_raw_byte_spoofing() {
        assert_eq!(
            parse_stapled_ocsp_status(None),
            TlsRevocationStatus::Unknown
        );
        assert_eq!(
            parse_stapled_ocsp_status(Some(&[0x30, 0x03, 0x0A, 0x01, 0x00])),
            TlsRevocationStatus::Unknown
        );

        let fake_scan_trap = der_tlv(
            0x30,
            &[
                0x0A, 0x01, 0x00, 0xA0, 0x08, 0x30, 0x06, 0x04, 0x04, 0x80, 0x00, 0x00, 0x00,
            ],
        );
        assert_eq!(
            parse_stapled_ocsp_status(Some(&fake_scan_trap)),
            TlsRevocationStatus::Unknown
        );

        let good = build_test_ocsp_response(&[(0x80, &[])]);
        assert_eq!(
            parse_stapled_ocsp_status(Some(&good)),
            TlsRevocationStatus::Good
        );

        let revoked = build_test_ocsp_response(&[(0xA1, &[0x18, 0x00])]);
        assert_eq!(
            parse_stapled_ocsp_status(Some(&revoked)),
            TlsRevocationStatus::Revoked
        );

        let mixed = build_test_ocsp_response(&[(0x80, &[]), (0xA1, &[0x18, 0x00])]);
        assert_eq!(
            parse_stapled_ocsp_status(Some(&mixed)),
            TlsRevocationStatus::Revoked
        );
    }

    #[test]
    fn pinning_cache_does_not_poison_on_tcp_eof_or_non_cert_errors() {
        let eof = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "early close");
        assert!(!is_tls_cert_rejection_alert(&eof));
        let bad_cert = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            RustlsError::AlertReceived(AlertDescription::UnknownCA),
        );
        assert!(is_tls_cert_rejection_alert(&bad_cert));
    }
}
