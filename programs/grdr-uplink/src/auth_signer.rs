// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! RFC 9421 request signing with an ephemeral transport key (`D-22`).

use grdr_crypto::SigningKeypair;
use grdr_wire::device_request::{
    DEVICE_JSON_CONTENT_TYPE, DeviceRequestTarget, sign_device_request,
};

use crate::auth_certs::{RequestKind, TransportKeyCertificate};
use crate::error::UplinkError;
use crate::rfc9421::Rfc9421RequestHeaders;

/// Per-epoch RFC 9421 signer that never holds long-lived device identity private keys.
#[derive(Clone)]
pub struct EphemeralTransportSigner {
    transport_keypair: SigningKeypair,
    cert: TransportKeyCertificate,
}

impl EphemeralTransportSigner {
    pub(crate) fn from_ipc(
        raw: &[u8],
        device_id: &str,
        deployment_id: &str,
    ) -> Result<Self, UplinkError> {
        let invalid = || UplinkError::CertificateInvalid {
            reason: "uplink transport provisioning was refused".into(),
        };
        let (seed, cert): (String, TransportKeyCertificate) =
            serde_json::from_slice(raw).map_err(|_| invalid())?;
        let seed = zeroize::Zeroizing::new(seed);
        if cert.device_id != device_id || cert.deployment_id != deployment_id {
            return Err(invalid());
        }
        let keypair = SigningKeypair::from_seed_b64(&seed).map_err(|_| invalid())?;
        cert.validate(None)
            .map_err(|e| UplinkError::CertificateInvalid {
                reason: e.to_string(),
            })?;
        Self::finish_build(keypair, cert)
    }

    /// Construct a per-epoch signer pinned to an expected enrolled device public key and timestamp.
    pub fn new_verified_against_device(
        transport_keypair: SigningKeypair,
        cert: TransportKeyCertificate,
        expected_device_public_key_b64: &str,
        now_unix_s: i64,
    ) -> Result<Self, UplinkError> {
        cert.validate_against_device_key(expected_device_public_key_b64, Some(now_unix_s))
            .map_err(|e| UplinkError::CertificateInvalid {
                reason: e.to_string(),
            })?;
        Self::finish_build(transport_keypair, cert)
    }

    pub(crate) fn cert(&self) -> &TransportKeyCertificate {
        &self.cert
    }

    fn finish_build(
        transport_keypair: SigningKeypair,
        cert: TransportKeyCertificate,
    ) -> Result<Self, UplinkError> {
        if cert.transport_key_id != transport_keypair.key_id()
            || cert.transport_public_key_b64 != transport_keypair.public_key_b64()
        {
            return Err(UplinkError::CertificateInvalid {
                reason: "transport certificate key binding does not match ephemeral keypair"
                    .to_string(),
            });
        }
        Ok(Self {
            transport_keypair,
            cert,
        })
    }

    /// Sign an outbound HTTP request per RFC 9421 (`tag="grdr-uplink-v1"`).
    pub fn sign_request(
        &self,
        method: &str,
        target_uri: &str,
        body: &[u8],
        kind: RequestKind,
        created_unix_s: i64,
        nonce: Option<&str>,
    ) -> Result<Rfc9421RequestHeaders, UplinkError> {
        if kind == RequestKind::CheckIn && nonce.is_none_or(|n| n.trim().is_empty()) {
            return Err(UplinkError::SignatureCreationFailed {
                detail: "CheckIn requests require a fresh anti-replay nonce".to_string(),
            });
        }

        sign_device_request(
            &self.transport_keypair,
            &self.cert,
            DeviceRequestTarget {
                method,
                uri: target_uri,
                content_type: DEVICE_JSON_CONTENT_TYPE,
                enrol_token: None,
            },
            body,
            created_unix_s,
            nonce,
        )
        .map_err(|e| UplinkError::SignatureCreationFailed {
            detail: e.to_string(),
        })
    }

    pub fn sign_enrolment(
        &self,
        target_uri: &str,
        body: &[u8],
        created_unix_s: i64,
        nonce: &str,
        token: &str,
    ) -> Result<Rfc9421RequestHeaders, UplinkError> {
        sign_device_request(
            &self.transport_keypair,
            &self.cert,
            DeviceRequestTarget {
                method: "POST",
                uri: target_uri,
                content_type: DEVICE_JSON_CONTENT_TYPE,
                enrol_token: Some(token.trim()),
            },
            body,
            created_unix_s,
            Some(nonce),
        )
        .map_err(|e| UplinkError::SignatureCreationFailed {
            detail: e.to_string(),
        })
    }
}

impl std::fmt::Debug for EphemeralTransportSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralTransportSigner")
            .field("device_id", &self.cert.device_id)
            .field("transport_key_id", &self.cert.transport_key_id)
            .finish_non_exhaustive()
    }
}
