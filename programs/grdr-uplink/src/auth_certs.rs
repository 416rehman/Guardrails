// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Ephemeral transport key certificates and outbound credentials (`D-22`).

use std::io::Read as _;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::SigningKeypair;
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

use crate::error::UplinkError;
use crate::rfc9421::validate_rfc9421_token;

/// Maximum lifetime permitted on an ephemeral per-epoch transport key certificate (24 hours).
pub const MAX_TRANSPORT_CERT_LIFETIME_S: i64 = 86_400;

/// Explicit purpose binding preventing transport keys from forging identity certs and vice versa.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyUse {
    DeviceIdentity,
    Transport,
}

/// Request classification (`CheckIn` binds an explicit anti-replay `nonce`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequestKind {
    CheckIn,
    PushBatch,
    CommandPoll,
}

/// Short-lived transport key certificate signed by the privileged daemon's device key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportKeyCertificate {
    pub cert_version: u32,
    pub device_id: String,
    pub deployment_id: String,
    pub transport_key_id: String,
    pub transport_public_key_b64: String,
    pub use_kind: KeyUse,
    pub not_before_unix_s: i64,
    pub not_after_unix_s: i64,
    pub device_key_id: String,
    pub device_signature_b64: String,
}

/// Outbound bearer/enroll credentials provisioned securely via IPC or private `0600` file (never CLI argv).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundAuth {
    #[serde(default)]
    pub enroll_token: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
}

impl TransportKeyCertificate {
    /// Sign and issue a bounded ephemeral `TransportKeyCertificate`.
    pub fn issue(
        device_signer: &SigningKeypair,
        device_id: impl Into<String>,
        deployment_id: impl Into<String>,
        transport_keypair: &SigningKeypair,
        not_before_unix_s: i64,
        ttl_s: i64,
    ) -> Result<Self, UplinkError> {
        let device_id = device_id.into();
        let deployment_id = deployment_id.into();
        validate_rfc9421_token("device_id", &device_id)?;
        validate_rfc9421_token("deployment_id", &deployment_id)?;
        if ttl_s <= 0 || ttl_s > MAX_TRANSPORT_CERT_LIFETIME_S {
            return Err(UplinkError::CertificateInvalid {
                reason: format!(
                    "transport cert TTL {ttl_s}s out of bounds (1..={MAX_TRANSPORT_CERT_LIFETIME_S})"
                ),
            });
        }
        let not_after_unix_s = not_before_unix_s.saturating_add(ttl_s);
        let mut cert = Self {
            cert_version: 1,
            device_id,
            deployment_id,
            transport_key_id: transport_keypair.key_id().to_string(),
            transport_public_key_b64: transport_keypair.public_key_b64(),
            use_kind: KeyUse::Transport,
            not_before_unix_s,
            not_after_unix_s,
            device_key_id: device_signer.key_id().to_string(),
            device_signature_b64: String::new(),
        };
        let canonical = cert.canonical_payload()?;
        cert.device_signature_b64 = device_signer.sign_bytes("grdr-transport-cert-v1", &canonical);
        Ok(cert)
    }

    /// Validate structural invariants, version, key usage, bounds, and signature shape.
    pub fn validate(&self, now_unix_s: Option<i64>) -> Result<(), UplinkError> {
        if self.cert_version != 1 {
            return Err(UplinkError::CertificateInvalid {
                reason: format!("unsupported transport cert_version {}", self.cert_version),
            });
        }
        if self.use_kind != KeyUse::Transport {
            return Err(UplinkError::CertificateInvalid {
                reason: "ephemeral signer requires KeyUse::Transport certificate".to_string(),
            });
        }
        validate_rfc9421_token("device_id", &self.device_id)?;
        validate_rfc9421_token("deployment_id", &self.deployment_id)?;
        validate_rfc9421_token("transport_key_id", &self.transport_key_id)?;
        validate_rfc9421_token("device_key_id", &self.device_key_id)?;
        if self.not_after_unix_s <= self.not_before_unix_s
            || self.not_after_unix_s.saturating_sub(self.not_before_unix_s)
                > MAX_TRANSPORT_CERT_LIFETIME_S
        {
            return Err(UplinkError::CertificateInvalid {
                reason: "transport cert lifetime invalid or exceeds 24h maximum".to_string(),
            });
        }
        if let Some(now_s) = now_unix_s
            && (now_s < self.not_before_unix_s || now_s > self.not_after_unix_s)
        {
            return Err(UplinkError::CertificateInvalid {
                reason: "transport key certificate outside valid epoch window".to_string(),
            });
        }
        let pub_raw = STANDARD
            .decode(&self.transport_public_key_b64)
            .map_err(|_| UplinkError::CertificateInvalid {
                reason: "invalid base64 transport public key".to_string(),
            })?;
        if pub_raw.len() != 32 {
            return Err(UplinkError::CertificateInvalid {
                reason: "transport Ed25519 public key must be 32 bytes".to_string(),
            });
        }
        let sig_raw = STANDARD
            .decode(self.device_signature_b64.trim())
            .map_err(|_| UplinkError::CertificateInvalid {
                reason: "missing or invalid base64 device signature on transport cert".to_string(),
            })?;
        if sig_raw.len() != 64 {
            return Err(UplinkError::CertificateInvalid {
                reason: "transport cert device signature must be 64 bytes".to_string(),
            });
        }
        Ok(())
    }

    /// Encode this certificate as base64 JSON for the `Grdr-Cert` header.
    pub fn to_header_b64(&self) -> Result<String, UplinkError> {
        let json = serde_json::to_vec(self).map_err(|e| UplinkError::CertificateInvalid {
            reason: format!("failed to serialize transport cert: {e}"),
        })?;
        Ok(STANDARD.encode(json))
    }

    /// Canonical tuple signed over by the device keypair.
    pub fn canonical_payload(&self) -> Result<Vec<u8>, UplinkError> {
        let signable = (
            self.cert_version,
            &self.device_id,
            &self.deployment_id,
            &self.transport_key_id,
            &self.transport_public_key_b64,
            self.use_kind,
            self.not_before_unix_s,
            self.not_after_unix_s,
            &self.device_key_id,
        );
        serde_json::to_vec(&signable).map_err(|e| UplinkError::CertificateInvalid {
            reason: format!("canonical cert encode failed: {e}"),
        })
    }
}

impl std::fmt::Debug for OutboundAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundAuth")
            .field(
                "has_enroll_token",
                &self
                    .enroll_token
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty()),
            )
            .field(
                "has_bearer_token",
                &self
                    .bearer_token
                    .as_deref()
                    .is_some_and(|t| !t.trim().is_empty()),
            )
            .finish()
    }
}

impl Drop for OutboundAuth {
    fn drop(&mut self) {
        if let Some(ref mut tok) = self.enroll_token {
            tok.zeroize();
        }
        if let Some(ref mut tok) = self.bearer_token {
            tok.zeroize();
        }
    }
}

impl OutboundAuth {
    #[must_use]
    pub fn has_credentials(&self) -> bool {
        self.enroll_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
            || self
                .bearer_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty())
    }

    pub fn from_verified_file(path: &Path) -> Result<Self, UplinkError> {
        let mut file =
            open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
                UplinkError::InvalidEndpoint {
                    detail: format!("open uplink auth file failed: {e}"),
                }
            })?;
        verify_open_file_trust(&file, false).map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("untrusted uplink auth file: {e}"),
        })?;
        let meta = file.metadata().map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("metadata uplink auth file: {e}"),
        })?;
        if meta.len() > 16_384 {
            return Err(UplinkError::InvalidEndpoint {
                detail: "uplink auth file exceeds 16 KiB cap".to_owned(),
            });
        }
        let mut raw = String::new();
        file.read_to_string(&mut raw)
            .map_err(|e| UplinkError::InvalidEndpoint {
                detail: format!("read uplink auth file: {e}"),
            })?;
        serde_json::from_str::<Self>(&raw).map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("invalid uplink auth JSON: {e}"),
        })
    }
}
