// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Ephemeral transport key certificates and outbound credentials (`D-22`).

use std::io::Read as _;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::{SigningKeypair, validate_ed25519_public_key};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_private_file_for_profile,
};
use grdr_wire::limits::embedded_limits;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::UplinkError;
use crate::rfc9421::validate_rfc9421_token;

/// Maximum lifetime permitted on an ephemeral per-epoch transport key certificate (24 hours).
pub const MAX_TRANSPORT_CERT_LIFETIME_S: i64 = 86_400;
const DEFAULT_CREDENTIAL_FILE_MAX_BYTES: usize = 65_536;

pub(crate) fn credential_file_max_bytes() -> usize {
    embedded_limits().map_or(DEFAULT_CREDENTIAL_FILE_MAX_BYTES, |l| {
        usize::try_from(l.enrolment_credential_max_bytes)
            .unwrap_or(DEFAULT_CREDENTIAL_FILE_MAX_BYTES)
    })
}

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
    pub device_public_key_b64: String,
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
        let not_after_unix_s = not_before_unix_s.checked_add(ttl_s).ok_or_else(|| {
            UplinkError::CertificateInvalid {
                reason: "transport cert expiry timestamp overflow".to_string(),
            }
        })?;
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
            device_public_key_b64: device_signer.public_key_b64(),
            device_signature_b64: String::new(),
        };
        let canonical = cert.canonical_payload()?;
        cert.device_signature_b64 = device_signer.sign_bytes("grdr-transport-cert-v1", &canonical);
        Ok(cert)
    }

    /// Validate structural invariants, version, key usage, bounds, and Ed25519 signature.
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
        let _ = decode_ed25519_key_32(
            &self.transport_public_key_b64,
            "transport Ed25519 public key",
        )?;
        let _ = decode_ed25519_key_32(&self.device_public_key_b64, "device Ed25519 public key")?;
        if self.device_signature_b64 != self.device_signature_b64.trim() {
            return Err(UplinkError::CertificateInvalid {
                reason: "transport cert device signature must not contain leading or trailing whitespace".to_string(),
            });
        }
        let sig_raw = STANDARD.decode(&self.device_signature_b64).map_err(|_| {
            UplinkError::CertificateInvalid {
                reason: "missing or invalid base64 device signature on transport cert".to_string(),
            }
        })?;
        if sig_raw.len() != 64 {
            return Err(UplinkError::CertificateInvalid {
                reason: "transport cert device signature must be 64 bytes".to_string(),
            });
        }
        let canonical = self.canonical_payload()?;
        grdr_crypto::verify_bytes(
            &self.device_public_key_b64,
            "grdr-transport-cert-v1",
            &canonical,
            &self.device_signature_b64,
        )
        .map_err(|_| UplinkError::CertificateInvalid {
            reason: "transport cert device Ed25519 signature verification failed".to_string(),
        })?;
        Ok(())
    }

    /// Validate structural invariants and verify the Ed25519 signature binds to the expected device key.
    pub fn validate_against_device_key(
        &self,
        expected_device_public_key_b64: &str,
        now_unix_s: Option<i64>,
    ) -> Result<(), UplinkError> {
        let expected = decode_ed25519_key_32(
            expected_device_public_key_b64,
            "expected device Ed25519 public key",
        )?;
        let embedded =
            decode_ed25519_key_32(&self.device_public_key_b64, "device Ed25519 public key")?;
        if !bytes_equal_const_time(&expected, &embedded) {
            return Err(UplinkError::CertificateInvalid {
                reason: "transport cert device public key does not match enrolled device key"
                    .to_string(),
            });
        }
        self.validate(now_unix_s)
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
            &self.device_public_key_b64,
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

    pub fn from_verified_file(path: &Path, protected: bool) -> Result<Self, UplinkError> {
        check_no_ancestor_symlinks(path).map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("unsafe uplink auth file path: {e}"),
        })?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let dir = open_nofollow_dir(parent).map_err(|e| UplinkError::InvalidEndpoint {
                detail: format!("open uplink auth parent directory failed: {e}"),
            })?;
            verify_open_dir_trust(&dir, parent, protected).map_err(|e| {
                UplinkError::InvalidEndpoint {
                    detail: format!("untrusted uplink auth parent directory: {e}"),
                }
            })?;
        }
        let file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
            UplinkError::InvalidEndpoint {
                detail: format!("open uplink auth file failed: {e}"),
            }
        })?;
        verify_open_private_file_for_profile(&file, protected).map_err(|e| {
            UplinkError::InvalidEndpoint {
                detail: format!("untrusted uplink auth file: {e}"),
            }
        })?;
        let cap = credential_file_max_bytes();
        let cap_u64 = u64::try_from(cap).unwrap_or(u64::MAX);
        let meta = file.metadata().map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("metadata uplink auth file: {e}"),
        })?;
        if meta.len() > cap_u64 {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!("uplink auth file exceeds {cap} byte cap"),
            });
        }
        let mut raw = Zeroizing::new(String::new());
        file.take(cap_u64.saturating_add(1))
            .read_to_string(&mut raw)
            .map_err(|e| UplinkError::InvalidEndpoint {
                detail: format!("read uplink auth file: {e}"),
            })?;
        if raw.len() > cap {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!("uplink auth file exceeded {cap} byte cap during read"),
            });
        }
        serde_json::from_str::<Self>(&raw).map_err(|e| UplinkError::InvalidEndpoint {
            detail: format!("invalid uplink auth JSON: {e}"),
        })
    }
}

fn decode_ed25519_key_32(b64: &str, label: &str) -> Result<[u8; 32], UplinkError> {
    if b64 != b64.trim() {
        return Err(UplinkError::CertificateInvalid {
            reason: format!("{label} must not contain leading or trailing whitespace"),
        });
    }
    let raw = STANDARD
        .decode(b64)
        .map_err(|_| UplinkError::CertificateInvalid {
            reason: format!("invalid base64 {label}"),
        })?;
    let key: [u8; 32] = raw
        .try_into()
        .map_err(|_| UplinkError::CertificateInvalid {
            reason: format!("{label} must be 32 bytes"),
        })?;
    validate_ed25519_public_key(&key).map_err(|e| UplinkError::CertificateInvalid {
        reason: format!("invalid {label}: {e}"),
    })?;
    Ok(key)
}

fn bytes_equal_const_time(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}
