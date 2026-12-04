// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
pub use grdr_crypto::dsse_pae;
use grdr_crypto::{DSSE_SIGNATURE_DOMAIN, SigningKeypair, verify_bytes};
use grdr_model::TrustedKeyInfo;
use serde::{Deserialize, Serialize};

use crate::UpdateError;
use crate::tuf_types::{PackKind, decode_ed25519_pubkey};
use crate::updater_limits::updater_limits;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseLimits {
    pub max_payload_bytes: usize,
    pub max_signatures: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DsseEnvelope {
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseTargetStatement {
    pub target_path: String,
    pub sha256: String,
    pub length: u64,
}

impl DsseLimits {
    /// The payload and signature bounds from `contracts/limits.toml` (`[updater]`).
    pub fn from_limits() -> Result<Self, UpdateError> {
        let limits = updater_limits()?;
        Ok(Self {
            max_payload_bytes: limits.dsse_max_payload_bytes,
            max_signatures: limits.dsse_max_signatures,
        })
    }
}

impl DsseEnvelope {
    pub fn decode_payload(&self) -> Result<Vec<u8>, UpdateError> {
        self.decode_payload_with_limits(&DsseLimits::from_limits()?)
    }

    pub fn decode_payload_with_limits(&self, limits: &DsseLimits) -> Result<Vec<u8>, UpdateError> {
        let trimmed = self.payload.trim();
        // Base64 expands 3 bytes into 4 chars; enforce pre-decode bound before allocating.
        let max_encoded = limits.max_payload_bytes.div_ceil(3).saturating_mul(4);
        if trimmed.len() > max_encoded {
            return Err(UpdateError::MalformedMetadata(format!(
                "DSSE encoded payload length {} exceeds limit {}",
                trimmed.len(),
                max_encoded
            )));
        }
        let decoded = B64.decode(trimmed).map_err(|e| {
            UpdateError::MalformedMetadata(format!("invalid base64 DSSE payload: {e}"))
        })?;
        if decoded.len() > limits.max_payload_bytes {
            return Err(UpdateError::MalformedMetadata(format!(
                "DSSE payload length {} exceeds limit {}",
                decoded.len(),
                limits.max_payload_bytes
            )));
        }
        Ok(decoded)
    }
}

pub fn sign_dsse_envelope(
    payload_type: &str,
    payload: &[u8],
    signers: &[&SigningKeypair],
) -> Result<DsseEnvelope, UpdateError> {
    if payload_type.trim().is_empty() {
        return Err(UpdateError::MalformedMetadata(
            "DSSE payloadType cannot be empty".into(),
        ));
    }
    if signers.is_empty() {
        return Err(UpdateError::InvalidSignature(
            "at least one signer is required for DSSE envelope".into(),
        ));
    }
    let pae = dsse_pae(payload_type, payload);
    let mut signatures = Vec::with_capacity(signers.len());
    for signer in signers {
        let sig = signer.sign_bytes(DSSE_SIGNATURE_DOMAIN, &pae);
        signatures.push(DsseSignature {
            keyid: signer.key_id().to_owned(),
            sig,
        });
    }
    Ok(DsseEnvelope {
        payload_type: payload_type.to_owned(),
        payload: B64.encode(payload),
        signatures,
    })
}

pub fn verify_dsse_envelope(
    envelope: &DsseEnvelope,
    trusted_keys: &[TrustedKeyInfo],
    threshold: u32,
) -> Result<Vec<u8>, UpdateError> {
    verify_dsse_envelope_with_limits(
        envelope,
        trusted_keys,
        threshold,
        &DsseLimits::from_limits()?,
    )
}

pub fn airgap_manifest_payload_type() -> Result<String, UpdateError> {
    let dist = grdr_ports::dist::load_embedded_dist_manifest().map_err(|e| {
        UpdateError::MalformedMetadata(format!("failed to load embedded dist.toml: {e}"))
    })?;
    Ok(dist.signing.airgap_manifest_payload_type)
}

pub fn validate_dsse_payload_type_for_pack(
    payload_type: &str,
    pack_kind: PackKind,
) -> Result<(), UpdateError> {
    let dist = grdr_ports::dist::load_embedded_dist_manifest().map_err(|e| {
        UpdateError::MalformedMetadata(format!("failed to load embedded dist.toml: {e}"))
    })?;
    let expected = dist
        .signing
        .expected_dsse_payload_types(pack_kind == PackKind::Binary);
    if !expected.contains(&payload_type) {
        return Err(UpdateError::MalformedMetadata(format!(
            "unexpected DSSE payloadType `{payload_type}` for {pack_kind:?}"
        )));
    }
    Ok(())
}

pub fn verify_dsse_envelope_with_limits(
    envelope: &DsseEnvelope,
    trusted_keys: &[TrustedKeyInfo],
    threshold: u32,
    limits: &DsseLimits,
) -> Result<Vec<u8>, UpdateError> {
    if threshold == 0 {
        return Err(UpdateError::InvalidSignature(
            "DSSE threshold must be at least 1".into(),
        ));
    }
    if envelope.payload_type.trim().is_empty() {
        return Err(UpdateError::MalformedMetadata(
            "DSSE payloadType cannot be empty".into(),
        ));
    }
    if limits.max_signatures == 0 || envelope.signatures.len() > limits.max_signatures {
        return Err(UpdateError::MalformedMetadata(format!(
            "DSSE signature count {} exceeds cap {}",
            envelope.signatures.len(),
            limits.max_signatures
        )));
    }

    let mut trusted_kids = BTreeSet::new();
    let mut trusted_pks: BTreeSet<[u8; 32]> = BTreeSet::new();
    for key in trusted_keys {
        if !trusted_kids.insert(key.key_id.as_str()) {
            return Err(UpdateError::InvalidSignature(format!(
                "DSSE trusted_keys lists duplicate key_id `{}`",
                key.key_id
            )));
        }
        let pk_arr = decode_ed25519_pubkey(&key.public_key_b64).map_err(|e| {
            UpdateError::InvalidSignature(format!("invalid DSSE trusted key `{}`: {e}", key.key_id))
        })?;
        if !trusted_pks.insert(pk_arr) {
            return Err(UpdateError::InvalidSignature(format!(
                "DSSE trusted_keys registers duplicate public key under distinct keyid `{}`",
                key.key_id
            )));
        }
    }

    let payload_bytes = envelope.decode_payload_with_limits(limits)?;
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);

    let mut verified_key_ids = BTreeSet::new();
    let mut verified_pubkeys: BTreeSet<[u8; 32]> = BTreeSet::new();
    for entry in &envelope.signatures {
        if verified_key_ids.contains(&entry.keyid) {
            continue;
        }
        let Some(key) = trusted_keys.iter().find(|k| k.key_id == entry.keyid) else {
            continue;
        };
        let Ok(pk_arr) = decode_ed25519_pubkey(&key.public_key_b64) else {
            continue;
        };
        if verified_pubkeys.contains(&pk_arr) {
            continue;
        }
        if verify_bytes(&key.public_key_b64, DSSE_SIGNATURE_DOMAIN, &pae, &entry.sig).is_ok() {
            verified_key_ids.insert(entry.keyid.clone());
            verified_pubkeys.insert(pk_arr);
        }
    }

    let verified_count = u32::try_from(verified_pubkeys.len()).unwrap_or(u32::MAX);
    if verified_count < threshold {
        return Err(UpdateError::InvalidSignature(format!(
            "DSSE verified {verified_count} unique signatures, required threshold {threshold}"
        )));
    }
    Ok(payload_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::SigningKeypairExt as _;

    #[test]
    fn dsse_pae_matches_specification_format() {
        let pae = dsse_pae("application/vnd.grdr.pack-manifest+json", b"hello");
        assert_eq!(
            pae,
            b"DSSEv1 39 application/vnd.grdr.pack-manifest+json 5 hello"
        );
    }

    #[test]
    fn dsse_enforces_threshold_limits_and_rejects_tampered_payload() {
        let k1 = SigningKeypair::generate().expect("k1");
        let k2 = SigningKeypair::generate().expect("k2");
        let trusted = vec![k1.public_info(), k2.public_info()];

        let env = sign_dsse_envelope(
            "application/vnd.grdr.pack-manifest+json",
            br#"{"id":"pack-1"}"#,
            &[&k1, &k2],
        )
        .expect("sign");

        let verified = verify_dsse_envelope(&env, &trusted, 2).expect("verify 2-of-2");
        assert_eq!(verified, br#"{"id":"pack-1"}"#);

        let tiny_limits = DsseLimits {
            max_payload_bytes: 4,
            max_signatures: 32,
        };
        assert!(matches!(
            verify_dsse_envelope_with_limits(&env, &trusted, 2, &tiny_limits),
            Err(UpdateError::MalformedMetadata(_))
        ));
        let tight_sig_cap = DsseLimits {
            max_payload_bytes: 4096,
            max_signatures: 1,
        };
        assert!(matches!(
            verify_dsse_envelope_with_limits(&env, &trusted, 1, &tight_sig_cap),
            Err(UpdateError::MalformedMetadata(_))
        ));

        let dup_env = DsseEnvelope {
            payload_type: env.payload_type.clone(),
            payload: env.payload.clone(),
            signatures: vec![env.signatures[0].clone(), env.signatures[0].clone()],
        };
        assert!(matches!(
            verify_dsse_envelope(&dup_env, &trusted, 2),
            Err(UpdateError::InvalidSignature(_))
        ));

        let prepended_bad = DsseEnvelope {
            payload_type: env.payload_type.clone(),
            payload: env.payload.clone(),
            signatures: vec![
                DsseSignature {
                    keyid: k1.key_id().to_owned(),
                    sig: "AAAA".into(),
                },
                env.signatures[0].clone(),
                env.signatures[1].clone(),
            ],
        };
        assert_eq!(
            verify_dsse_envelope(&prepended_bad, &trusted, 2).expect("prepended bad skipped"),
            br#"{"id":"pack-1"}"#
        );

        let alias_trusted = vec![
            k1.public_info(),
            TrustedKeyInfo {
                key_id: "alias-kid".into(),
                public_key_b64: k1.public_key_b64(),
                purposes: Vec::new(),
            },
        ];
        let alias_env = DsseEnvelope {
            payload_type: env.payload_type.clone(),
            payload: env.payload.clone(),
            signatures: vec![
                env.signatures[0].clone(),
                DsseSignature {
                    keyid: "alias-kid".into(),
                    sig: env.signatures[0].sig.clone(),
                },
            ],
        };
        assert!(matches!(
            verify_dsse_envelope(&alias_env, &alias_trusted, 2),
            Err(UpdateError::InvalidSignature(_))
        ));
        // Duplicate public key registered under distinct keyid is refused even at threshold 1.
        assert!(matches!(
            verify_dsse_envelope(&alias_env, &alias_trusted, 1),
            Err(UpdateError::InvalidSignature(_))
        ));

        let mut tampered = env.clone();
        tampered.payload = B64.encode(br#"{"id":"evil"}"#);
        assert!(matches!(
            verify_dsse_envelope(&tampered, &trusted, 1),
            Err(UpdateError::InvalidSignature(_))
        ));
    }
}
