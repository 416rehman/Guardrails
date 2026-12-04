// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Strict DSSE payload-type allowlist (`PackKind`-bound), signature bounds, strict base64
//! `[u8; 32]` public key deduplication, and `grdr-update` PAE threshold verification.

use std::collections::BTreeSet;

use grdr_model::api::TrustedKeyInfo;
use grdr_update::{
    DsseEnvelope, DsseLimits, PackKind, decode_ed25519_pubkey, validate_dsse_payload_type_for_pack,
    verify_dsse_envelope_with_limits,
};

use crate::error::UpdaterError;

/// Decode a canonical single-`=` 32-byte Ed25519 public key strictly (no whitespace).
pub(crate) fn decode_ed25519_pubkey_b64_strict(b64: &str) -> Result<[u8; 32], UpdaterError> {
    decode_ed25519_pubkey(b64).map_err(|e| UpdaterError::TufVerification {
        detail: e.to_string(),
    })
}

/// Verify DSSE envelope enforcing `PackKind`-bound `payload_type` from `dist.toml`, duplicate
/// `key_id` rejection, canonical `[u8; 32]` public key deduplication, and PAE thresholds.
pub(crate) fn verify_dsse_envelope_strict(
    envelope: &DsseEnvelope,
    pack_kind: PackKind,
    trusted_keys: &[TrustedKeyInfo],
    threshold: u32,
    limits: &DsseLimits,
) -> Result<(), UpdaterError> {
    validate_dsse_payload_type_for_pack(&envelope.payload_type, pack_kind).map_err(|_| {
        UpdaterError::TufVerification {
            detail: format!(
                "disallowed DSSE payload_type '{}' for pack kind {:?}",
                envelope.payload_type, pack_kind
            ),
        }
    })?;
    if threshold == 0 || envelope.signatures.is_empty() {
        return Err(UpdaterError::TufVerification {
            detail: "DSSE threshold and signatures must be non-empty".to_string(),
        });
    }
    let max_sigs = crate::limits::limits()?.dsse_max_signatures;
    if envelope.signatures.len() > max_sigs {
        return Err(UpdaterError::TufVerification {
            detail: format!(
                "DSSE signature count {} exceeds cap {max_sigs}",
                envelope.signatures.len()
            ),
        });
    }

    let mut seen_kids = BTreeSet::new();
    let mut seen_pks: BTreeSet<[u8; 32]> = BTreeSet::new();
    for key in trusted_keys {
        if !seen_kids.insert(key.key_id.as_str()) {
            return Err(UpdaterError::TufVerification {
                detail: format!("duplicate key_id '{}' in trusted role keys", key.key_id),
            });
        }
        let raw_pk = decode_ed25519_pubkey_b64_strict(&key.public_key_b64)?;
        if !seen_pks.insert(raw_pk) {
            return Err(UpdaterError::TufVerification {
                detail: "duplicate Ed25519 public key across trusted role keys".to_string(),
            });
        }
    }

    verify_dsse_envelope_with_limits(envelope, trusted_keys, threshold, limits)
        .map(|_| ())
        .map_err(|e| UpdaterError::TufVerification {
            detail: format!("DSSE limit verification failed: {e}"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_crypto::SigningKeypair;
    use grdr_model::SigningKeypairExt as _;
    use grdr_update::{DsseSignature, sign_dsse_envelope};

    #[test]
    fn dsse_guard_skips_prepended_bad_keyid_sig_and_rejects_aliased_keys() {
        let k1 = SigningKeypair::generate().unwrap();
        let k2 = SigningKeypair::generate().unwrap();
        let limits = DsseLimits::from_limits().unwrap();
        let trusted = vec![k1.public_info(), k2.public_info()];

        let env = sign_dsse_envelope(
            "application/vnd.grdr.pack-manifest+json",
            br#"{"ok":true}"#,
            &[&k1, &k2],
        )
        .unwrap();
        let prepended = DsseEnvelope {
            payload_type: env.payload_type.clone(),
            payload: env.payload.clone(),
            signatures: vec![
                DsseSignature {
                    keyid: k1.key_id().to_owned(),
                    sig: "AAAA".to_owned(),
                },
                env.signatures[0].clone(),
                env.signatures[1].clone(),
            ],
        };
        verify_dsse_envelope_strict(&prepended, PackKind::SchemaPolicy, &trusted, 2, &limits)
            .expect("prepended malformed sig must not poison trailing valid sig");

        let aliased = vec![
            k1.public_info(),
            TrustedKeyInfo {
                key_id: "alias-k1".to_owned(),
                public_key_b64: k1.public_key_b64(),
                purposes: Vec::new(),
            },
        ];
        assert!(
            verify_dsse_envelope_strict(&prepended, PackKind::SchemaPolicy, &aliased, 1, &limits)
                .is_err(),
            "duplicate Ed25519 pubkey in trusted keys must fail even at threshold 1"
        );
    }
}
