// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Adding one more signature to TUF metadata or a DSSE envelope that another key already signed,
//! so a role with a threshold above one is signed by one custodian environment after another.

use grdr_crypto::{DSSE_SIGNATURE_DOMAIN, SigningKeypair, dsse_pae};
use serde::Serialize;

use crate::UpdateError;
use crate::dsse::{DsseEnvelope, DsseLimits, DsseSignature};
use crate::tuf_types::{SignedMetadata, TUF_SIG_DOMAIN, TufSignature, canonical_json};

/// Returns `meta` with `signer`'s signature over its canonical payload appended.
pub fn countersign_metadata<T: Serialize>(
    mut meta: SignedMetadata<T>,
    signer: &SigningKeypair,
) -> Result<SignedMetadata<T>, UpdateError> {
    if meta.signatures.iter().any(|s| s.keyid == signer.key_id()) {
        return Err(UpdateError::InvalidSignature(format!(
            "key `{}` has already signed this metadata",
            signer.key_id()
        )));
    }
    let raw = canonical_json(&meta.signed)?;
    meta.signatures.push(TufSignature {
        keyid: signer.key_id().to_owned(),
        sig: signer.sign_bytes(TUF_SIG_DOMAIN, &raw),
    });
    Ok(meta)
}

/// Returns `envelope` with `signer`'s signature over its payload appended.
pub fn countersign_dsse_envelope(
    mut envelope: DsseEnvelope,
    signer: &SigningKeypair,
) -> Result<DsseEnvelope, UpdateError> {
    if envelope.payload_type.trim().is_empty() {
        return Err(UpdateError::MalformedMetadata(
            "DSSE payloadType cannot be empty".into(),
        ));
    }
    let limits = DsseLimits::from_limits()?;
    if limits.max_signatures == 0 || envelope.signatures.len() >= limits.max_signatures {
        return Err(UpdateError::MalformedMetadata(format!(
            "DSSE signature count {} exceeds cap {}",
            envelope.signatures.len().saturating_add(1),
            limits.max_signatures
        )));
    }
    if envelope
        .signatures
        .iter()
        .any(|s| s.keyid == signer.key_id())
    {
        return Err(UpdateError::InvalidSignature(format!(
            "key `{}` has already signed this envelope",
            signer.key_id()
        )));
    }
    let payload = envelope.decode_payload_with_limits(&limits)?;
    let pae = dsse_pae(&envelope.payload_type, &payload);
    envelope.signatures.push(DsseSignature {
        keyid: signer.key_id().to_owned(),
        sig: signer.sign_bytes(DSSE_SIGNATURE_DOMAIN, &pae),
    });
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use grdr_model::SigningKeypairExt as _;
    use jiff::Timestamp;

    use super::*;
    use crate::dsse::{sign_dsse_envelope, verify_dsse_envelope};
    use crate::tuf_types::{
        RootKeyRole, RootMetadata, TufRole, TufRootKind, verify_role_signatures,
    };

    #[test]
    fn metadata_signed_by_two_keys_in_turn_meets_a_two_of_two_threshold_and_one_key_does_not() {
        let first = SigningKeypair::generate().unwrap();
        let second = SigningKeypair::generate().unwrap();
        let root = RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires: "2099-01-01T00:00:00Z".parse::<Timestamp>().unwrap(),
            keys: BTreeMap::from([
                (first.key_id().to_owned(), first.public_info()),
                (second.key_id().to_owned(), second.public_info()),
            ]),
            roles: BTreeMap::from([(
                TufRole::Binaries,
                RootKeyRole {
                    key_ids: vec![first.key_id().to_owned(), second.key_id().to_owned()],
                    threshold: 2,
                },
            )]),
            consistent_snapshot: None,
        };
        let payload = serde_json::json!({ "version": 1 });
        let unsigned = SignedMetadata {
            signed: payload,
            signatures: Vec::new(),
        };
        let once = countersign_metadata(unsigned, &first).unwrap();
        assert!(verify_role_signatures(&root, TufRole::Binaries, &once).is_err());
        assert!(countersign_metadata(once.clone(), &first).is_err());
        let twice = countersign_metadata(once, &second).unwrap();
        verify_role_signatures(&root, TufRole::Binaries, &twice).unwrap();
    }

    #[test]
    fn an_envelope_countersigned_by_a_second_key_verifies_at_threshold_two() {
        let first = SigningKeypair::generate().unwrap();
        let second = SigningKeypair::generate().unwrap();
        let trusted = vec![first.public_info(), second.public_info()];
        let envelope = sign_dsse_envelope("application/vnd.test+json", b"{}", &[&first]).unwrap();
        assert!(verify_dsse_envelope(&envelope, &trusted, 2).is_err());
        assert!(countersign_dsse_envelope(envelope.clone(), &first).is_err());
        let both = countersign_dsse_envelope(envelope.clone(), &second).unwrap();
        assert_eq!(verify_dsse_envelope(&both, &trusted, 2).unwrap(), b"{}");
        assert_eq!(B64.decode(&both.payload).unwrap(), b"{}");

        let mut empty_type = envelope.clone();
        empty_type.payload_type = "   ".into();
        assert!(matches!(
            countersign_dsse_envelope(empty_type, &second),
            Err(UpdateError::MalformedMetadata(_))
        ));

        let cap = DsseLimits::from_limits().unwrap().max_signatures;
        let mut full = envelope;
        full.signatures = (0..cap)
            .map(|i| DsseSignature {
                keyid: format!("k{i}"),
                sig: "sig".into(),
            })
            .collect();
        assert!(matches!(
            countersign_dsse_envelope(full, &second),
            Err(UpdateError::MalformedMetadata(_))
        ));
    }
}
