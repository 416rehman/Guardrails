// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The signed envelope of a runtime catalogue pack (`docs/design/05` section 3): one agent entry
//! and the layer it belongs to, signed by a key trusted for the `catalogue-pack` purpose. The
//! privileged daemon checks envelopes without parsing the entry inside; the engine parses it.

use grdr_crypto::{SigningKeypair, verify_bytes};
use serde::{Deserialize, Serialize};

use crate::CodedError;
use crate::api::TrustedKeyInfo;
use crate::discovery_probe::CataloguePackKind;
use crate::key_purpose::{KeyPurpose, keys_for};

pub const CATALOGUE_PACK_SIGNATURE_DOMAIN: &str = "grdr.catalogue-pack.v2";
/// The directory under the data directory that holds the envelopes, one file per entry.
pub const CATALOGUE_PACKS_SUBDIR: &str = "catalogue-packs";
pub const CATALOGUE_PACK_EXTENSION: &str = "json";

const CODE_CATALOGUE_PACK: &str = "GRDR-MODEL-0005";
const NEXT_STEP: &str = "Re-issue the pack with a key pinned for the catalogue-pack purpose and place it in the catalogue-packs directory.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CataloguePackEnvelope {
    pub kind: CataloguePackKind,
    pub key_id: String,
    pub signature: String,
    pub pack: String,
}

/// An envelope whose signature checked out against a key trusted for catalogue packs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCataloguePack {
    pub kind: CataloguePackKind,
    pub yaml: String,
}

fn pack_err(message: impl Into<String>) -> CodedError {
    CodedError::new(CODE_CATALOGUE_PACK, message, NEXT_STEP)
}

fn signed_payload(kind: CataloguePackKind, pack: &str) -> Vec<u8> {
    format!("{}\0{pack}", kind.as_str()).into_bytes()
}

impl CataloguePackEnvelope {
    /// Signs `pack` as an entry of the `kind` layer.
    #[must_use]
    pub fn seal(kind: CataloguePackKind, pack: &str, signer: &SigningKeypair) -> Self {
        Self {
            kind,
            key_id: signer.key_id().to_owned(),
            signature: signer
                .sign_bytes(CATALOGUE_PACK_SIGNATURE_DOMAIN, &signed_payload(kind, pack)),
            pack: pack.to_owned(),
        }
    }

    /// Reads and verifies one envelope. The layer is part of the signed bytes, so an envelope
    /// cannot be moved from the organisation layer to the catalogue layer.
    pub fn verify(
        raw: &str,
        trusted: &[TrustedKeyInfo],
    ) -> Result<VerifiedCataloguePack, CodedError> {
        let envelope: Self = serde_json::from_str(raw).map_err(|_| {
            pack_err("not a signed catalogue pack envelope (unsigned packs are refused)")
        })?;
        let signer = keys_for(trusted, KeyPurpose::CataloguePack)
            .into_iter()
            .find(|key| key.key_id == envelope.key_id)
            .ok_or_else(|| pack_err("signing key is not trusted for catalogue packs"))?;
        verify_bytes(
            &signer.public_key_b64,
            CATALOGUE_PACK_SIGNATURE_DOMAIN,
            &signed_payload(envelope.kind, &envelope.pack),
            &envelope.signature,
        )
        .map_err(|e| pack_err(format!("signature invalid: {e}")))?;
        Ok(VerifiedCataloguePack {
            kind: envelope.kind,
            yaml: envelope.pack,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKeypair {
        SigningKeypair::generate().expect("key")
    }

    fn trusted(key: &SigningKeypair, purpose: KeyPurpose) -> Vec<TrustedKeyInfo> {
        vec![TrustedKeyInfo::new(
            key.key_id(),
            key.public_key_b64(),
            &[purpose],
        )]
    }

    fn sealed(kind: CataloguePackKind, yaml: &str, key: &SigningKeypair) -> String {
        serde_json::to_string(&CataloguePackEnvelope::seal(kind, yaml, key)).expect("encode")
    }

    #[test]
    fn a_pack_needs_a_trusted_key_and_a_valid_signature() {
        let signer = key();
        let raw = sealed(CataloguePackKind::OrgCatalogue, "id: zephyr\n", &signer);
        let verified =
            CataloguePackEnvelope::verify(&raw, &trusted(&signer, KeyPurpose::CataloguePack))
                .expect("verifies");
        assert_eq!(verified.kind, CataloguePackKind::OrgCatalogue);
        assert_eq!(verified.yaml, "id: zephyr\n");

        assert!(
            CataloguePackEnvelope::verify(&raw, &trusted(&signer, KeyPurpose::OrgIntel)).is_err()
        );
        assert!(CataloguePackEnvelope::verify(&raw, &[]).is_err());
        let tampered = raw.replace("zephyr", "zephyx");
        assert!(
            CataloguePackEnvelope::verify(&tampered, &trusted(&signer, KeyPurpose::CataloguePack))
                .is_err()
        );
        assert!(
            CataloguePackEnvelope::verify(
                "{\"pack\":\"x\"}",
                &trusted(&signer, KeyPurpose::CataloguePack)
            )
            .is_err()
        );
    }

    #[test]
    fn a_layer_cannot_be_changed_after_signing() {
        let signer = key();
        let trust = trusted(&signer, KeyPurpose::CataloguePack);
        let raw = sealed(CataloguePackKind::OrgCatalogue, "id: zephyr\n", &signer);
        for upgraded in ["catalogue", "provider-catalogue"] {
            let flipped = raw.replace("\"org-catalogue\"", &format!("\"{upgraded}\""));
            assert!(CataloguePackEnvelope::verify(&flipped, &trust).is_err());
        }
        let unknown = raw.replace("\"org-catalogue\"", "\"policy\"");
        assert!(CataloguePackEnvelope::verify(&unknown, &trust).is_err());
    }

    #[test]
    fn a_provider_layer_pack_verifies_as_that_layer() {
        let signer = key();
        let raw = sealed(CataloguePackKind::ProviderCatalogue, "id: msp\n", &signer);
        let verified =
            CataloguePackEnvelope::verify(&raw, &trusted(&signer, KeyPurpose::CataloguePack))
                .expect("verifies");
        assert_eq!(verified.kind, CataloguePackKind::ProviderCatalogue);
    }
}
