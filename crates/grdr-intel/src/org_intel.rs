// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared organisation intel pack envelope, verification, and inner-pack checks (`design/14` §8.2).

pub use grdr_model::org_intel::{
    MAX_ORG_INTEL_ID_LEN, ORG_INTEL_KIND, ORG_INTEL_SIGNATURE_DOMAIN, OrgIntelPackDraft,
    OrgIntelSignerRole, OrgIntelVerifyError, OrgIntelWatermark, OrgIntelWatermarkState,
    SignedOrgIntelPack, check_org_intel_watermark, parse_signed_org_intel_pack_json,
    sign_org_intel_pack, validate_org_intel_id, validate_org_intel_mode_and_role,
    verify_org_intel_pack, verify_org_intel_pack_signature,
};

use crate::IntelError;
use crate::pack::{ValidatedIntelPack, validate_intel_pack_json};

/// Validates the inner `org-intel` JSON pack against the shipped intel pack schema and P7
/// restrict-only key rules (the envelope carries `mode`, never the inner pack JSON).
pub fn validate_org_intel_pack_json(raw_json: &str) -> Result<ValidatedIntelPack, IntelError> {
    validate_intel_pack_json(raw_json)
}

/// Maps an [`IntelError`] into a static P8-safe refusal reason suitable for logs and findings.
#[must_use]
pub const fn sanitized_refusal_reason(err: &IntelError) -> &'static str {
    match err {
        IntelError::NonRestrictivePack(_) => "pack violates restrict-only rule (P7)",
        IntelError::InvalidRecord(_) => "invalid intel record identifier or field",
        IntelError::CorruptFilter(_) => "corrupt or invalid binary fuse filter",
        IntelError::CodecParse(_) => "invalid intel pack JSON or schema",
        IntelError::BreakerOpen(_) => "intel block circuit breaker tripped",
        IntelError::CohortTooSmall(_) => "sightings cohort below minimum",
        IntelError::SightingRejected(_) => "sighting rejected by cohort policy",
        IntelError::PublicationRefused(_) => "publication refused by operator policy",
    }
}

#[cfg(test)]
mod tests {
    use grdr_crypto::SigningKeypair;
    use grdr_model::{KeyPurpose, Mode, SigningKeypairExt as _};

    use super::*;

    const VALID_INNER_PACK: &str = include_str!("../tests/fixtures/sample-intel-pack.json");

    #[test]
    fn shared_envelope_allows_mode_outside_inner_p7_pack() {
        let now = "2026-01-01T00:00:00Z".parse().expect("now");
        let exp = "2099-01-01T00:00:00Z".parse().expect("exp");
        let org_key = SigningKeypair::generate().unwrap();
        let signed = sign_org_intel_pack(
            &org_key,
            OrgIntelPackDraft {
                id: "org-custom-iocs",
                version: 1,
                expires_at: exp,
                mode: Mode::Block,
                signer_role: OrgIntelSignerRole::Organisation,
                pack: VALID_INNER_PACK,
            },
        )
        .unwrap();
        let trusted = [org_key.public_info_for(&[KeyPurpose::OrgIntelOrganisation])];
        verify_org_intel_pack(&signed, &trusted, now).unwrap();
        assert!(validate_org_intel_pack_json(&signed.pack).is_ok());

        let forbidden_inner = VALID_INNER_PACK.replace(
            "\"channel\": \"standard\",",
            "\"channel\": \"standard\", \"mode\": \"block\",",
        );
        let err = validate_org_intel_pack_json(&forbidden_inner).unwrap_err();
        assert_eq!(
            sanitized_refusal_reason(&err),
            "pack violates restrict-only rule (P7)"
        );
    }
}
