// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The detection pack this server was built with, checked against its signature before any
//! rule runs.

use std::collections::BTreeSet;

use grdr_core::detect::pack_sig::{verify_pack_file, verify_project_pack_signature_json};
use grdr_core::detect::types::{DetectError, VerifiedDetectionContent};
use grdr_crypto::sha256_hex;
use grdr_model::{CodedError, Mode};

include!(concat!(env!("OUT_DIR"), "/detection_pack.rs"));

const RULE_PATH_PREFIX: &str = "rules/";
const RULE_PATH_SUFFIX: &str = ".yaml";

pub(super) struct ShippedPack {
    pub(super) content: VerifiedDetectionContent,
    /// SHA-256 of the signed manifest document: the same pack gives the same digest everywhere.
    pub(super) digest: String,
}

impl ShippedPack {
    pub(super) fn load() -> Result<Self, CodedError> {
        verified_pack(DETECTION_PACK_SIGNATURE, DETECTION_PACK_RULES).map_err(CodedError::from)
    }
}

fn verified_pack(signature_json: &str, rules: &[(&str, &str)]) -> Result<ShippedPack, DetectError> {
    let signed = verify_project_pack_signature_json(signature_json)?;
    let mut embedded_paths = BTreeSet::new();
    let mut raw_rules_yaml = Vec::with_capacity(rules.len());
    for (path, text) in rules {
        let (sha256, length) = signed.verified_file_sha256s.get(*path).ok_or_else(|| {
            DetectError::InvalidRule(format!("embedded rule `{path}` is not in the signed pack"))
        })?;
        verify_pack_file(path, text.as_bytes(), sha256, *length)?;
        embedded_paths.insert(*path);
        raw_rules_yaml.push((*text).to_owned());
    }
    let signed_rules = signed
        .verified_file_sha256s
        .keys()
        .filter(|path| path.starts_with(RULE_PATH_PREFIX) && path.ends_with(RULE_PATH_SUFFIX))
        .filter(|path| !embedded_paths.contains(path.as_str()))
        .count();
    if signed_rules > 0 {
        return Err(DetectError::InvalidRule(format!(
            "{signed_rules} signed rule(s) are missing from this build"
        )));
    }
    Ok(ShippedPack {
        content: VerifiedDetectionContent {
            pack_id: signed.pack_id,
            version: signed.version,
            raw_rules_yaml,
            pack_mode: Mode::Watch,
        },
        digest: sha256_hex(signature_json.as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_pack_matches_its_signature() {
        let pack = ShippedPack::load().expect("embedded pack verifies");
        assert_eq!(pack.content.pack_id, "grdr.det.core");
        assert_eq!(
            pack.content.raw_rules_yaml.len(),
            DETECTION_PACK_RULES.len()
        );
        assert_eq!(pack.digest.len(), 64);
    }

    #[test]
    fn an_edited_rule_is_refused() {
        let (path, text) = DETECTION_PACK_RULES[0];
        let edited = text.replace("status:", "status: ");
        let mut rules: Vec<(&str, &str)> = DETECTION_PACK_RULES.to_vec();
        rules[0] = (path, edited.as_str());
        let err = verified_pack(DETECTION_PACK_SIGNATURE, &rules).err();
        assert!(err.is_some(), "an edited rule must not verify");
    }

    #[test]
    fn a_rule_missing_from_the_build_is_refused() {
        let rules = &DETECTION_PACK_RULES[1..];
        let err = verified_pack(DETECTION_PACK_SIGNATURE, rules).err();
        assert!(err.is_some(), "a build without a signed rule must not load");
    }

    #[test]
    fn a_rule_the_signature_does_not_list_is_refused() {
        let mut rules: Vec<(&str, &str)> = DETECTION_PACK_RULES.to_vec();
        rules.push(("rules/det-99-unsigned.yaml", "title: x\n"));
        let err = verified_pack(DETECTION_PACK_SIGNATURE, &rules).err();
        assert!(err.is_some(), "an unsigned rule must not load");
    }
}
