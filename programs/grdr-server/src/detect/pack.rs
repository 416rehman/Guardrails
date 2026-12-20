// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The detection pack this server was built with, checked against its signature before any
//! rule runs.

use std::collections::BTreeSet;

use grdr_core::detect::pack_sig::{verify_pack_file, verify_project_pack_signature_for};
use grdr_core::detect::types::{DetectError, VerifiedDetectionContent};
use grdr_model::{CodedError, Mode};

include!(concat!(env!("OUT_DIR"), "/detection_pack.rs"));

const EXPECTED_PACK_ID: &str = "grdr.det.core";
const RULE_PATH_PREFIX: &str = "rules/";
const RULE_PATH_SUFFIX: &str = ".yaml";

pub(super) struct ShippedPack {
    pub(super) content: VerifiedDetectionContent,
    /// Canonical SHA-256 of the signed manifest payload (`manifest_sha256`).
    pub(super) digest: String,
}

impl ShippedPack {
    pub(super) fn load() -> Result<Self, CodedError> {
        verified_pack(DETECTION_PACK_SIGNATURE, DETECTION_PACK_FILES).map_err(CodedError::from)
    }
}

fn verified_pack(
    signature_json: &str,
    files: &[(&str, &[u8])],
) -> Result<ShippedPack, DetectError> {
    let signed = verify_project_pack_signature_for(signature_json, EXPECTED_PACK_ID)?;
    let mut embedded_paths = BTreeSet::new();
    let mut raw_rules_yaml = Vec::new();
    for (path, bytes) in files {
        if !embedded_paths.insert(*path) {
            return Err(DetectError::InvalidRule(format!(
                "duplicate embedded pack file `{path}`"
            )));
        }
        let (sha256, length) = signed.verified_file_sha256s.get(*path).ok_or_else(|| {
            DetectError::InvalidRule(format!("embedded file `{path}` is not in the signed pack"))
        })?;
        verify_pack_file(path, bytes, sha256, *length)?;
        if path.starts_with(RULE_PATH_PREFIX) && path.ends_with(RULE_PATH_SUFFIX) {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                DetectError::InvalidRule(format!("embedded rule `{path}` is not valid UTF-8"))
            })?;
            raw_rules_yaml.push(text.to_owned());
        }
    }
    let missing_count = signed
        .verified_file_sha256s
        .keys()
        .filter(|path| !embedded_paths.contains(path.as_str()))
        .count();
    if missing_count > 0 {
        return Err(DetectError::InvalidRule(format!(
            "{missing_count} signed pack file(s) are missing from this build"
        )));
    }
    Ok(ShippedPack {
        content: VerifiedDetectionContent {
            pack_id: signed.pack_id,
            version: signed.version,
            raw_rules_yaml,
            pack_mode: Mode::Watch,
        },
        digest: signed.manifest_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_pack_matches_its_signature() {
        let pack = ShippedPack::load().expect("embedded pack verifies");
        let signed = verify_project_pack_signature_for(DETECTION_PACK_SIGNATURE, EXPECTED_PACK_ID)
            .expect("manifest verifies");
        let expected_rules = DETECTION_PACK_FILES
            .iter()
            .filter(|(p, _)| p.starts_with(RULE_PATH_PREFIX) && p.ends_with(RULE_PATH_SUFFIX))
            .count();
        assert_eq!(pack.content.pack_id, EXPECTED_PACK_ID);
        assert_eq!(pack.content.raw_rules_yaml.len(), expected_rules);
        assert_eq!(pack.digest, signed.manifest_sha256);
    }

    #[test]
    fn an_edited_rule_is_refused() {
        let (path, bytes) = DETECTION_PACK_FILES
            .iter()
            .copied()
            .find(|(p, _)| p.starts_with(RULE_PATH_PREFIX))
            .expect("at least one rule");
        let mut edited = bytes.to_vec();
        edited.push(b' ');
        let mut files: Vec<(&str, &[u8])> = DETECTION_PACK_FILES.to_vec();
        if let Some(slot) = files.iter_mut().find(|(p, _)| *p == path) {
            *slot = (path, edited.as_slice());
        }
        assert!(verified_pack(DETECTION_PACK_SIGNATURE, &files).is_err());
    }

    #[test]
    fn a_file_missing_from_the_build_is_refused() {
        let files = &DETECTION_PACK_FILES[1..];
        assert!(verified_pack(DETECTION_PACK_SIGNATURE, files).is_err());
    }

    #[test]
    fn an_extra_unsigned_file_is_refused() {
        let mut files: Vec<(&str, &[u8])> = DETECTION_PACK_FILES.to_vec();
        files.push(("rules/det-99-unsigned.yaml", b"title: x\n"));
        assert!(verified_pack(DETECTION_PACK_SIGNATURE, &files).is_err());
    }

    #[test]
    fn a_duplicate_embedded_path_is_refused() {
        let mut files: Vec<(&str, &[u8])> = DETECTION_PACK_FILES.to_vec();
        files.push(DETECTION_PACK_FILES[0]);
        assert!(verified_pack(DETECTION_PACK_SIGNATURE, &files).is_err());
    }

    #[test]
    fn a_different_pack_id_is_refused() {
        assert!(verify_project_pack_signature_for(DETECTION_PACK_SIGNATURE, "other.pack").is_err());
    }
}
