// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Offline S31-05: `grdr verify-artefact` against a real cosign bundle and the public-good
//! Sigstore trusted root, committed under `tests/fixtures/sigstore/` (see its README). The suite
//! signs nothing: every positive and negative case reads the committed vector.

use std::path::Path;

use sigstore_verify::types::{Artifact, Sha256Hash};

use crate::airgap::AirgapCliError;
use crate::airgap::airgap_s31::S31ScenarioReport;
use crate::airgap::airgap_s31_extended::s31_ext_err;
use crate::airgap::verify_artefact_refusal::SigstoreRefusal;
use crate::airgap::verify_artefact_sigstore::{
    ReleaseIdentity, SigstoreEvidence, verify_sigstore_bundle,
};

const TRUSTED_ROOT: &str = include_str!("../tests/fixtures/sigstore/trusted_root.json");
const COSIGN_BUNDLE: &str =
    include_str!("../tests/fixtures/sigstore/cosign-attestation-bundle.sigstore.json");
const SUBJECT_SHA256: &str = "c811d58de79c92f03214e63aa339484e488d694ae8a6283b5f3f17a9faf50172";
const OTHER_SHA256: &str = "c811d58de79c92f03214e63aa339484e488d694ae8a6283b5f3f17a9faf50173";
const VECTOR_ISSUER: &str = "https://token.actions.githubusercontent.com";
const VECTOR_REPOSITORY: &str = "kubewarden/kubewarden-controller";
const VECTOR_WORKFLOW: &str = ".github/workflows/release.yml";
const VECTOR_REF: &str = "refs/tags/";
/// The vector is a cosign signature, not provenance, so the SLSA pins are never consulted.
const VECTOR_BUILDER: &str = "https://github.com/actions/runner/github-hosted";
const VECTOR_BUILD_TYPE: &str = "https://actions.github.io/buildtypes/workflow/v1";

/// A copy of a committed vector with one edit applied.
fn edited(
    vector: &str,
    edit: impl FnOnce(&mut serde_json::Value),
) -> Result<String, AirgapCliError> {
    let mut value: serde_json::Value =
        serde_json::from_str(vector).map_err(|e| s31_ext_err("S31-05", &e.to_string()))?;
    edit(&mut value);
    serde_json::to_string(&value).map_err(|e| s31_ext_err("S31-05", &e.to_string()))
}

fn trusted_root_without_certificate_authorities() -> Result<String, AirgapCliError> {
    edited(TRUSTED_ROOT, |root| {
        if let Some(authorities) = root.pointer_mut("/certificateAuthorities") {
            *authorities = serde_json::json!([]);
        }
    })
}

/// Every Fulcio authority retires the moment it starts, years before the vector was signed, so no
/// authority was valid at the signing time.
fn trusted_root_with_expired_certificate_authorities() -> Result<String, AirgapCliError> {
    edited(TRUSTED_ROOT, |root| {
        let authorities = root
            .pointer_mut("/certificateAuthorities")
            .and_then(serde_json::Value::as_array_mut);
        for authority in authorities.into_iter().flatten() {
            if let Some(valid_for) = authority
                .pointer_mut("/validFor")
                .and_then(serde_json::Value::as_object_mut)
                && let Some(start) = valid_for.get("start").cloned()
            {
                valid_for.insert("end".into(), start);
            }
        }
    })
}

/// The signed statement keeps its subject but names another predicate type, so the digest still
/// matches and only the DSSE signature can catch the edit.
fn bundle_with_altered_payload() -> Result<String, AirgapCliError> {
    use base64::Engine as _;
    let engine = base64::engine::general_purpose::STANDARD;
    edited(COSIGN_BUNDLE, |bundle| {
        if let Some(payload) = bundle.pointer_mut("/dsseEnvelope/payload")
            && let Some(statement) = payload
                .as_str()
                .and_then(|encoded| engine.decode(encoded).ok())
                .and_then(|bytes| String::from_utf8(bytes).ok())
        {
            let altered = statement.replacen("cosign/sign/v1", "cosign/sign/v2", 1);
            *payload = serde_json::json!(engine.encode(altered));
        }
    })
}

fn trusted_root_with_corrupt_log_key() -> Result<String, AirgapCliError> {
    edited(TRUSTED_ROOT, |root| {
        let logs = root
            .pointer_mut("/tlogs")
            .and_then(serde_json::Value::as_array_mut);
        for log in logs.into_iter().flatten() {
            if let Some(raw) = log.pointer_mut("/publicKey/rawBytes") {
                *raw = serde_json::json!("AAAA");
            }
        }
    })
}

fn bundle_without_inclusion_proof() -> Result<String, AirgapCliError> {
    edited(COSIGN_BUNDLE, |bundle| {
        let entries = bundle
            .pointer_mut("/verificationMaterial/tlogEntries")
            .and_then(serde_json::Value::as_array_mut);
        for entry in entries.into_iter().flatten() {
            if let Some(entry) = entry.as_object_mut() {
                entry.remove("inclusionProof");
            }
        }
    })
}

fn vector_identity() -> ReleaseIdentity {
    ReleaseIdentity {
        issuer: VECTOR_ISSUER.into(),
        repository: VECTOR_REPOSITORY.into(),
        workflow_path: VECTOR_WORKFLOW.into(),
        source_ref: VECTOR_REF.into(),
        builder_id: VECTOR_BUILDER.into(),
        build_type: VECTOR_BUILD_TYPE.into(),
    }
}

fn verify_vector(
    digest_hex: &str,
    bundle_json: &str,
    trusted_root_json: &str,
    identity: &ReleaseIdentity,
) -> Result<SigstoreEvidence, AirgapCliError> {
    let digest = Sha256Hash::from_hex(digest_hex)
        .map_err(|e| s31_ext_err("S31-05", &format!("vector digest: {e}")))?;
    verify_sigstore_bundle(
        Artifact::from_digest(digest),
        bundle_json,
        trusted_root_json,
        identity,
    )
}

pub fn s31_verify_artefact_offline_and_forgeries(
    _work: &Path,
) -> Result<S31ScenarioReport, AirgapCliError> {
    let evidence = verify_vector(
        SUBJECT_SHA256,
        COSIGN_BUNDLE,
        TRUSTED_ROOT,
        &vector_identity(),
    )?;
    if evidence.source_ref != "refs/tags/v1.34.0" || evidence.issuer != VECTOR_ISSUER {
        return Err(s31_ext_err(
            "S31-05",
            "real bundle verified with an unexpected identity",
        ));
    }

    let tampered_bundle = bundle_with_altered_payload()?;
    let without_fulcio_ca = trusted_root_without_certificate_authorities()?;
    let expired_authorities = trusted_root_with_expired_certificate_authorities()?;
    let without_inclusion_proof = bundle_without_inclusion_proof()?;
    let corrupt_log_key = trusted_root_with_corrupt_log_key()?;
    let identity_with = |edit: &dyn Fn(&mut ReleaseIdentity)| {
        let mut identity = vector_identity();
        edit(&mut identity);
        identity
    };
    let identity_cases: [(&str, ReleaseIdentity); 9] = [
        (
            "OIDC issuer",
            identity_with(&|i| i.issuer = "https://issuer.invalid".into()),
        ),
        (
            "repository",
            identity_with(&|i| i.repository = "kubewarden/other".into()),
        ),
        (
            "repository suffix",
            identity_with(&|i| i.repository = "warden/kubewarden-controller".into()),
        ),
        (
            "workflow",
            identity_with(&|i| i.workflow_path = ".github/workflows/other.yml".into()),
        ),
        (
            "workflow prefix",
            identity_with(&|i| i.workflow_path = ".github/workflows/release".into()),
        ),
        (
            "source ref branch",
            identity_with(&|i| i.source_ref = "refs/heads/".into()),
        ),
        (
            "source ref truncated",
            identity_with(&|i| i.source_ref = "refs/tags/v1.34".into()),
        ),
        (
            "source ref extended",
            identity_with(&|i| i.source_ref = "refs/tags/v1.34.0-x".into()),
        ),
        (
            "source ref prefix without slash",
            identity_with(&|i| i.source_ref = "refs/tags".into()),
        ),
    ];
    let mut refusals: Vec<(
        &str,
        SigstoreRefusal,
        Result<SigstoreEvidence, AirgapCliError>,
    )> = vec![
        (
            "artefact digest",
            SigstoreRefusal::ArtefactMismatch,
            verify_vector(
                OTHER_SHA256,
                COSIGN_BUNDLE,
                TRUSTED_ROOT,
                &vector_identity(),
            ),
        ),
        (
            "bundle payload",
            SigstoreRefusal::ArtefactMismatch,
            verify_vector(
                SUBJECT_SHA256,
                &tampered_bundle,
                TRUSTED_ROOT,
                &vector_identity(),
            ),
        ),
        (
            "empty trust root",
            SigstoreRefusal::TrustedRoot,
            verify_vector(SUBJECT_SHA256, COSIGN_BUNDLE, "{}", &vector_identity()),
        ),
        (
            "trust root without a Fulcio CA",
            SigstoreRefusal::TrustedRoot,
            verify_vector(
                SUBJECT_SHA256,
                COSIGN_BUNDLE,
                &without_fulcio_ca,
                &vector_identity(),
            ),
        ),
        (
            "certificate expired at the signing time",
            SigstoreRefusal::CertificateValidity,
            verify_vector(
                SUBJECT_SHA256,
                COSIGN_BUNDLE,
                &expired_authorities,
                &vector_identity(),
            ),
        ),
        (
            "trust root with a corrupt log key",
            SigstoreRefusal::TrustedRoot,
            verify_vector(
                SUBJECT_SHA256,
                COSIGN_BUNDLE,
                &corrupt_log_key,
                &vector_identity(),
            ),
        ),
        (
            "missing inclusion proof",
            SigstoreRefusal::TransparencyLog,
            verify_vector(
                SUBJECT_SHA256,
                &without_inclusion_proof,
                TRUSTED_ROOT,
                &vector_identity(),
            ),
        ),
    ];
    for (what, identity) in &identity_cases {
        refusals.push((
            what,
            SigstoreRefusal::SignerIdentity,
            verify_vector(SUBJECT_SHA256, COSIGN_BUNDLE, TRUSTED_ROOT, identity),
        ));
    }
    let exact_ref = identity_with(&|i| i.source_ref = "refs/tags/v1.34.0".into());
    verify_vector(SUBJECT_SHA256, COSIGN_BUNDLE, TRUSTED_ROOT, &exact_ref)?;
    for (what, expected, outcome) in refusals {
        match outcome {
            Err(AirgapCliError::Sigstore { refusal, .. }) if refusal == expected => {}
            Ok(_) => {
                return Err(s31_ext_err(
                    "S31-05",
                    &format!("forged {what} was accepted"),
                ));
            }
            Err(other) => {
                return Err(s31_ext_err(
                    "S31-05",
                    &format!("forged {what} refused without {}: {other}", expected.code()),
                ));
            }
        }
    }
    Ok(S31ScenarioReport {
        id: "S31-05".into(),
        passed: true,
        detail: "real cosign bundle verified offline; every forgery refused".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_bundle_verifies_and_every_forgery_is_refused() {
        let report = s31_verify_artefact_offline_and_forgeries(Path::new(".")).unwrap();
        assert!(report.passed);
    }

    #[test]
    fn identity_pin_error_names_the_signing_workflow() {
        let mut identity = vector_identity();
        identity.repository = "kubewarden/other".into();
        let err = verify_vector(SUBJECT_SHA256, COSIGN_BUNDLE, TRUSTED_ROOT, &identity)
            .unwrap_err()
            .to_string();
        assert!(err.contains("kubewarden-controller"), "{err}");
    }
}
