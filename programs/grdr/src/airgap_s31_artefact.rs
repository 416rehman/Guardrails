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

fn trusted_root_without_certificate_authorities() -> Result<String, AirgapCliError> {
    let mut root: serde_json::Value =
        serde_json::from_str(TRUSTED_ROOT).map_err(|e| s31_ext_err("S31-05", &e.to_string()))?;
    root.as_object_mut()
        .ok_or_else(|| s31_ext_err("S31-05", "trusted root is not an object"))?
        .insert("certificateAuthorities".into(), serde_json::json!([]));
    serde_json::to_string(&root).map_err(|e| s31_ext_err("S31-05", &e.to_string()))
}

fn vector_identity() -> ReleaseIdentity {
    ReleaseIdentity {
        issuer: VECTOR_ISSUER.into(),
        repository: VECTOR_REPOSITORY.into(),
        workflow_path: VECTOR_WORKFLOW.into(),
        source_ref: VECTOR_REF.into(),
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

    let tampered_bundle = COSIGN_BUNDLE.replacen("\"payload\": \"", "\"payload\": \"AA", 1);
    let without_fulcio_ca = trusted_root_without_certificate_authorities()?;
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
    let mut refusals: Vec<(&str, Result<SigstoreEvidence, AirgapCliError>)> = vec![
        (
            "artefact digest",
            verify_vector(
                OTHER_SHA256,
                COSIGN_BUNDLE,
                TRUSTED_ROOT,
                &vector_identity(),
            ),
        ),
        (
            "bundle payload",
            verify_vector(
                SUBJECT_SHA256,
                &tampered_bundle,
                TRUSTED_ROOT,
                &vector_identity(),
            ),
        ),
        (
            "empty trust root",
            verify_vector(SUBJECT_SHA256, COSIGN_BUNDLE, "{}", &vector_identity()),
        ),
        (
            "trust root without a Fulcio CA",
            verify_vector(
                SUBJECT_SHA256,
                COSIGN_BUNDLE,
                &without_fulcio_ca,
                &vector_identity(),
            ),
        ),
    ];
    for (what, identity) in &identity_cases {
        refusals.push((
            what,
            verify_vector(SUBJECT_SHA256, COSIGN_BUNDLE, TRUSTED_ROOT, identity),
        ));
    }
    let exact_ref = identity_with(&|i| i.source_ref = "refs/tags/v1.34.0".into());
    verify_vector(SUBJECT_SHA256, COSIGN_BUNDLE, TRUSTED_ROOT, &exact_ref)?;
    for (what, outcome) in refusals {
        if outcome.is_ok() {
            return Err(s31_ext_err(
                "S31-05",
                &format!("forged {what} was accepted"),
            ));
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
