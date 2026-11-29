// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Offline Sigstore bundle verification through `sigstore-verify`: Fulcio chain, signed certificate
//! timestamp, Rekor inclusion proof, checkpoint and promise, RFC 3161 timestamps, then the release
//! workflow identity the certificate attests.

use grdr_update::UpdateError;
use jiff::Timestamp;
use sigstore_verify::trust_root::TrustedRoot;
use sigstore_verify::types::{Artifact, Bundle};
use sigstore_verify::{VerificationPolicy, Verifier};

use crate::airgap::AirgapCliError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseIdentity {
    pub issuer: String,
    pub repository: String,
    pub workflow_path: String,
    pub source_ref: String,
}

/// The repository path (`owner/name`) of an `https://host/owner/name` source URI.
fn repository_path(uri: &str) -> Option<String> {
    let parsed = url::Url::parse(uri).ok()?;
    if parsed.scheme() != "https" || parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    Some(parsed.path().trim_matches('/').to_owned())
}

/// A pinned ref matches exactly; a pin ending in `/` matches every ref below it.
fn ref_matches(actual: &str, pin: &str) -> bool {
    actual == pin || (pin.ends_with('/') && actual.starts_with(pin))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstoreEvidence {
    pub issuer: String,
    pub repository: String,
    pub workflow_path: String,
    pub source_ref: String,
    pub signed_at: Timestamp,
}

pub fn verify_sigstore_bundle(
    artefact: Artifact<'_>,
    bundle_json: &str,
    trusted_root_json: &str,
    identity: &ReleaseIdentity,
) -> Result<SigstoreEvidence, AirgapCliError> {
    let trusted_root = TrustedRoot::from_json(trusted_root_json).map_err(|e| {
        UpdateError::MalformedMetadata(format!("invalid Sigstore trusted_root.json: {e}"))
    })?;
    let bundle = Bundle::from_json(bundle_json)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid Sigstore bundle: {e}")))?;
    let verifier = Verifier::new(&trusted_root)
        .map_err(|e| UpdateError::UnauthorizedRoot(format!("Sigstore trust root unusable: {e}")))?;
    let policy = VerificationPolicy::any_identity().require_issuer(identity.issuer.as_str());
    let result = verifier
        .verify(artefact, &bundle, &policy)
        .map_err(|e| UpdateError::InvalidSignature(format!("Sigstore verification failed: {e}")))?;

    if !(result.certificate_verified() && result.sct_verified() && result.tlog_verified()) {
        return Err(UpdateError::InvalidSignature(
            "Sigstore verification skipped the certificate chain, SCT or transparency log".into(),
        )
        .into());
    }
    let certificate = result.certificate().ok_or_else(|| {
        UpdateError::InvalidSignature("Sigstore result carries no signing certificate".into())
    })?;
    let claims = &certificate.ci_claims;
    let source_ref = claims.source_repository_ref.clone().unwrap_or_default();
    let repository_uri = claims.source_repository_uri.clone().unwrap_or_default();
    let build_config = claims.build_config_uri.clone().unwrap_or_default();

    let repository_matches =
        repository_path(&repository_uri).as_deref() == Some(identity.repository.as_str());
    let workflow_matches =
        build_config == format!("{repository_uri}/{}@{source_ref}", identity.workflow_path);
    if !(repository_matches && workflow_matches && ref_matches(&source_ref, &identity.source_ref)) {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "signing identity `{build_config}` at `{source_ref}` is not the pinned release workflow"
        ))
        .into());
    }
    let signed_at = result
        .verified_timestamps()
        .first()
        .copied()
        .or_else(|| result.integrated_time())
        .ok_or_else(|| {
            UpdateError::InvalidSignature("Sigstore result has no verified timestamp".into())
        })?;
    let signed_at = Timestamp::from_second(signed_at.as_second())
        .map_err(|e| UpdateError::InvalidSignature(format!("Sigstore timestamp: {e}")))?;
    Ok(SigstoreEvidence {
        issuer: result.issuer().unwrap_or_default().to_owned(),
        repository: identity.repository.clone(),
        workflow_path: identity.workflow_path.clone(),
        source_ref,
        signed_at,
    })
}
