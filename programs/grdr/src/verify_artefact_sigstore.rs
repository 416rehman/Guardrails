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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstoreEvidence {
    pub issuer: String,
    pub repository: String,
    pub workflow_path: String,
    pub source_ref: String,
    pub signed_at: Timestamp,
}

fn parse_https_origin_path(uri: &str) -> Option<(String, String)> {
    let parsed = url::Url::parse(uri).ok()?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let path = parsed.path().trim_matches('/').to_owned();
    if host.is_empty() || path.is_empty() {
        return None;
    }
    Some((host, path))
}

fn expected_repository_host(issuer: &str) -> Option<String> {
    let parsed = url::Url::parse(issuer).ok()?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == "token.actions.githubusercontent.com" {
        Some("github.com".to_owned())
    } else if !host.is_empty() {
        Some(host)
    } else {
        None
    }
}

fn repository_matches(repository_uri: &str, expected_repository: &str, issuer: &str) -> bool {
    let Some((actual_host, actual_path)) = parse_https_origin_path(repository_uri) else {
        return false;
    };
    if expected_repository.contains("://") {
        let Some((expected_host, expected_path)) = parse_https_origin_path(expected_repository)
        else {
            return false;
        };
        return actual_host == expected_host && actual_path == expected_path;
    }
    let Some(expected_host) = expected_repository_host(issuer) else {
        return false;
    };
    actual_host == expected_host && actual_path == expected_repository.trim_matches('/')
}

/// A pinned ref matches exactly; a pin ending in `/` matches non-empty refs below it.
fn ref_matches(actual: &str, pin: &str) -> bool {
    if pin.ends_with('/') {
        actual
            .strip_prefix(pin)
            .is_some_and(|rest| !rest.is_empty())
    } else {
        !pin.is_empty() && actual == pin
    }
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

    let repo_ok = repository_matches(&repository_uri, &identity.repository, &identity.issuer);
    let workflow_matches =
        build_config == format!("{repository_uri}/{}@{source_ref}", identity.workflow_path);
    if !(repo_ok && workflow_matches && ref_matches(&source_ref, &identity.source_ref)) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_matching_binds_host_and_rejects_userinfo_and_non_default_ports() {
        let gh = "https://token.actions.githubusercontent.com";
        assert!(repository_matches(
            "https://github.com/416rehman/Guardrails",
            "416rehman/Guardrails",
            gh,
        ));
        assert!(!repository_matches(
            "https://evil.example/416rehman/Guardrails",
            "416rehman/Guardrails",
            gh,
        ));
        assert!(!repository_matches(
            "https://user:pass@github.com/416rehman/Guardrails",
            "416rehman/Guardrails",
            gh,
        ));
        assert!(!repository_matches(
            "https://github.com:8443/416rehman/Guardrails",
            "416rehman/Guardrails",
            gh,
        ));
        assert!(!repository_matches(
            "http://github.com/416rehman/Guardrails",
            "416rehman/Guardrails",
            gh,
        ));
        assert!(repository_matches(
            "https://git.corp.example/org/guardrails",
            "https://git.corp.example/org/guardrails",
            "https://oidc.corp.example",
        ));
        assert!(!repository_matches(
            "https://evil.corp.example/org/guardrails",
            "https://git.corp.example/org/guardrails",
            "https://oidc.corp.example",
        ));
    }

    #[test]
    fn ref_matching_requires_non_empty_suffix_for_prefix_pins() {
        assert!(ref_matches("refs/tags/v1.0.0", "refs/tags/"));
        assert!(!ref_matches("refs/tags/", "refs/tags/"));
        assert!(!ref_matches("refs/heads/main", "refs/tags/"));
        assert!(ref_matches("refs/heads/main", "refs/heads/main"));
        assert!(!ref_matches("", ""));
    }
}
