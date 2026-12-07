// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Offline Sigstore bundle verification through `sigstore-verify`: Fulcio chain, signed certificate
//! timestamp, Rekor inclusion proof, checkpoint and promise, RFC 3161 timestamps, then the release
//! workflow identity the certificate attests and the statement the bundle signs.

use grdr_update::UpdateError;
use jiff::Timestamp;
use sigstore_verify::trust_root::TrustedRoot;
use sigstore_verify::types::{Artifact, Bundle};
use sigstore_verify::{IdentityMatcher, VerificationPolicy, Verifier};

use crate::airgap::AirgapCliError;
use crate::airgap::verify_artefact_refusal::{SigstoreRefusal, refusal_for};
use crate::airgap::verify_artefact_statement::check_signed_statement;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseIdentity {
    pub issuer: String,
    pub repository: String,
    pub workflow_path: String,
    pub source_ref: String,
    /// SLSA v1 `runDetails.builder.id` a provenance bundle must name.
    pub builder_id: String,
    /// SLSA v1 `buildDefinition.buildType` a provenance bundle must name.
    pub build_type: String,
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

pub(crate) fn repository_matches(
    repository_uri: &str,
    expected_repository: &str,
    issuer: &str,
) -> bool {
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
pub(crate) fn ref_matches(actual: &str, pin: &str) -> bool {
    if pin.ends_with('/') {
        actual
            .strip_prefix(pin)
            .is_some_and(|rest| !rest.is_empty())
    } else {
        !pin.is_empty() && actual == pin
    }
}

fn canonical_repository_uri(identity: &ReleaseIdentity) -> Result<String, UpdateError> {
    if identity.repository.contains("://") {
        let Some((host, path)) = parse_https_origin_path(&identity.repository) else {
            return Err(UpdateError::UnauthorizedRoot(
                "pinned release identity has invalid repository URL".into(),
            ));
        };
        return Ok(format!("https://{host}/{path}"));
    }
    let Some(host) = expected_repository_host(&identity.issuer) else {
        return Err(UpdateError::UnauthorizedRoot(
            "pinned release identity has invalid issuer URL".into(),
        ));
    };
    let path = identity.repository.trim_matches('/');
    if path.is_empty() {
        return Err(UpdateError::UnauthorizedRoot(
            "pinned release identity has empty repository".into(),
        ));
    }
    Ok(format!("https://{host}/{path}"))
}

fn has_safe_workflow_chars(path: &str) -> bool {
    !path.is_empty()
        && !path.contains("..")
        && !path.contains('@')
        && !path.contains('?')
        && !path.contains('#')
        && !path.chars().any(char::is_whitespace)
}

pub(crate) fn validated_workflow_path(workflow_path: &str) -> Result<&str, UpdateError> {
    let trimmed = workflow_path.trim_start_matches('/');
    if !has_safe_workflow_chars(trimmed) {
        return Err(UpdateError::UnauthorizedRoot(
            "pinned release identity has malformed workflow_path".into(),
        ));
    }
    Ok(trimmed)
}

fn exact_expected_signer_uri(identity: &ReleaseIdentity) -> Result<Option<String>, UpdateError> {
    let workflow_path = validated_workflow_path(&identity.workflow_path)?;
    if identity.source_ref.is_empty() {
        return Err(UpdateError::UnauthorizedRoot(
            "pinned release identity has malformed workflow_path or source_ref".into(),
        ));
    }
    if identity.source_ref.ends_with('/') {
        return Ok(None);
    }
    let repo_uri = canonical_repository_uri(identity)?;
    Ok(Some(format!(
        "{repo_uri}/{workflow_path}@{}",
        identity.source_ref
    )))
}

fn verify_ci_identity_claims(
    san_uri: Option<&str>,
    build_signer_uri: Option<&str>,
    build_config_uri: Option<&str>,
    repository_uri: Option<&str>,
    source_ref: Option<&str>,
    identity: &ReleaseIdentity,
) -> Result<(), AirgapCliError> {
    let workflow_path = validated_workflow_path(&identity.workflow_path)?;
    let repository_uri = repository_uri.unwrap_or_default();
    let source_ref = source_ref.unwrap_or_default();
    let repo_ok = repository_matches(repository_uri, &identity.repository, &identity.issuer);
    let ref_ok = ref_matches(source_ref, &identity.source_ref);

    let repo_base = repository_uri.trim_end_matches('/');
    let expected_signer_uri = format!("{repo_base}/{workflow_path}@{source_ref}");
    let san_ok = san_uri == Some(expected_signer_uri.as_str());
    let signer_ok = build_signer_uri == Some(expected_signer_uri.as_str());

    let repo_prefix = format!("{repo_base}/");
    let ref_suffix = format!("@{source_ref}");
    let config_ok = build_config_uri.is_some_and(|cfg| {
        cfg == expected_signer_uri
            || cfg
                .strip_prefix(&repo_prefix)
                .and_then(|rest| rest.strip_suffix(&ref_suffix))
                .is_some_and(|caller| !caller.starts_with('/') && has_safe_workflow_chars(caller))
    });

    if !(repo_ok && ref_ok && san_ok && signer_ok && config_ok) {
        let actual = build_signer_uri
            .or(san_uri)
            .or(build_config_uri)
            .unwrap_or_default();
        return Err(SigstoreRefusal::SignerIdentity.refuse(format_args!(
            "signing identity `{actual}` at `{source_ref}` is not the pinned release workflow"
        )));
    }
    Ok(())
}

pub fn verify_sigstore_bundle(
    artefact: Artifact<'_>,
    bundle_json: &str,
    trusted_root_json: &str,
    identity: &ReleaseIdentity,
) -> Result<SigstoreEvidence, AirgapCliError> {
    let trusted_root = TrustedRoot::from_json(trusted_root_json)
        .map_err(|e| SigstoreRefusal::TrustedRoot.refuse(e))?;
    if trusted_root.certificate_authorities.is_empty() {
        return Err(SigstoreRefusal::TrustedRoot
            .refuse("the trusted root names no Fulcio certificate authority"));
    }
    let bundle = Bundle::from_json(bundle_json).map_err(|e| SigstoreRefusal::Bundle.refuse(e))?;
    let verifier =
        Verifier::new(&trusted_root).map_err(|e| SigstoreRefusal::TrustedRoot.refuse(e))?;
    let policy = match exact_expected_signer_uri(identity)? {
        Some(expected_uri) => {
            VerificationPolicy::new(IdentityMatcher::Uri(expected_uri), identity.issuer.as_str())
        }
        None => VerificationPolicy::any_identity().require_issuer(identity.issuer.as_str()),
    };
    let result = verifier
        .verify(artefact, &bundle, &policy)
        .map_err(|e| refusal_for(&e))?;

    if !(result.certificate_verified() && result.sct_verified()) {
        return Err(SigstoreRefusal::CertificateChain
            .refuse("verification skipped the certificate chain or its SCT"));
    }
    if !result.tlog_verified() {
        return Err(
            SigstoreRefusal::TransparencyLog.refuse("verification skipped the transparency log")
        );
    }
    let certificate = result.certificate().ok_or_else(|| {
        SigstoreRefusal::CertificateChain.refuse("the result carries no signing certificate")
    })?;
    let san_uri = result.identity().and_then(|san| {
        IdentityMatcher::Uri(san.as_str().to_owned())
            .matches(san)
            .then_some(san.as_str())
    });
    let claims = &certificate.ci_claims;
    let source_ref = claims.source_repository_ref.clone().unwrap_or_default();
    verify_ci_identity_claims(
        san_uri,
        claims.build_signer_uri.as_deref(),
        claims.build_config_uri.as_deref(),
        claims.source_repository_uri.as_deref(),
        claims.source_repository_ref.as_deref(),
        identity,
    )?;
    check_signed_statement(&bundle, identity)?;
    let signed_at = result
        .verified_timestamps()
        .first()
        .copied()
        .or_else(|| result.integrated_time())
        .ok_or_else(|| SigstoreRefusal::Timestamp.refuse("the result has no verified timestamp"))?;
    let signed_at = Timestamp::from_second(signed_at.as_second())
        .map_err(|e| SigstoreRefusal::Timestamp.refuse(e))?;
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

    #[test]
    fn ci_identity_claims_bind_signer_san_and_reusable_caller() {
        let identity = ReleaseIdentity {
            issuer: "https://token.actions.githubusercontent.com".into(),
            repository: "416rehman/Guardrails".into(),
            workflow_path: ".github/workflows/release.yml".into(),
            source_ref: "refs/heads/main".into(),
            builder_id: String::new(),
            build_type: String::new(),
        };
        let signer =
            "https://github.com/416rehman/Guardrails/.github/workflows/release.yml@refs/heads/main";
        let caller = "https://github.com/416rehman/Guardrails/.github/workflows/release-please.yml@refs/heads/main";
        let repo = "https://github.com/416rehman/Guardrails";

        assert_eq!(
            exact_expected_signer_uri(&identity).unwrap().as_deref(),
            Some(signer)
        );
        verify_ci_identity_claims(
            Some(signer),
            Some(signer),
            Some(signer),
            Some(repo),
            Some("refs/heads/main"),
            &identity,
        )
        .expect("direct workflow run accepted");

        verify_ci_identity_claims(
            Some(signer),
            Some(signer),
            Some(caller),
            Some(repo),
            Some("refs/heads/main"),
            &identity,
        )
        .expect("reusable workflow_call from same repo and ref accepted");

        for (case, san, sig, cfg) in [
            ("forged signer", signer, caller, signer),
            ("mismatched san", caller, signer, signer),
            (
                "cross-repo caller",
                signer,
                signer,
                "https://github.com/other/Guardrails/.github/workflows/release-please.yml@refs/heads/main",
            ),
            (
                "cross-ref caller",
                signer,
                signer,
                "https://github.com/416rehman/Guardrails/.github/workflows/release-please.yml@refs/heads/feature",
            ),
            (
                "traversal in caller",
                signer,
                signer,
                "https://github.com/416rehman/Guardrails/.github/workflows/../evil.yml@refs/heads/main",
            ),
            (
                "query in caller",
                signer,
                signer,
                "https://github.com/416rehman/Guardrails/.github/workflows/release-please.yml?x=1@refs/heads/main",
            ),
            (
                "fragment in caller",
                signer,
                signer,
                "https://github.com/416rehman/Guardrails/.github/workflows/release-please.yml#frag@refs/heads/main",
            ),
        ] {
            assert!(
                verify_ci_identity_claims(
                    Some(san),
                    Some(sig),
                    Some(cfg),
                    Some(repo),
                    Some("refs/heads/main"),
                    &identity,
                )
                .is_err(),
                "{case} must fail"
            );
        }

        assert!(
            verify_ci_identity_claims(
                None,
                Some(signer),
                Some(signer),
                Some(repo),
                Some("refs/heads/main"),
                &identity,
            )
            .is_err()
        );
    }
}
