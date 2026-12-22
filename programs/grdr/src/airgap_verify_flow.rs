// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Offline verification flow for one air-gap bundle: trust anchor, DSSE and TUF checks, terms
//! acceptance, rollback watermarks and extraction.

use std::path::{Path, PathBuf};

use grdr_model::TrustedKeyInfo;
use grdr_update::{
    AirgapBundlePayload, AirgapStateJournal, AirgapVerificationOutcome, BundleApprovalState,
    RolloutHaltEntry, UpdateError, UpdateTrust, verify_airgap_bundle,
};

use crate::airgap::airgap_org_policy::{
    EmbeddedOrgPolicy, build_embedded_org_policy, verify_embedded_org_policy,
};
use crate::airgap::airgap_state::{
    ResolvedTrustAnchor, checked_now, commit_airgap_state, load_airgap_journal,
    read_installed_channel_manifest_sha, read_installed_channel_version, resolve_trust_anchor,
    validate_incoming_security_floor,
};
use crate::airgap::{AirgapCliError, AirgapRootReport};
use crate::airgap_bundle::{PATH_MANIFEST_JSON, root_fingerprint};
use crate::airgap_verify::{
    embedded_tuf_chain, extract_verified_artifacts, load_parsed_tar_bundle, load_yanks_for_verify,
    read_root_metadata_file, verify_extended_bundle_rules, verify_required_bundle_envelope,
    yanks_to_halts,
};
use crate::fs_safe::acquire_state_dir_lock;

#[derive(Debug, Clone, Copy)]
pub struct AirgapVerifyRequest<'a> {
    pub bundle_path: &'a Path,
    pub operator_id: &'a str,
    pub override_root: Option<&'a Path>,
    pub expected_fingerprint: Option<&'a str>,
    pub state_dir: Option<&'a Path>,
    pub installed_base_sha256: Option<&'a str>,
    pub accept_terms_digest: Option<&'a str>,
    pub external_halts: &'a [RolloutHaltEntry],
    pub yanks_file: Option<&'a Path>,
    pub extract_dir: Option<&'a Path>,
    /// Organisation keys the policy repository a bundle carries must be signed by.
    pub org_trust_keys: &'a [TrustedKeyInfo],
}

#[derive(Debug)]
pub struct PendingAirgapState {
    state_dir: PathBuf,
    anchor: ResolvedTrustAnchor,
    base_journal: AirgapStateJournal,
    journal: AirgapStateJournal,
    bundle_id: String,
    security_floor: Option<String>,
    manifest_sha256: String,
}

impl<'a> AirgapVerifyRequest<'a> {
    pub const fn new(bundle_path: &'a Path, operator_id: &'a str) -> Self {
        Self {
            bundle_path,
            operator_id,
            override_root: None,
            expected_fingerprint: None,
            state_dir: None,
            installed_base_sha256: None,
            accept_terms_digest: None,
            external_halts: &[],
            yanks_file: None,
            extract_dir: None,
            org_trust_keys: &[],
        }
    }
}

impl PendingAirgapState {
    /// Writes the verified journal under the state lock, but only when the journal on disk is
    /// still the one verification started from. A concurrent import that advanced it keeps its
    /// watermarks: this commit refuses instead of overwriting them with a stale copy.
    pub fn commit(self) -> Result<(), AirgapCliError> {
        let _state_lock =
            acquire_state_dir_lock(&self.state_dir).map_err(|e| AirgapCliError::Io {
                path: self.state_dir.display().to_string(),
                detail: e.to_string(),
                denied: crate::fs_safe::IoCause::is_permission_denied(&e),
            })?;
        if load_airgap_journal(&self.state_dir)? != self.base_journal {
            return Err(AirgapCliError::InvalidInput(
                "air-gap rollback state changed while the package was installing; the existing watermarks were kept, re-run the import to record this bundle"
                    .to_owned(),
            ));
        }
        self.write_committed()
    }

    fn write_committed(mut self) -> Result<(), AirgapCliError> {
        commit_airgap_state(
            &self.state_dir,
            &self.anchor,
            &mut self.journal,
            &self.bundle_id,
            self.security_floor.as_deref(),
            &self.manifest_sha256,
        )
    }
}

pub fn inspect_bundle_root(
    bundle_path: &Path,
    override_root: Option<&Path>,
) -> Result<AirgapRootReport, AirgapCliError> {
    let parsed = load_parsed_tar_bundle(bundle_path)?;
    let root = match override_root {
        Some(p) => read_root_metadata_file(p)?,
        None => parsed.embedded_root.ok_or_else(|| {
            UpdateError::MalformedMetadata("missing meta/project-root.json".into())
        })?,
    };
    Ok(AirgapRootReport {
        verified: false,
        root_fingerprint: root_fingerprint(&root.signed)?,
        root_version: root.signed.version,
        root_expires: root.signed.expires,
        manifest_sha256: parsed.manifest_sha256,
        key_ids: root.signed.keys.keys().cloned().collect(),
    })
}

struct VerifiedAirgapTar {
    outcome: AirgapVerificationOutcome,
    manifest_sha256: String,
    pending: Option<PendingAirgapState>,
    embedded_policy: Option<EmbeddedOrgPolicy>,
}

pub fn verify_airgap_tar(
    req: &AirgapVerifyRequest<'_>,
) -> Result<(AirgapVerificationOutcome, String), AirgapCliError> {
    let verified = verify_airgap_tar_core(req, true)?;
    Ok((verified.outcome, verified.manifest_sha256))
}

pub fn verify_airgap_tar_with_policy(
    req: &AirgapVerifyRequest<'_>,
) -> Result<(AirgapVerificationOutcome, String, Option<EmbeddedOrgPolicy>), AirgapCliError> {
    let verified = verify_airgap_tar_core(req, true)?;
    Ok((
        verified.outcome,
        verified.manifest_sha256,
        verified.embedded_policy,
    ))
}

pub fn verify_airgap_tar_deferred(
    req: &AirgapVerifyRequest<'_>,
) -> Result<
    (
        AirgapVerificationOutcome,
        String,
        Option<PendingAirgapState>,
    ),
    AirgapCliError,
> {
    let verified = verify_airgap_tar_core(req, false)?;
    Ok((verified.outcome, verified.manifest_sha256, verified.pending))
}

fn verify_airgap_tar_core(
    req: &AirgapVerifyRequest<'_>,
    commit_now: bool,
) -> Result<VerifiedAirgapTar, AirgapCliError> {
    let _state_lock = if commit_now {
        req.state_dir
            .map(|dir| {
                acquire_state_dir_lock(dir).map_err(|e| AirgapCliError::Io {
                    path: dir.display().to_string(),
                    detail: e.to_string(),
                    denied: crate::fs_safe::IoCause::is_permission_denied(&e),
                })
            })
            .transpose()?
    } else {
        None
    };
    let parsed = load_parsed_tar_bundle(req.bundle_path)?;
    let now = checked_now(req.state_dir)?;
    let resolved_anchor = resolve_trust_anchor(
        req.override_root,
        req.state_dir,
        req.expected_fingerprint,
        &parsed,
        now,
    )?;
    let trusted_root = &resolved_anchor.root;
    let actual_root_fp = root_fingerprint(&trusted_root.signed)?;
    let mut trust = UpdateTrust::new(trusted_root.clone(), now)?;
    let approval = match req.accept_terms_digest {
        None => BundleApprovalState::AwaitingTermsAcceptance,
        Some(accepted) if accepted != parsed.manifest_sha256 => {
            return Err(AirgapCliError::InvalidInput(format!(
                "GRDR-UPD-0010: --accept-terms digest `{accepted}` != bundle manifest `{}`",
                parsed.manifest_sha256
            )));
        }
        Some(_) => BundleApprovalState::TermsAccepted {
            operator_id: req.operator_id.to_owned(),
            accepted_at: now,
        },
    };

    let dsse_payload = parsed.envelope.decode_payload()?;
    if dsse_payload != parsed.manifest_bytes {
        return Err(UpdateError::ArtifactIntegrity {
            target: PATH_MANIFEST_JSON.into(),
            detail: "meta/airgap-manifest.json diverges from DSSE payload".into(),
        }
        .into());
    }

    let external_yanks = load_yanks_for_verify(req.state_dir, req.yanks_file)?;
    let mut combined_halts = req.external_halts.to_vec();
    combined_halts.extend(yanks_to_halts(&external_yanks));
    let base_journal = match req.state_dir {
        Some(dir) => load_airgap_journal(dir)?,
        None => AirgapStateJournal::default(),
    };
    let mut journal = base_journal.clone();
    let tuf_chain = embedded_tuf_chain(&parsed)?;
    let outcome = verify_airgap_bundle(
        &mut trust,
        &tuf_chain,
        &AirgapBundlePayload {
            envelope: &parsed.envelope,
            artifacts: &parsed.artifacts,
        },
        &approval,
        &combined_halts,
        &mut journal,
        now,
    )?;
    verify_required_bundle_envelope(&parsed, &outcome, &actual_root_fp)?;

    let installed_base = match req.installed_base_sha256 {
        Some(v) => Some(v.to_owned()),
        None => req
            .state_dir
            .map(|dir| read_installed_channel_manifest_sha(dir, &outcome.bundle_id))
            .transpose()?
            .flatten(),
    };
    let installed_channel_ver = req
        .state_dir
        .map(|dir| read_installed_channel_version(dir, &outcome.bundle_id))
        .transpose()?
        .flatten();
    let extended = verify_extended_bundle_rules(
        &parsed,
        &outcome,
        installed_base.as_deref(),
        installed_channel_ver.as_deref(),
        &external_yanks,
    )?;
    let security_floor = extended.as_ref().and_then(|e| e.security_floor.as_deref());
    validate_incoming_security_floor(&outcome.bundle_id, &outcome.bundle_version, security_floor)?;
    let embedded_policy = verify_embedded_org_policy(&parsed.artifacts, req.org_trust_keys)?
        .map(|verified| build_embedded_org_policy(&parsed.artifacts, verified))
        .transpose()?;
    if let Some(dest) = req.extract_dir {
        extract_verified_artifacts(dest, &parsed.artifacts)?;
    }
    let pending = if let Some(dir) = req.state_dir {
        let state = PendingAirgapState {
            state_dir: dir.to_path_buf(),
            anchor: resolved_anchor,
            base_journal,
            journal,
            bundle_id: outcome.bundle_id.clone(),
            security_floor: security_floor.map(str::to_owned),
            manifest_sha256: parsed.manifest_sha256.clone(),
        };
        if commit_now {
            state.write_committed()?;
            None
        } else {
            Some(state)
        }
    } else {
        None
    };
    Ok(VerifiedAirgapTar {
        outcome,
        manifest_sha256: parsed.manifest_sha256,
        pending,
        embedded_policy,
    })
}

#[cfg(test)]
#[path = "airgap_verify_flow_tests.rs"]
pub(crate) mod tests;
