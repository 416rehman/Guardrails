// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap project trust anchor resolution, rotation, and fingerprint pinning.

use std::path::Path;

use grdr_crypto::constant_time_eq;
use grdr_update::{
    RootMetadata, SignedMetadata, TufRootKind, UpdateError, UpdateTrust, verify_root_self,
};
use jiff::Timestamp;

use crate::airgap::AirgapCliError;
use crate::airgap_bundle::root_fingerprint;
use crate::airgap_verify::{ParsedTarBundle, read_root_metadata_file};
use crate::enrol_state::load_enrolment_root_pins;
use crate::fs_safe::{
    atomic_write_bytes, ensure_safe_dir_all, path_exists_nofollow,
    reject_symlinks_on_existing_prefixes,
};

const PINNED_ROOT_FILE: &str = "project-root.json";

#[derive(Debug, Clone)]
pub struct ResolvedTrustAnchor {
    pub root: SignedMetadata<RootMetadata>,
    pub should_persist: bool,
}

pub fn resolve_trust_anchor(
    override_root: Option<&Path>,
    state_dir: Option<&Path>,
    expected_fingerprint: Option<&str>,
    parsed: &ParsedTarBundle,
    now: Timestamp,
) -> Result<ResolvedTrustAnchor, AirgapCliError> {
    let pinned_path = state_dir.map(|d| d.join(PINNED_ROOT_FILE));
    let enrolled_pin = match state_dir {
        Some(dir) => {
            load_enrolment_root_pins(dir)
                .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?
                .project_root_fingerprint
        }
        None => None,
    };
    let mut should_persist = false;

    let pinned_exists = match pinned_path.as_ref() {
        Some(pp) => path_exists_nofollow(pp).map_err(|e| io_err(pp, &e.to_string()))?,
        None => false,
    };
    let selected = if let Some(ref _pp) = pinned_path
        && pinned_exists
    {
        let pp = _pp;
        let existing = read_root_metadata_file(pp)?;
        let (mut active, rotated) = match override_root {
            Some(root_path) => {
                let supplied = read_root_metadata_file(root_path)?;
                reconcile_root(existing, supplied, now)?
            }
            None => (existing, false),
        };
        should_persist |= rotated;
        if let Some(ref emb) = parsed.embedded_root {
            let (next, emb_rotated) = reconcile_root(active, emb.clone(), now)?;
            active = next;
            should_persist |= emb_rotated;
        }
        verify_root_self(&active, now)?;
        if let Some(expected_fp) = expected_fingerprint {
            check_root_fingerprint(&active.signed, expected_fp)?;
        }
        active
    } else {
        let Some(root_path) = override_root else {
            return Err(UpdateError::UnauthorizedRoot(
                "no pinned trust root: pass --root <ceremony 1.root.json> with --expected-fingerprint, or verify against an initialized --state-dir"
                    .into(),
            )
            .into());
        };
        if let (Some(cli_fp), Some(enrol_fp)) = (expected_fingerprint, enrolled_pin.as_deref())
            && !constant_time_eq(cli_fp.as_bytes(), enrol_fp.as_bytes())
        {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "--expected-fingerprint `{cli_fp}` conflicts with enrolment project root pin `{enrol_fp}`"
            ))
            .into());
        }
        let Some(expected_fp) = enrolled_pin.as_deref().or(expected_fingerprint) else {
            return Err(UpdateError::UnauthorizedRoot(
                "bootstrapping from --root requires --expected-fingerprint confirmed from the ceremony transcript or enrolment file"
                    .into(),
            )
            .into());
        };
        let initial = read_root_metadata_file(root_path)?;
        if initial.signed.root_kind != TufRootKind::Project {
            return Err(UpdateError::UnauthorizedRoot(
                "trust anchor must be a project root".into(),
            )
            .into());
        }
        check_root_fingerprint(&initial.signed, expected_fp)?;
        let active = match parsed.embedded_root.as_ref() {
            Some(emb) if emb.signed.version > initial.signed.version => {
                reconcile_root(initial, emb.clone(), now)?.0
            }
            _ => {
                verify_root_self(&initial, now)?;
                match parsed.embedded_root.as_ref() {
                    Some(emb) => reconcile_root(initial, emb.clone(), now)?.0,
                    None => initial,
                }
            }
        };
        should_persist = state_dir.is_some();
        active
    };

    Ok(ResolvedTrustAnchor {
        root: selected,
        should_persist,
    })
}

pub fn persist_trust_anchor(
    state_dir: &Path,
    anchor: &ResolvedTrustAnchor,
) -> Result<(), AirgapCliError> {
    if !anchor.should_persist {
        return Ok(());
    }
    let pp = state_dir.join(PINNED_ROOT_FILE);
    ensure_safe_dir_all(state_dir, true).map_err(|e| io_err(state_dir, &e.to_string()))?;
    reject_symlinks_on_existing_prefixes(&pp).map_err(|e| io_err(&pp, &e.to_string()))?;
    let raw = serde_json::to_vec_pretty(&anchor.root)
        .map_err(|e| UpdateError::MalformedMetadata(e.to_string()))?;
    atomic_write_bytes(&pp, &raw, true).map_err(|e| io_err(&pp, &e.to_string()))?;
    Ok(())
}

fn reconcile_root(
    existing: SignedMetadata<RootMetadata>,
    candidate: SignedMetadata<RootMetadata>,
    now: Timestamp,
) -> Result<(SignedMetadata<RootMetadata>, bool), AirgapCliError> {
    if candidate.signed.root_kind != TufRootKind::Project {
        return Err(
            UpdateError::UnauthorizedRoot("candidate root must be a project root".into()).into(),
        );
    }
    if candidate.signed.version > existing.signed.version {
        if candidate.signed.expires <= now {
            return Err(UpdateError::MetadataExpired {
                role: "project::root".into(),
                expired_at: candidate.signed.expires.to_string(),
            }
            .into());
        }
        if existing.signed.expires <= now {
            let _ = UpdateTrust::recover_expired_project_root(
                existing,
                std::slice::from_ref(&candidate),
                now,
            )?;
        } else {
            let mut trust = UpdateTrust::new(existing, now)?;
            trust.rotate_root(TufRootKind::Project, candidate.clone(), now)?;
        }
        return Ok((candidate, true));
    }
    let _ = UpdateTrust::new(existing.clone(), now)?;
    if candidate.signed.version < existing.signed.version {
        return Err(UpdateError::RollbackDetected {
            role: "project::root".into(),
            found: candidate.signed.version,
            trusted: existing.signed.version,
        }
        .into());
    }
    let existing_fp = root_fingerprint(&existing.signed)?;
    let candidate_fp = root_fingerprint(&candidate.signed)?;
    if !constant_time_eq(existing_fp.as_bytes(), candidate_fp.as_bytes()) {
        return Err(UpdateError::UnauthorizedRoot(
            "candidate project root conflicts with pinned root at same version".into(),
        )
        .into());
    }
    Ok((existing, false))
}

fn check_root_fingerprint(root: &RootMetadata, expected_fp: &str) -> Result<(), AirgapCliError> {
    let actual_fp = root_fingerprint(root)?;
    if !constant_time_eq(actual_fp.as_bytes(), expected_fp.as_bytes()) {
        return Err(UpdateError::UnauthorizedRoot(format!(
            "project root fingerprint `{actual_fp}` != expected `{expected_fp}`"
        ))
        .into());
    }
    Ok(())
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
    }
}
