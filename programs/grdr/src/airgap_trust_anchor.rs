// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap project trust anchor resolution, rotation, and fingerprint pinning.

use std::path::Path;

use grdr_crypto::constant_time_eq;
use grdr_update::{
    RootMetadata, SignedMetadata, TufRootKind, UpdateError, UpdateTrust, verify_root_self,
};
use jiff::Timestamp;

use super::load_airgap_journal;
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
    /// Fingerprint of the root this site first anchored to, before any rotation.
    pub anchor_fingerprint: String,
    pub should_persist: bool,
}

/// The project root fingerprint a first import must match: the enrolment pin when the site is
/// enrolled, otherwise the one confirmed on the command line. A conflicting CLI value is refused.
pub fn resolve_expected_root_fingerprint(
    state_dir: Option<&Path>,
    cli_fingerprint: Option<&str>,
) -> Result<Option<String>, AirgapCliError> {
    pick_expected_fingerprint(cli_fingerprint, enrolment_pin(state_dir)?)
}

pub fn resolve_trust_anchor(
    override_root: Option<&Path>,
    state_dir: Option<&Path>,
    expected_fingerprint: Option<&str>,
    parsed: &ParsedTarBundle,
    now: Timestamp,
) -> Result<ResolvedTrustAnchor, AirgapCliError> {
    let enrolled = enrolment_pin(state_dir)?;
    let recorded_anchor = match state_dir {
        Some(dir) => load_airgap_journal(dir)?.anchor_root_fingerprint,
        None => None,
    };
    let pinned_path = match state_dir {
        Some(dir) => {
            let pp = dir.join(PINNED_ROOT_FILE);
            path_exists_nofollow(&pp)
                .map_err(|e| io_err(&pp, &e.to_string()))?
                .then_some(pp)
        }
        None => None,
    };

    if let Some(pp) = pinned_path {
        let Some(anchor_fingerprint) = recorded_anchor else {
            return Err(UpdateError::UnauthorizedRoot(format!(
                "`{}` has no anchor fingerprint recorded in the state journal",
                pp.display()
            ))
            .into());
        };
        if let Some(pin) = enrolled.as_deref()
            && !constant_time_eq(pin.as_bytes(), anchor_fingerprint.as_bytes())
        {
            return Err(anchor_conflict(&anchor_fingerprint, pin));
        }
        let existing = read_root_metadata_file(&pp)?;
        let (mut active, mut rotated) = match override_root {
            Some(root_path) => reconcile_root(existing, read_root_metadata_file(root_path)?, now)?,
            None => (existing, false),
        };
        // A newer root carried by the bundle moves the pin only when the pinned root's
        // threshold signed it, exactly as for a root passed with --root.
        if let Some(ref emb) = parsed.embedded_root {
            let (next, emb_rotated) = reconcile_root(active, emb.clone(), now)?;
            active = next;
            rotated |= emb_rotated;
        }
        verify_root_self(&active, now)?;
        if let Some(expected_fp) = expected_fingerprint {
            check_root_fingerprint(&active.signed, expected_fp)?;
        }
        return Ok(ResolvedTrustAnchor {
            root: active,
            anchor_fingerprint,
            should_persist: rotated,
        });
    }

    let Some(root_path) = override_root else {
        return Err(UpdateError::UnauthorizedRoot(
            "no pinned trust root: pass --root <ceremony 1.root.json> with --expected-fingerprint, or verify against an initialized --state-dir"
                .into(),
        )
        .into());
    };
    let Some(expected_fp) = pick_expected_fingerprint(expected_fingerprint, enrolled)? else {
        return Err(UpdateError::UnauthorizedRoot(
            "bootstrapping from --root requires --expected-fingerprint confirmed from the ceremony transcript or enrolment file"
                .into(),
        )
        .into());
    };
    if let Some(recorded) = recorded_anchor.as_deref()
        && !constant_time_eq(recorded.as_bytes(), expected_fp.as_bytes())
    {
        return Err(anchor_conflict(recorded, &expected_fp));
    }
    let initial = read_root_metadata_file(root_path)?;
    if initial.signed.root_kind != TufRootKind::Project {
        return Err(
            UpdateError::UnauthorizedRoot("trust anchor must be a project root".into()).into(),
        );
    }
    check_root_fingerprint(&initial.signed, &expected_fp)?;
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
    Ok(ResolvedTrustAnchor {
        root: active,
        anchor_fingerprint: expected_fp,
        should_persist: state_dir.is_some(),
    })
}

/// Writes the pinned root, or restores it when a crash removed it after the journal commit.
/// Callers commit the state journal, which records the anchor fingerprint, first.
pub fn persist_trust_anchor(
    state_dir: &Path,
    anchor: &ResolvedTrustAnchor,
) -> Result<(), AirgapCliError> {
    let pp = state_dir.join(PINNED_ROOT_FILE);
    let pinned = path_exists_nofollow(&pp).map_err(|e| io_err(&pp, &e.to_string()))?;
    if pinned && !anchor.should_persist {
        return Ok(());
    }
    ensure_safe_dir_all(state_dir, true).map_err(|e| io_err(state_dir, &e.to_string()))?;
    reject_symlinks_on_existing_prefixes(&pp).map_err(|e| io_err(&pp, &e.to_string()))?;
    let raw = serde_json::to_vec_pretty(&anchor.root)
        .map_err(|e| UpdateError::MalformedMetadata(e.to_string()))?;
    atomic_write_bytes(&pp, &raw, true).map_err(|e| io_err(&pp, &e.to_string()))?;
    Ok(())
}

fn enrolment_pin(state_dir: Option<&Path>) -> Result<Option<String>, AirgapCliError> {
    let Some(dir) = state_dir else {
        return Ok(None);
    };
    Ok(load_enrolment_root_pins(dir)
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?
        .project_root_fingerprint)
}

fn pick_expected_fingerprint(
    cli: Option<&str>,
    enrolled: Option<String>,
) -> Result<Option<String>, AirgapCliError> {
    match (cli, enrolled) {
        (Some(cli), Some(enrol)) if !constant_time_eq(cli.as_bytes(), enrol.as_bytes()) => {
            Err(UpdateError::UnauthorizedRoot(format!(
                "--expected-fingerprint `{cli}` conflicts with enrolment project root pin `{enrol}`"
            ))
            .into())
        }
        (_, Some(enrol)) => Ok(Some(enrol)),
        (cli, None) => Ok(cli.map(str::to_owned)),
    }
}

fn anchor_conflict(anchored: &str, wanted: &str) -> AirgapCliError {
    UpdateError::UnauthorizedRoot(format!(
        "this state directory is anchored to project root `{anchored}`, not `{wanted}`; a site never re-anchors to another root"
    ))
    .into()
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
        denied: false,
    }
}
