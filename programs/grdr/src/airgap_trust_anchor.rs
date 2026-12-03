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

pub fn resolve_and_persist_trust_anchor(
    override_root: Option<&Path>,
    state_dir: Option<&Path>,
    expected_fingerprint: Option<&str>,
    parsed: &ParsedTarBundle,
    now: Timestamp,
    persist_if_initialized: bool,
) -> Result<SignedMetadata<RootMetadata>, AirgapCliError> {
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
    let selected = if let Some(ref pp) = pinned_path
        && pinned_exists
    {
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
        verify_root_self(&initial, now)?;
        check_root_fingerprint(&initial.signed, expected_fp)?;
        let active = match parsed.embedded_root.as_ref() {
            Some(emb) => reconcile_root(initial, emb.clone(), now)?.0,
            None => initial,
        };
        should_persist = state_dir.is_some();
        active
    };

    if persist_if_initialized
        && should_persist
        && let Some(dir) = state_dir
        && let Some(ref pp) = pinned_path
    {
        ensure_safe_dir_all(dir, true).map_err(|e| io_err(dir, &e.to_string()))?;
        reject_symlinks_on_existing_prefixes(pp).map_err(|e| io_err(pp, &e.to_string()))?;
        let raw = serde_json::to_vec_pretty(&selected)
            .map_err(|e| UpdateError::MalformedMetadata(e.to_string()))?;
        atomic_write_bytes(pp, &raw, true).map_err(|e| io_err(pp, &e.to_string()))?;
    }

    Ok(selected)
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
    let mut trust = UpdateTrust::new(existing.clone(), now)?;
    if candidate.signed.version > existing.signed.version {
        trust.rotate_root(TufRootKind::Project, candidate.clone(), now)?;
        return Ok((candidate, true));
    }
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
