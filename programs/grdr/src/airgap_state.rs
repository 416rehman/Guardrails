// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap trust anchor persistence and Ed25519-signed state journal watermarks.

use std::path::Path;

use grdr_crypto::{SigningKeypair, load_or_create_keypair};
use grdr_update::{AirgapStateJournal, SignedAirgapStateJournal, UpdateError};
use jiff::Timestamp;

use crate::airgap::AirgapCliError;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{
    atomic_write_bytes, ensure_safe_dir_all, path_exists_nofollow, read_bounded_regular,
};

#[path = "airgap_semver.rs"]
mod semver;
#[path = "airgap_trust_anchor.rs"]
mod trust_anchor;

pub use semver::parse_bundle_semver;
pub use trust_anchor::{
    ResolvedTrustAnchor, resolve_expected_root_fingerprint, resolve_trust_anchor,
};

const WATERMARKS_FILE: &str = "airgap-watermarks.json";
const JOURNAL_KEY_FILE: &str = "airgap-journal.key";
const INSTALLED_MANIFEST_FILE: &str = "installed-manifest.sha256";

pub fn validate_safe_path_segment(raw: &str, label: &str) -> Result<(), AirgapCliError> {
    if raw.is_empty()
        || raw.len() > 64
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
    {
        return Err(AirgapCliError::InvalidInput(format!(
            "unsafe `{label}` value `{raw}`"
        )));
    }
    Ok(())
}

pub fn load_airgap_journal(state_dir: &Path) -> Result<AirgapStateJournal, AirgapCliError> {
    Ok(load_verified_journal(state_dir)?.unwrap_or_default())
}

pub fn validate_incoming_security_floor(
    bundle_id: &str,
    bundle_version: &str,
    incoming_floor: Option<&str>,
) -> Result<(), AirgapCliError> {
    validate_safe_path_segment(bundle_id, "bundle_id")?;
    validate_safe_path_segment(bundle_version, "bundle_version")?;
    let candidate_ver = parse_bundle_semver(bundle_version)?;
    if let Some(floor_str) = incoming_floor {
        let floor_ver = parse_bundle_semver(floor_str)?;
        if candidate_ver < floor_ver {
            return Err(UpdateError::SecurityFloorViolation {
                found: candidate_ver.encode_u64(),
                floor: floor_ver.encode_u64(),
            }
            .into());
        }
    }
    Ok(())
}

/// Records an accepted import. The journal, which names the anchor root, is written before the
/// pinned root so a crash between the two leaves a state the next import can finish.
pub fn commit_airgap_state(
    state_dir: &Path,
    anchor: &ResolvedTrustAnchor,
    journal: &mut AirgapStateJournal,
    bundle_id: &str,
    security_floor: Option<&str>,
    manifest_sha256: &str,
) -> Result<(), AirgapCliError> {
    ensure_safe_dir_all(state_dir, true).map_err(|e| io_err(state_dir, &e.to_string()))?;
    let key_path = state_dir.join(JOURNAL_KEY_FILE);
    let signer =
        load_or_create_keypair(&key_path).map_err(|e| io_err(&key_path, &e.to_string()))?;

    let existing_floor = journal
        .bundle_epochs
        .get(bundle_id)
        .and_then(|e| e.security_floor.as_deref());
    let next_floor = max_floor(existing_floor, security_floor)?;
    if let Some(epoch) = journal.bundle_epochs.get_mut(bundle_id) {
        epoch.security_floor = next_floor;
    }

    journal.anchor_root_fingerprint = Some(anchor.anchor_fingerprint.clone());
    let signed = journal.seal(&signer)?;
    let encoded = serde_json::to_vec_pretty(&signed)
        .map_err(|e| UpdateError::MalformedMetadata(e.to_string()))?;
    let wm_path = state_dir.join(WATERMARKS_FILE);
    atomic_write_bytes(&wm_path, &encoded, true).map_err(|e| io_err(&wm_path, &e.to_string()))?;
    let inst_path = state_dir.join(INSTALLED_MANIFEST_FILE);
    atomic_write_bytes(&inst_path, manifest_sha256.as_bytes(), true)
        .map_err(|e| io_err(&inst_path, &e.to_string()))?;
    trust_anchor::persist_trust_anchor(state_dir, anchor)
}

fn load_verified_journal(state_dir: &Path) -> Result<Option<AirgapStateJournal>, AirgapCliError> {
    let wm_path = state_dir.join(WATERMARKS_FILE);
    if !path_exists_nofollow(&wm_path).map_err(|e| io_err(&wm_path, &e.to_string()))? {
        for sentinel in [JOURNAL_KEY_FILE, "project-root.json"] {
            let path = state_dir.join(sentinel);
            if path_exists_nofollow(&path).map_err(|e| io_err(&path, &e.to_string()))? {
                return Err(UpdateError::InvalidSignature(format!(
                    "initialized air-gap state_dir has `{sentinel}` without `{WATERMARKS_FILE}`"
                ))
                .into());
            }
        }
        return Ok(None);
    }
    let key_path = state_dir.join(JOURNAL_KEY_FILE);
    if !path_exists_nofollow(&key_path).map_err(|e| io_err(&key_path, &e.to_string()))? {
        return Err(UpdateError::InvalidSignature(
            "airgap-watermarks.json present without state journal signing key".into(),
        )
        .into());
    }
    let signer: SigningKeypair =
        load_or_create_keypair(&key_path).map_err(|e| io_err(&key_path, &e.to_string()))?;
    let raw = read_bounded_regular(&wm_path, airgap_limits()?.max_state_json_bytes)
        .map_err(|e| io_err(&wm_path, &e.to_string()))?;
    let signed: SignedAirgapStateJournal = serde_json::from_slice(&raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid state journal: {e}")))?;
    let verified =
        AirgapStateJournal::open_verified(&signed, signer.key_id(), &signer.public_key_b64())?;
    Ok(Some(verified))
}

fn max_floor(
    existing: Option<&str>,
    incoming: Option<&str>,
) -> Result<Option<String>, AirgapCliError> {
    match (existing, incoming) {
        (None, None) => Ok(None),
        (Some(a), None) => Ok(Some(a.to_owned())),
        (None, Some(b)) => Ok(Some(b.to_owned())),
        (Some(a), Some(b)) => {
            if parse_bundle_semver(b)? > parse_bundle_semver(a)? {
                Ok(Some(b.to_owned()))
            } else {
                Ok(Some(a.to_owned()))
            }
        }
    }
}

pub fn read_installed_channel_version(
    state_dir: &Path,
    channel: &str,
) -> Result<Option<String>, AirgapCliError> {
    let Some(journal) = load_verified_journal(state_dir)? else {
        return Ok(None);
    };
    Ok(journal
        .bundle_epochs
        .get(channel)
        .map(|c| c.bundle_version.clone()))
}

pub fn read_installed_channel_manifest_sha(
    state_dir: &Path,
    channel: &str,
) -> Result<Option<String>, AirgapCliError> {
    if let Some(journal) = load_verified_journal(state_dir)?
        && let Some(epoch) = journal.bundle_epochs.get(channel)
    {
        return Ok(Some(epoch.manifest_sha256.clone()));
    }
    let path = state_dir.join(INSTALLED_MANIFEST_FILE);
    if !path_exists_nofollow(&path).map_err(|e| io_err(&path, &e.to_string()))? {
        return Ok(None);
    }
    let max = airgap_limits()?.max_installed_manifest_bytes;
    let bytes = read_bounded_regular(&path, max).map_err(|e| io_err(&path, &e.to_string()))?;
    let text = String::from_utf8(bytes).map_err(|_| {
        UpdateError::MalformedMetadata("installed-manifest.sha256 is not UTF-8".into())
    })?;
    Ok(Some(text.trim().to_owned()))
}

pub fn checked_now(state_dir: Option<&Path>) -> Result<Timestamp, AirgapCliError> {
    let now = Timestamp::now();
    let Some(dir) = state_dir else {
        return Ok(now);
    };
    let Some(previous) = load_verified_journal(dir)? else {
        return Ok(now);
    };
    if let Some(latest) = previous.bundle_epochs.values().map(|c| c.created_at).max()
        && now < latest
    {
        return Err(AirgapCliError::InvalidInput(format!(
            "GRDR-AIRGAP-0007: system clock {now} is earlier than the last imported bundle ({latest}); fix the clock before importing"
        )));
    }
    Ok(now)
}

fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
        denied: false,
    }
}
