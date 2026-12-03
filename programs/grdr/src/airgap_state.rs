// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Air-gap trust anchor persistence and per-channel anti-rollback watermarks.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[path = "airgap_semver.rs"]
mod semver;
#[path = "airgap_trust_anchor.rs"]
mod trust_anchor;

use grdr_crypto::constant_time_eq;
use grdr_update::{
    AirgapVerificationOutcome, RootKeyRole, RootMetadata, TufRole, UpdateError, roles_to_reset,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

pub use semver::{BundleSemVer, parse_bundle_semver};
pub use trust_anchor::resolve_and_persist_trust_anchor;

use crate::airgap::AirgapCliError;
use crate::airgap_limits::airgap_limits;
use crate::fs_safe::{
    atomic_write_bytes, ensure_safe_dir_all, path_exists_nofollow, read_bounded_regular,
};

const WATERMARKS_FILE: &str = "airgap-watermarks.json";
const INSTALLED_MANIFEST_FILE: &str = "installed-manifest.sha256";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TufChainVersions {
    pub timestamp: u64,
    pub snapshot: u64,
    pub targets: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapChannelWatermark {
    pub last_bundle_version: String,
    pub last_bundle_created_at: Timestamp,
    pub last_timestamp_version: u64,
    pub last_snapshot_version: u64,
    pub last_targets_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_floor: Option<String>,
    pub last_manifest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirgapStateWatermarks {
    pub last_root_version: u64,
    pub last_root_fingerprint: String,
    #[serde(default)]
    pub last_root_roles: BTreeMap<TufRole, RootKeyRole>,
    #[serde(default)]
    pub last_timestamp_version: u64,
    #[serde(default)]
    pub last_snapshot_version: u64,
    #[serde(default)]
    pub last_targets_version: u64,
    pub channels: BTreeMap<String, AirgapChannelWatermark>,
}

pub struct WatermarkCheck<'a> {
    pub state_dir: &'a Path,
    pub outcome: &'a AirgapVerificationOutcome,
    pub root: &'a RootMetadata,
    pub root_fingerprint: &'a str,
    pub bundle_created_at: Timestamp,
    pub manifest_sha256: &'a str,
    pub tuf_versions: TufChainVersions,
    pub security_floor: Option<&'a str>,
}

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

pub fn check_and_update_watermarks(
    check: &WatermarkCheck<'_>,
    commit: bool,
) -> Result<(), AirgapCliError> {
    let channel = check.outcome.bundle_id.as_str();
    validate_safe_path_segment(channel, "bundle_id")?;
    validate_safe_path_segment(&check.outcome.bundle_version, "bundle_version")?;
    let candidate_ver = parse_bundle_semver(&check.outcome.bundle_version)?;
    let incoming_floor = check.security_floor.map(parse_bundle_semver).transpose()?;
    if let Some(ref floor_ver) = incoming_floor
        && candidate_ver < *floor_ver
    {
        return Err(UpdateError::SecurityFloorViolation {
            found: candidate_ver.encode_u64(),
            floor: floor_ver.encode_u64(),
        }
        .into());
    }

    let wm_path = check.state_dir.join(WATERMARKS_FILE);
    let mut state = load_watermarks_state(&wm_path)?;
    let mut effective_floor = check.security_floor.map(ToOwned::to_owned);
    let mut reset = BTreeSet::new();

    if let Some(ref prev) = state {
        if check.root.version < prev.last_root_version {
            return Err(UpdateError::RollbackDetected {
                role: "project::root".into(),
                found: check.root.version,
                trusted: prev.last_root_version,
            }
            .into());
        }
        if check.root.version == prev.last_root_version
            && !prev.last_root_fingerprint.is_empty()
            && !constant_time_eq(
                prev.last_root_fingerprint.as_bytes(),
                check.root_fingerprint.as_bytes(),
            )
        {
            return Err(UpdateError::UnauthorizedRoot(
                "project root fingerprint conflicts with persisted watermark state".into(),
            )
            .into());
        }
        if check.root.version > prev.last_root_version {
            reset = roles_to_reset(&prev.last_root_roles, &check.root.roles);
        }
        check_tuf_versions_monotonic(
            "project",
            check.tuf_versions,
            TufChainVersions {
                timestamp: prev.last_timestamp_version,
                snapshot: prev.last_snapshot_version,
                targets: prev.last_targets_version,
            },
            &reset,
        )?;
        if let Some(prev_ch) = prev.channels.get(channel) {
            check_channel_monotonic(
                channel,
                prev_ch,
                &candidate_ver,
                check.bundle_created_at,
                check.manifest_sha256,
                check.tuf_versions,
                &reset,
            )?;
            effective_floor = max_floor(prev_ch.security_floor.as_deref(), check.security_floor)?;
        }
    }

    if commit {
        ensure_safe_dir_all(check.state_dir, true)
            .map_err(|e| io_err(check.state_dir, &e.to_string()))?;
        let prev_state = state.take();
        let (prev_ts, prev_snap, prev_targets, mut channels) = match prev_state {
            Some(s) => (
                s.last_timestamp_version,
                s.last_snapshot_version,
                s.last_targets_version,
                s.channels,
            ),
            None => (0, 0, 0, BTreeMap::new()),
        };
        if !reset.is_empty() {
            for ch in channels.values_mut() {
                if reset.contains(&TufRole::Timestamp) {
                    ch.last_timestamp_version = 0;
                }
                if reset.contains(&TufRole::Snapshot) {
                    ch.last_snapshot_version = 0;
                }
                if reset.contains(&TufRole::Targets) {
                    ch.last_targets_version = 0;
                }
            }
        }
        let next_ts = if reset.contains(&TufRole::Timestamp) {
            check.tuf_versions.timestamp
        } else {
            prev_ts.max(check.tuf_versions.timestamp)
        };
        let next_snap = if reset.contains(&TufRole::Snapshot) {
            check.tuf_versions.snapshot
        } else {
            prev_snap.max(check.tuf_versions.snapshot)
        };
        let next_targets = if reset.contains(&TufRole::Targets) {
            check.tuf_versions.targets
        } else {
            prev_targets.max(check.tuf_versions.targets)
        };
        channels.insert(
            channel.to_owned(),
            AirgapChannelWatermark {
                last_bundle_version: check.outcome.bundle_version.clone(),
                last_bundle_created_at: check.bundle_created_at,
                last_timestamp_version: check.tuf_versions.timestamp,
                last_snapshot_version: check.tuf_versions.snapshot,
                last_targets_version: check.tuf_versions.targets,
                security_floor: effective_floor,
                last_manifest_sha256: check.manifest_sha256.to_owned(),
            },
        );
        let updated = AirgapStateWatermarks {
            last_root_version: check.root.version,
            last_root_fingerprint: check.root_fingerprint.to_owned(),
            last_root_roles: check.root.roles.clone(),
            last_timestamp_version: next_ts,
            last_snapshot_version: next_snap,
            last_targets_version: next_targets,
            channels,
        };
        let encoded = serde_json::to_vec_pretty(&updated)
            .map_err(|e| UpdateError::MalformedMetadata(e.to_string()))?;
        atomic_write_bytes(&wm_path, &encoded, true)
            .map_err(|e| io_err(&wm_path, &e.to_string()))?;
        let inst_path = check.state_dir.join(INSTALLED_MANIFEST_FILE);
        atomic_write_bytes(&inst_path, check.manifest_sha256.as_bytes(), true)
            .map_err(|e| io_err(&inst_path, &e.to_string()))?;
    }
    Ok(())
}

fn check_tuf_versions_monotonic(
    scope: &str,
    found_versions: TufChainVersions,
    trusted_versions: TufChainVersions,
    reset: &BTreeSet<TufRole>,
) -> Result<(), AirgapCliError> {
    for (role, label, found, trusted) in [
        (
            TufRole::Timestamp,
            "timestamp",
            found_versions.timestamp,
            trusted_versions.timestamp,
        ),
        (
            TufRole::Snapshot,
            "snapshot",
            found_versions.snapshot,
            trusted_versions.snapshot,
        ),
        (
            TufRole::Targets,
            "targets",
            found_versions.targets,
            trusted_versions.targets,
        ),
    ] {
        if found < trusted && !reset.contains(&role) {
            return Err(UpdateError::RollbackDetected {
                role: format!("airgap::{scope}::{label}"),
                found,
                trusted,
            }
            .into());
        }
    }
    Ok(())
}

fn check_channel_monotonic(
    channel: &str,
    prev: &AirgapChannelWatermark,
    candidate_ver: &BundleSemVer,
    bundle_created_at: Timestamp,
    manifest_sha256: &str,
    tuf_versions: TufChainVersions,
    reset: &BTreeSet<TufRole>,
) -> Result<(), AirgapCliError> {
    if let Some(ref floor_str) = prev.security_floor {
        let floor_ver = parse_bundle_semver(floor_str)?;
        if *candidate_ver < floor_ver {
            return Err(UpdateError::SecurityFloorViolation {
                found: candidate_ver.encode_u64(),
                floor: floor_ver.encode_u64(),
            }
            .into());
        }
    }
    let prev_ver = parse_bundle_semver(&prev.last_bundle_version)?;
    if *candidate_ver < prev_ver {
        return Err(UpdateError::RollbackDetected {
            role: format!("airgap::{channel}::bundle_version"),
            found: candidate_ver.encode_u64(),
            trusted: prev_ver.encode_u64(),
        }
        .into());
    }
    if bundle_created_at < prev.last_bundle_created_at {
        return Err(UpdateError::RollbackDetected {
            role: format!("airgap::{channel}::created_at"),
            found: u64::try_from(bundle_created_at.as_second().max(0)).unwrap_or(0),
            trusted: u64::try_from(prev.last_bundle_created_at.as_second().max(0)).unwrap_or(0),
        }
        .into());
    }
    check_tuf_versions_monotonic(
        channel,
        tuf_versions,
        TufChainVersions {
            timestamp: prev.last_timestamp_version,
            snapshot: prev.last_snapshot_version,
            targets: prev.last_targets_version,
        },
        reset,
    )?;
    if !constant_time_eq(
        manifest_sha256.as_bytes(),
        prev.last_manifest_sha256.as_bytes(),
    ) {
        let same_tuf = (tuf_versions.timestamp == prev.last_timestamp_version
            && !reset.contains(&TufRole::Timestamp))
            || (tuf_versions.snapshot == prev.last_snapshot_version
                && !reset.contains(&TufRole::Snapshot))
            || (tuf_versions.targets == prev.last_targets_version
                && !reset.contains(&TufRole::Targets));
        if *candidate_ver == prev_ver
            || bundle_created_at == prev.last_bundle_created_at
            || same_tuf
        {
            return Err(UpdateError::MixAndMatchDetected(format!(
                "airgap::{channel} reuses bundle version, timestamp, or TUF version with a different manifest digest"
            ))
            .into());
        }
    }
    Ok(())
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

fn load_watermarks_state(path: &Path) -> Result<Option<AirgapStateWatermarks>, AirgapCliError> {
    if !path_exists_nofollow(path).map_err(|e| io_err(path, &e.to_string()))? {
        return Ok(None);
    }
    let raw = read_bounded_regular(path, airgap_limits()?.max_state_json_bytes)
        .map_err(|e| io_err(path, &e.to_string()))?;
    let state: AirgapStateWatermarks = serde_json::from_slice(&raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid watermarks: {e}")))?;
    Ok(Some(state))
}

pub fn read_installed_channel_version(
    state_dir: &Path,
    channel: &str,
) -> Result<Option<String>, AirgapCliError> {
    let Some(state) = load_watermarks_state(&state_dir.join(WATERMARKS_FILE))? else {
        return Ok(None);
    };
    Ok(state
        .channels
        .get(channel)
        .map(|c| c.last_bundle_version.clone()))
}

pub fn read_installed_channel_manifest_sha(
    state_dir: &Path,
    channel: &str,
) -> Result<Option<String>, AirgapCliError> {
    if let Some(state) = load_watermarks_state(&state_dir.join(WATERMARKS_FILE))?
        && let Some(ch) = state.channels.get(channel)
    {
        return Ok(Some(ch.last_manifest_sha256.clone()));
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
    let Some(previous) = load_watermarks_state(&dir.join(WATERMARKS_FILE))? else {
        return Ok(now);
    };
    if let Some(latest) = previous
        .channels
        .values()
        .map(|c| c.last_bundle_created_at)
        .max()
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
    }
}
