// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Public site TUF mirror sync and delta/content/metadata export helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use clap::Args;
use grdr_update::tuf_types::canonical_json;
use grdr_update::{
    MirrorConvergenceReport, RootMetadata, SignedMetadata, UpdateError, canonical_sha256,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::airgap::AirgapCliError;
pub use crate::airgap::airgap_ceremony::{CeremonyKindCli, KeysCeremonyArgs, run_keys_ceremony};
pub use crate::airgap::airgap_mirror_export::{MirrorExportArgs, MirrorKindCli, run_mirror_export};
use crate::airgap::airgap_mirror_origin::MirrorOrigin;
pub use crate::airgap::airgap_mirror_sync::run_mirror_sync;
pub use crate::airgap::airgap_mirror_vouch::{MirrorVouchArgs, run_mirror_vouch};
use crate::airgap_limits::airgap_limits;
use crate::egress::NetworkMode;
use crate::fs_safe::{atomic_write_bytes, path_exists_nofollow, read_bounded_regular};

#[derive(Debug, Clone, Args)]
pub struct MirrorSyncArgs {
    /// Upstream: an `https://` or `http://` static host, or a directory with `tuf/` and `targets/`.
    #[arg(long)]
    pub from: String,
    /// Per-request timeout in seconds when `--from` is an HTTP(S) origin; defaults to `airgap.mirror_http_timeout_s`.
    #[arg(long)]
    pub http_timeout_secs: Option<u64>,
    #[arg(long)]
    pub mirror_dir: PathBuf,
    #[arg(long)]
    pub root: Option<PathBuf>,
    /// Fingerprint of `--root`, confirmed out of band; required when the mirror has no pinned root yet.
    #[arg(long)]
    pub expected_root_fingerprint: Option<String>,
    #[arg(long)]
    pub deployment_root: Option<PathBuf>,
    #[arg(long)]
    pub freshness: Option<PathBuf>,
    #[arg(long = "platform")]
    pub platforms: Vec<String>,
    #[arg(long, default_value_t = false)]
    pub all: bool,
    /// Network egress mode enforced for HTTP(S) mirror upstreams (`standard` or `isolated`).
    #[arg(long, value_enum, default_value_t = NetworkMode::Standard)]
    pub network_mode: NetworkMode,
    /// Allow-listed hostnames or suffixes required when `--network-mode isolated` is used.
    #[arg(long = "allow")]
    pub allow: Vec<String>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorSyncState {
    pub etags: BTreeMap<String, String>,
    pub immutable_targets: BTreeMap<String, String>,
    pub known_snapshot_digests: BTreeSet<String>,
    #[serde(default)]
    pub snapshot_targets: BTreeMap<String, BTreeMap<String, String>>,
    pub active_snapshot_sha256: Option<String>,
    #[serde(default)]
    pub last_root_version: u64,
    #[serde(default)]
    pub last_timestamp_version: u64,
    #[serde(default)]
    pub last_snapshot_version: u64,
    #[serde(default)]
    pub last_targets_version: u64,
    #[serde(default)]
    pub accepted_rollouts: BTreeMap<String, AcceptedRollout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<Timestamp>,
}

/// The newest rollout plan committed for a release: a plan with a lower generation, or with the
/// same generation and other bytes, is a replay and is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptedRollout {
    pub generation: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorSyncSummary {
    pub synced_files: usize,
    pub cache_hits_immutable: usize,
    pub convergence: MirrorConvergenceReport,
    pub active_snapshot_committed: bool,
}

pub(crate) fn ensure_same_signed_root(
    a: &SignedMetadata<RootMetadata>,
    b: &SignedMetadata<RootMetadata>,
) -> Result<(), AirgapCliError> {
    if canonical_sha256(&canonical_json(&a.signed)?)
        != canonical_sha256(&canonical_json(&b.signed)?)
    {
        return Err(UpdateError::UnauthorizedRoot(
            "root metadata conflicts with pinned root at identical version".into(),
        )
        .into());
    }
    Ok(())
}

pub(crate) fn check_role_watermark(
    role: &str,
    actual: u64,
    min_ver: u64,
) -> Result<(), AirgapCliError> {
    if actual < min_ver {
        return Err(UpdateError::RollbackDetected {
            role: role.to_owned(),
            found: actual,
            trusted: min_ver,
        }
        .into());
    }
    Ok(())
}

pub(crate) fn load_sync_state(path: &Path) -> Result<MirrorSyncState, AirgapCliError> {
    if !path_exists_nofollow(path).map_err(|e| io_err(path, &e.to_string()))? {
        return Ok(MirrorSyncState::default());
    }
    let raw = read_bounded_regular(path, airgap_limits()?.max_mirror_json_bytes)
        .map_err(|e| io_err(path, &e.to_string()))?;
    serde_json::from_slice(&raw)
        .map_err(|e| AirgapCliError::InvalidInput(format!("corrupt mirror sync state: {e}")))
}

pub(crate) fn save_sync_state(path: &Path, state: &MirrorSyncState) -> Result<(), AirgapCliError> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| AirgapCliError::InvalidInput(e.to_string()))?;
    atomic_write_bytes(path, &bytes, false).map_err(|e| io_err(path, &e.to_string()))
}

pub(crate) fn read_optional_json<T: serde::de::DeserializeOwned>(
    path: &Path,
    label: &str,
) -> Result<Option<T>, AirgapCliError> {
    if !path_exists_nofollow(path).map_err(|e| io_err(path, &e.to_string()))? {
        return Ok(None);
    }
    read_json_signed(path, label).map(Some)
}

pub(crate) fn read_origin_optional_json<T: serde::de::DeserializeOwned>(
    origin: &MirrorOrigin,
    rel: &str,
    label: &str,
) -> Result<Option<T>, AirgapCliError> {
    origin
        .read(rel, airgap_limits()?.max_mirror_json_bytes)?
        .map(|raw| parse_json_signed(&raw, label))
        .transpose()
}

pub(crate) fn read_json_signed<T: serde::de::DeserializeOwned>(
    path: &Path,
    label: &str,
) -> Result<T, AirgapCliError> {
    let raw = read_bounded_regular(path, airgap_limits()?.max_mirror_json_bytes)
        .map_err(|e| io_err(path, &e.to_string()))?;
    parse_json_signed(&raw, label)
}

pub(crate) fn parse_json_signed<T: serde::de::DeserializeOwned>(
    raw: &[u8],
    label: &str,
) -> Result<T, AirgapCliError> {
    serde_json::from_slice(raw)
        .map_err(|e| UpdateError::MalformedMetadata(format!("invalid {label} JSON: {e}")).into())
}

pub(crate) fn io_err(path: &Path, detail: &str) -> AirgapCliError {
    AirgapCliError::Io {
        path: path.display().to_string(),
        detail: detail.to_owned(),
        denied: false,
    }
}
