// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Local threat intelligence state persistence, pack wrapping, and index assembly helpers.

use std::path::{Path, PathBuf};

use grdr_intel::index::IntelIndex;
use grdr_intel::pack::{PackKind, Polarity, ValidatedIntelPack, validate_intel_pack_json};
use grdr_intel::record::{IntelRecord, ObservableKind};
use serde::{Deserialize, Serialize};

use crate::enrol_state::resolve_state_dir;
use crate::fs_safe::{atomic_write_bytes, read_bounded_utf8};

pub(crate) const INTEL_STATE_FILE: &str = "intel-state.json";
const MAX_INTEL_STATE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct LocalIntelState {
    #[serde(default)]
    pub(crate) disabled: bool,
    #[serde(default)]
    pub(crate) epoch: u64,
    #[serde(default)]
    pub(crate) packs: Vec<ValidatedIntelPack>,
}

pub(crate) fn state_file_path(state_dir: Option<&Path>) -> Result<PathBuf, String> {
    let dir = resolve_state_dir(state_dir).map_err(|e| e.to_string())?;
    Ok(dir.join(INTEL_STATE_FILE))
}

pub(crate) fn load_state(path: &Path) -> Result<LocalIntelState, String> {
    if !path.exists() {
        return Ok(LocalIntelState::default());
    }
    let raw = read_bounded_utf8(path, MAX_INTEL_STATE_BYTES).map_err(|e| e.to_string())?;
    serde_json::from_str(&raw)
        .map_err(|_| "GRDR-INTEL-0002: local intel state is invalid JSON".into())
}

pub(crate) fn save_state(path: &Path, state: &LocalIntelState) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|_| "GRDR-INTEL-0002: failed serializing local intel state".to_owned())?;
    atomic_write_bytes(path, &bytes, true).map_err(|e| e.to_string())
}

pub(crate) fn build_index(state: &LocalIntelState) -> Result<Option<IntelIndex>, String> {
    let Some(first) = state.packs.first() else {
        return Ok(None);
    };
    let mut index = IntelIndex::from_pack_with_guard_entries(
        first,
        &first.manifest.guard_domains,
        &first.manifest.guard_entries,
        1,
    )
    .map_err(|e| e.to_string())?;
    for (idx, pack) in state.packs.iter().enumerate().skip(1) {
        let epoch = u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX);
        index = index.merge_delta(pack, epoch).map_err(|e| e.to_string())?;
    }
    Ok(Some(index))
}

pub(crate) fn wrap_records_as_pack(
    pack_id: &str,
    records: Vec<IntelRecord>,
) -> Result<ValidatedIntelPack, String> {
    let payload = serde_json::json!({
        "pack_id": pack_id,
        "kind": PackKind::Intel,
        "polarity": Polarity::Protect,
        "version": "1.0.0",
        "channel": "standard",
        "publisher": "local-import",
        "records": records,
    })
    .to_string();
    validate_intel_pack_json(&payload).map_err(|e| e.to_string())
}

pub(crate) fn parse_observable_kind(raw: &str) -> Result<ObservableKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "domain" => Ok(ObservableKind::Domain),
        "ip" | "ip-address" | "ipaddress" => Ok(ObservableKind::IpAddress),
        "url" => Ok(ObservableKind::Url),
        "purl" | "package" | "package-purl" => Ok(ObservableKind::PackagePurl),
        "sha256" => Ok(ObservableKind::Sha256),
        "cve" => Ok(ObservableKind::Cve),
        "ghsa" => Ok(ObservableKind::Ghsa),
        "signer" | "signer-fingerprint" => Ok(ObservableKind::SignerFingerprint),
        _ => Err("GRDR-INTEL-0002: unsupported observable kind".into()),
    }
}
