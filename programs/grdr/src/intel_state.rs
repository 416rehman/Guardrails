// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Local threat intelligence state persistence, pack wrapping, and index assembly helpers.

use std::path::{Path, PathBuf};

use grdr_crypto::sha256_digest;
use grdr_intel::CODE_INTEL_INVALID_RECORD;
use grdr_intel::index::IntelIndex;
use grdr_intel::pack::{PackKind, Polarity, ValidatedIntelPack, validate_intel_pack_json};
use grdr_intel::record::{GrdrIntelId, IntelRecord, ObservableKind};
use serde::{Deserialize, Serialize};

use crate::cli_term::ExitStatusCode;
use crate::enrol_state::resolve_state_dir;
use crate::fs_safe::{atomic_write_bytes, read_bounded_utf8};

pub(crate) const INTEL_STATE_FILE: &str = "intel-state.json";
const MAX_INTEL_STATE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub(crate) struct StatusOutput {
    pub(crate) enabled: bool,
    pub(crate) epoch: u64,
    pub(crate) pack_count: usize,
    pub(crate) record_count: usize,
    pub(crate) state_digest: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct LookupOutput {
    pub(crate) enabled: bool,
    pub(crate) kind: String,
    pub(crate) value: String,
    pub(crate) verdict: String,
    pub(crate) tier: String,
    pub(crate) effective_mode: Option<String>,
    pub(crate) guard_list_protected: bool,
    pub(crate) record_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ImportOutput {
    pub(crate) pack_id: String,
    pub(crate) imported_records: usize,
    pub(crate) skipped_unsupported: usize,
    pub(crate) skipped_tlp_red: usize,
    pub(crate) skipped_invalid: usize,
    pub(crate) epoch: u64,
    pub(crate) state_digest: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct OffOutput {
    pub(crate) enabled: bool,
    pub(crate) pack_count: usize,
}

#[derive(Debug)]
pub(crate) enum IntelCliError {
    Usage(String),
    State(String),
}

impl IntelCliError {
    pub(crate) fn into_parts(self) -> (String, ExitStatusCode) {
        match self {
            Self::Usage(msg) => (msg, ExitStatusCode::Usage),
            Self::State(msg) => (msg, ExitStatusCode::Refused),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalIntelState {
    #[serde(default)]
    pub(crate) disabled: bool,
    #[serde(default)]
    pub(crate) epoch: u64,
    #[serde(default)]
    pub(crate) packs: Vec<ValidatedIntelPack>,
}

pub(crate) fn state_file_path(state_dir: Option<&Path>) -> Result<PathBuf, IntelCliError> {
    let dir = resolve_state_dir(state_dir).map_err(|e| IntelCliError::State(e.to_string()))?;
    Ok(dir.join(INTEL_STATE_FILE))
}

pub(crate) fn load_state(path: &Path) -> Result<LocalIntelState, IntelCliError> {
    if !path.exists() {
        return Ok(LocalIntelState::default());
    }
    let raw = read_bounded_utf8(path, MAX_INTEL_STATE_BYTES)
        .map_err(|e| IntelCliError::State(e.to_string()))?;
    serde_json::from_str(&raw).map_err(|_| {
        IntelCliError::State(format!(
            "{CODE_INTEL_INVALID_RECORD}: local intel state is invalid JSON"
        ))
    })
}

pub(crate) fn save_state(path: &Path, state: &LocalIntelState) -> Result<(), IntelCliError> {
    let bytes = serde_json::to_vec_pretty(state).map_err(|_| {
        IntelCliError::State(format!(
            "{CODE_INTEL_INVALID_RECORD}: failed serializing local intel state"
        ))
    })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_INTEL_STATE_BYTES {
        return Err(IntelCliError::State(format!(
            "{CODE_INTEL_INVALID_RECORD}: local intel state exceeds {MAX_INTEL_STATE_BYTES} bytes"
        )));
    }
    atomic_write_bytes(path, &bytes, true).map_err(|e| IntelCliError::State(e.to_string()))
}

pub(crate) fn derive_misp_record_id(raw_json: &str) -> Result<GrdrIntelId, IntelCliError> {
    let digest = sha256_digest(raw_json.as_bytes());
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 100_000;
    let candidate = format!("GRDRI-2026-{num:05}");
    GrdrIntelId::parse(&candidate).map_err(|e| IntelCliError::Usage(e.to_string()))
}

pub(crate) fn build_index(state: &LocalIntelState) -> Result<Option<IntelIndex>, IntelCliError> {
    let Some(first) = state.packs.first() else {
        return Ok(None);
    };
    let mut index = IntelIndex::from_pack_with_guard_entries(
        first,
        &first.manifest.guard_domains,
        &first.manifest.guard_entries,
        1,
    )
    .map_err(|e| IntelCliError::State(e.to_string()))?;
    for (idx, pack) in state.packs.iter().enumerate().skip(1) {
        let epoch = u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX);
        index = index
            .merge_delta(pack, epoch)
            .map_err(|e| IntelCliError::State(e.to_string()))?;
    }
    Ok(Some(index))
}

pub(crate) fn wrap_records_as_pack(
    pack_id: &str,
    records: Vec<IntelRecord>,
) -> Result<ValidatedIntelPack, IntelCliError> {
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
    validate_intel_pack_json(&payload).map_err(|e| IntelCliError::Usage(e.to_string()))
}

pub(crate) fn parse_observable_kind(raw: &str) -> Result<ObservableKind, IntelCliError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "domain" => Ok(ObservableKind::Domain),
        "ip" | "ip-address" | "ipaddress" => Ok(ObservableKind::IpAddress),
        "url" => Ok(ObservableKind::Url),
        "purl" | "package" | "package-purl" => Ok(ObservableKind::PackagePurl),
        "sha256" => Ok(ObservableKind::Sha256),
        "cve" => Ok(ObservableKind::Cve),
        "ghsa" => Ok(ObservableKind::Ghsa),
        "signer" | "signer-fingerprint" => Ok(ObservableKind::SignerFingerprint),
        _ => Err(IntelCliError::Usage(format!(
            "{CODE_INTEL_INVALID_RECORD}: unsupported observable kind"
        ))),
    }
}
