// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Signed snapshot high-water mark format, verification, and atomic persistence.

use std::io::ErrorKind;
use std::path::Path;

use grdr_crypto::{SigningKeypair, sha256_hex, verify_bytes};
use serde::{Deserialize, Serialize};

use crate::fs_hardening::{
    atomic_write_private_in_verified_dir, ensure_ancestors_safe, ensure_verified_parent_dir,
    is_symlink_or_reparse, read_bounded_nofollow, redact_path_label,
};
use crate::snapshot_seal::SnapshotSealConfig;
use crate::{SNAPSHOT_SCHEMA_VERSION, StoreError};

const SNAPSHOT_HWM_DOMAIN: &str = "grdr.local.snapshot.hwm.v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSnapshotHwm {
    pub generation: u64,
    pub lineage_id: String,
    pub last_state_reset_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SnapshotHwm {
    pub(crate) key_id: String,
    pub(crate) lineage_id: String,
    pub(crate) generation: u64,
    pub(crate) schema_version: u32,
    pub(crate) snapshot_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_state_reset_id: Option<String>,
    pub(crate) signature: String,
}

pub fn max_hwm_bytes() -> Result<usize, StoreError> {
    let limits = grdr_schema::limits::load_embedded_limits()
        .map_err(|err| StoreError::Codec(format!("load embedded limits for HWM cap: {err}")))?;
    usize::try_from(limits.endpoint.enrolment.record_max_bytes).map_err(|err| {
        StoreError::Codec(format!("HWM record_max_bytes limit overflows usize: {err}"))
    })
}

pub fn read_verified_snapshot_hwm(
    hwm_path: &Path,
    signing_key: &SigningKeypair,
) -> Result<Option<VerifiedSnapshotHwm>, StoreError> {
    read_and_verify_hwm(hwm_path, signing_key).map(|opt| {
        opt.map(|hwm| VerifiedSnapshotHwm {
            generation: hwm.generation,
            lineage_id: hwm.lineage_id,
            last_state_reset_id: hwm.last_state_reset_id,
        })
    })
}

pub(crate) fn write_hwm(
    cfg: &SnapshotSealConfig,
    lineage_id: &str,
    generation: u64,
    envelope_bytes: &[u8],
    last_state_reset_id: Option<&str>,
) -> Result<(), StoreError> {
    let key_id = cfg.signing_key.key_id().to_owned();
    let snapshot_sha256 = sha256_hex(envelope_bytes);
    let payload = hwm_signing_payload(
        &key_id,
        lineage_id,
        generation,
        SNAPSHOT_SCHEMA_VERSION,
        &snapshot_sha256,
        last_state_reset_id,
    )?;
    let hwm = SnapshotHwm {
        key_id,
        lineage_id: lineage_id.to_owned(),
        generation,
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        snapshot_sha256,
        last_state_reset_id: last_state_reset_id.map(ToOwned::to_owned),
        signature: cfg.signing_key.sign_bytes(SNAPSHOT_HWM_DOMAIN, &payload),
    };
    let hwm_bytes =
        serde_json::to_vec_pretty(&hwm).map_err(|e| StoreError::Codec(e.to_string()))?;
    if let Some(hwm_parent) = cfg.hwm_path.parent()
        && !hwm_parent.as_os_str().is_empty()
    {
        ensure_verified_parent_dir(hwm_parent).map_err(|detail| StoreError::Io {
            path: redact_path_label(hwm_parent),
            detail,
        })?;
    }
    atomic_write_private_in_verified_dir(&cfg.hwm_path, &hwm_bytes).map_err(|detail| {
        StoreError::Io {
            path: redact_path_label(&cfg.hwm_path),
            detail,
        }
    })
}

pub(crate) fn read_bounded_seal_file(
    path: &Path,
    max_bytes: usize,
    what: &str,
) -> Result<Option<Vec<u8>>, StoreError> {
    let path_label = redact_path_label(path);
    let unusable =
        |reason: &str| StoreError::SealInvalid(format!("{what} at {path_label} {reason}"));
    let io_error = |detail: String| StoreError::Io {
        path: path_label.clone(),
        detail,
    };
    ensure_ancestors_safe(path).map_err(io_error)?;
    let classify_metadata = |meta: &std::fs::Metadata| -> Option<StoreError> {
        if is_symlink_or_reparse(meta) || !meta.is_file() {
            Some(unusable("is a symlink or non-regular file"))
        } else if u64::try_from(max_bytes).is_ok_and(|max| meta.len() > max) {
            Some(unusable(&format!("exceeds maximum {max_bytes} bytes")))
        } else {
            None
        }
    };
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if let Some(err) = classify_metadata(&meta) {
                return Err(err);
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io_error(err.to_string())),
    }
    match read_bounded_nofollow(path, max_bytes) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) if err.kind() == ErrorKind::InvalidData => {
            Err(unusable(&format!("exceeds maximum {max_bytes} bytes")))
        }
        Err(err) => {
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && let Some(classified) = classify_metadata(&meta)
            {
                return Err(classified);
            }
            Err(io_error(err.to_string()))
        }
    }
}

pub(crate) fn read_and_verify_hwm(
    hwm_path: &Path,
    signing_key: &SigningKeypair,
) -> Result<Option<SnapshotHwm>, StoreError> {
    let Some(raw) = read_bounded_seal_file(hwm_path, max_hwm_bytes()?, "snapshot high-water mark")?
    else {
        return Ok(None);
    };
    let hwm: SnapshotHwm = serde_json::from_slice(&raw).map_err(|err| {
        StoreError::SealInvalid(format!("corrupt snapshot high-water mark JSON: {err}"))
    })?;
    if hwm.key_id != signing_key.key_id() {
        return Err(StoreError::SealInvalid(
            "snapshot high-water mark key_id mismatch".to_owned(),
        ));
    }
    if !is_valid_lineage_id(&hwm.lineage_id) {
        return Err(StoreError::SealInvalid(
            "snapshot high-water mark lineage_id invalid".to_owned(),
        ));
    }
    if hwm.generation == 0 {
        return Err(StoreError::SealInvalid(
            "snapshot high-water mark generation must be >= 1".to_owned(),
        ));
    }
    if hwm.schema_version != SNAPSHOT_SCHEMA_VERSION {
        return Err(StoreError::Codec(format!(
            "unsupported snapshot high-water mark schema_version {}",
            hwm.schema_version
        )));
    }
    let payload = hwm_signing_payload(
        &hwm.key_id,
        &hwm.lineage_id,
        hwm.generation,
        hwm.schema_version,
        &hwm.snapshot_sha256,
        hwm.last_state_reset_id.as_deref(),
    )?;
    verify_bytes(
        &signing_key.public_key_b64(),
        SNAPSHOT_HWM_DOMAIN,
        &payload,
        &hwm.signature,
    )
    .map_err(|e| {
        StoreError::SealInvalid(format!("snapshot high-water mark signature invalid: {e}"))
    })?;
    Ok(Some(hwm))
}

pub(crate) fn is_valid_lineage_id(lineage_id: &str) -> bool {
    !lineage_id.is_empty() && lineage_id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hwm_signing_payload(
    key_id: &str,
    lineage_id: &str,
    generation: u64,
    schema_version: u32,
    snapshot_sha256: &str,
    last_state_reset_id: Option<&str>,
) -> Result<Vec<u8>, StoreError> {
    serde_json::to_vec(&(
        "grdr-snapshot-hwm-v1",
        key_id,
        lineage_id,
        generation,
        schema_version,
        snapshot_sha256,
        last_state_reset_id,
    ))
    .map_err(|e| StoreError::Codec(format!("encode snapshot HWM payload: {e}")))
}
