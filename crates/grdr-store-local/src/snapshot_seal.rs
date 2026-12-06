// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Authenticated snapshot sealing, monotonic generation tracking, and signed high-water mark verification.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_crypto::{
    AeadKey, SigningKeypair, Zeroizing, open_token, seal_token, sha256_hex, verify_bytes,
};
use serde::{Deserialize, Serialize};

use crate::fs_hardening::{
    atomic_write_private, is_symlink_or_reparse, read_bounded_nofollow, redact_path_label,
};
use crate::{PersistedDaemonSnapshot, SNAPSHOT_SCHEMA_VERSION, StoreError};

pub const CODE_STORE_SEAL_INVALID: &str = "GRDR-LSTORE-0017";
pub const CODE_STORE_MISSING_SEAL: &str = "GRDR-LSTORE-0018";
pub const CODE_STORE_ROLLBACK: &str = "GRDR-LSTORE-0019";

const SEALED_SNAPSHOT_FORMAT: &str = "grdr-sealed-snapshot-v1";
const SNAPSHOT_SEAL_DOMAIN: &str = "grdr.local.snapshot.seal.v1";
const SNAPSHOT_HWM_DOMAIN: &str = "grdr.local.snapshot.hwm.v1";
/// A save adds one per generation, so no store ever reaches this. An unverified envelope that
/// claims more was not written by a save, and counting it would seal the fresh state at the end
/// of the counter, where every later save overflows.
const MAX_UNVERIFIED_GENERATION: u64 = 1 << 48;

#[derive(Clone)]
pub struct SnapshotSealConfig {
    pub sealing_key: Option<AeadKey>,
    pub signing_key: SigningKeypair,
    pub hwm_path: PathBuf,
    pub read_only: bool,
}

/// What a daemon snapshot directory holds before it is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistedSnapshotState {
    /// Neither a snapshot nor a high-water mark exists.
    Missing,
    /// A plaintext snapshot, with or without a high-water mark; loading always refuses it.
    Unsealed,
    /// A high-water mark beside a snapshot that is not plaintext, or beside none: opening needs
    /// the sealing key.
    Sealed,
    /// A sealed envelope or unparseable snapshot with no high-water mark. Loading accepts it only
    /// at generation 1, as a first save interrupted before its mark was written.
    Unmarked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedSnapshotEnvelope {
    format: String,
    schema_version: u32,
    key_id: String,
    generation: u64,
    sealed_payload: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotHwm {
    key_id: String,
    generation: u64,
    schema_version: u32,
    snapshot_sha256: String,
    signature: String,
}

impl std::fmt::Debug for SnapshotSealConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotSealConfig")
            .field("hwm_path", &redact_path_label(&self.hwm_path))
            .field("key_id", &self.signing_key.key_id())
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

pub fn max_snapshot_bytes() -> Result<usize, StoreError> {
    grdr_schema::limits::load_embedded_limits()
        .map(|limits| limits.server.federation.max_snapshot_bytes)
        .map_err(|err| StoreError::Codec(format!("load embedded limits for snapshot cap: {err}")))
}

pub fn max_hwm_bytes() -> Result<usize, StoreError> {
    let limits = grdr_schema::limits::load_embedded_limits()
        .map_err(|err| StoreError::Codec(format!("load embedded limits for HWM cap: {err}")))?;
    usize::try_from(limits.endpoint.enrolment.record_max_bytes).map_err(|err| {
        StoreError::Codec(format!("HWM record_max_bytes limit overflows usize: {err}"))
    })
}

pub fn persisted_snapshot_state(
    snapshot_path: &Path,
    hwm_path: &Path,
) -> Result<PersistedSnapshotState, StoreError> {
    let has_mark = match std::fs::symlink_metadata(hwm_path) {
        Ok(_) => true,
        Err(err) if err.kind() == ErrorKind::NotFound => false,
        Err(err) => {
            return Err(StoreError::Io {
                path: redact_path_label(hwm_path),
                detail: err.to_string(),
            });
        }
    };
    let marked_or = |unmarked| {
        Ok(if has_mark {
            PersistedSnapshotState::Sealed
        } else {
            unmarked
        })
    };
    let raw = match read_bounded_nofollow(snapshot_path, max_snapshot_bytes()?) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return marked_or(PersistedSnapshotState::Missing);
        }
        // Loading reports why a snapshot beside a mark cannot be read.
        Err(_) if has_mark => return Ok(PersistedSnapshotState::Sealed),
        Err(err) => {
            return Err(StoreError::Io {
                path: redact_path_label(snapshot_path),
                detail: err.to_string(),
            });
        }
    };
    match serde_json::from_slice::<serde_json::Value>(&raw) {
        Ok(value) if !looks_like_sealed_envelope(&value) => Ok(PersistedSnapshotState::Unsealed),
        _ => marked_or(PersistedSnapshotState::Unmarked),
    }
}

pub(crate) fn load_and_verify_snapshot(
    snapshot_path: &Path,
    cfg: &SnapshotSealConfig,
    gen_tracker: &AtomicU64,
) -> Result<Option<PersistedDaemonSnapshot>, StoreError> {
    let hwm_opt = read_and_verify_hwm(&cfg.hwm_path, &cfg.signing_key)?;
    let raw = match read_bounded_nofollow(snapshot_path, max_snapshot_bytes()?) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            if let Some(hwm) = hwm_opt {
                return Err(StoreError::Rollback(format!(
                    "snapshot missing while signed high-water mark exists at generation {}",
                    hwm.generation
                )));
            }
            return Ok(None);
        }
        Err(err) => {
            return Err(StoreError::Io {
                path: redact_path_label(snapshot_path),
                detail: err.to_string(),
            });
        }
    };

    let value: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|err| StoreError::SealInvalid(format!("malformed snapshot JSON: {err}")))?;
    if !looks_like_sealed_envelope(&value) {
        return Err(StoreError::MissingSeal(
            "snapshot lacks the required cryptographic seal".to_owned(),
        ));
    }
    let envelope: SealedSnapshotEnvelope = serde_json::from_value(value).map_err(|err| {
        StoreError::SealInvalid(format!("malformed sealed snapshot envelope: {err}"))
    })?;
    open_verified_envelope(&raw, envelope, hwm_opt, cfg, gen_tracker).map(Some)
}

/// Raises the next save above every generation the snapshot and mark at these paths may have
/// been sealed at, so a store started over under the same key never seals a generation an older
/// snapshot already holds. A file that is missing, not a plain file, cannot be parsed or
/// verified, or claims a generation no save reaches adds nothing; only a read that may succeed
/// later fails.
pub(crate) fn raise_generation_floor(
    snapshot_path: &Path,
    hwm_path: &Path,
    cfg: &SnapshotSealConfig,
    gen_tracker: &AtomicU64,
) -> Result<u64, StoreError> {
    // A save writes the snapshot before its mark, so a snapshot one above the mark may exist.
    let mark_floor = match read_plain_file(hwm_path, max_hwm_bytes()?)? {
        Some(_) => match read_and_verify_hwm(hwm_path, &cfg.signing_key) {
            Ok(hwm) => hwm.map_or(0, |hwm| hwm.generation.saturating_add(1)),
            Err(err @ StoreError::Io { .. }) => return Err(err),
            Err(_) => 0,
        },
        None => 0,
    };
    let envelope_generation = read_plain_file(snapshot_path, max_snapshot_bytes()?)?
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        .and_then(|value| value.get("generation").and_then(serde_json::Value::as_u64))
        .filter(|generation| *generation <= MAX_UNVERIFIED_GENERATION)
        .unwrap_or(0);
    let floor = mark_floor.max(envelope_generation);
    Ok(gen_tracker.fetch_max(floor, Ordering::AcqRel).max(floor))
}

fn read_plain_file(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, StoreError> {
    let io_error = |err: std::io::Error| StoreError::Io {
        path: redact_path_label(path),
        detail: err.to_string(),
    };
    match std::fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) || !meta.is_file() => return Ok(None),
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io_error(err)),
    }
    match read_bounded_nofollow(path, max_bytes) {
        Ok(raw) => Ok(Some(raw)),
        Err(err) if err.kind() == ErrorKind::InvalidData => Ok(None),
        Err(err) => Err(io_error(err)),
    }
}

pub(crate) fn save_sealed_snapshot(
    snapshot_path: &Path,
    snapshot: &PersistedDaemonSnapshot,
    cfg: &SnapshotSealConfig,
    gen_tracker: &AtomicU64,
) -> Result<(), StoreError> {
    if cfg.read_only {
        return Err(StoreError::Io {
            path: redact_path_label(snapshot_path),
            detail: "read-only snapshot store cannot save state".to_owned(),
        });
    }
    if snapshot.schema_version != SNAPSHOT_SCHEMA_VERSION {
        return Err(StoreError::Codec(format!(
            "unsupported snapshot schema_version {}",
            snapshot.schema_version
        )));
    }
    let disk_gen =
        read_and_verify_hwm(&cfg.hwm_path, &cfg.signing_key)?.map_or(0, |hwm| hwm.generation);
    let current_gen = disk_gen.max(gen_tracker.load(Ordering::Acquire));
    let next_gen = current_gen
        .checked_add(1)
        .ok_or_else(|| StoreError::Rollback("snapshot generation counter overflow".to_owned()))?;

    let sealing_key = cfg
        .sealing_key
        .as_ref()
        .ok_or_else(|| StoreError::Key("snapshot sealing key unavailable".to_owned()))?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec_pretty(snapshot).map_err(|e| StoreError::Codec(e.to_string()))?,
    );
    let key_id = cfg.signing_key.key_id().to_owned();
    let aad = snapshot_aad(&key_id, SNAPSHOT_SCHEMA_VERSION, next_gen);
    let sealed_payload = seal_token(
        sealing_key,
        SNAPSHOT_SEAL_DOMAIN,
        aad.as_bytes(),
        &plaintext,
    )
    .map_err(|e| StoreError::SealInvalid(format!("seal snapshot payload: {e}")))?;

    let envelope = SealedSnapshotEnvelope {
        format: SEALED_SNAPSHOT_FORMAT.to_owned(),
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        key_id,
        generation: next_gen,
        sealed_payload,
    };
    let envelope_bytes =
        serde_json::to_vec_pretty(&envelope).map_err(|e| StoreError::Codec(e.to_string()))?;

    atomic_write_private(snapshot_path, &envelope_bytes).map_err(|detail| StoreError::Io {
        path: redact_path_label(snapshot_path),
        detail,
    })?;
    write_hwm(cfg, next_gen, &envelope_bytes)?;
    gen_tracker.store(next_gen, Ordering::Release);
    Ok(())
}

fn open_verified_envelope(
    raw_bytes: &[u8],
    envelope: SealedSnapshotEnvelope,
    hwm_opt: Option<SnapshotHwm>,
    cfg: &SnapshotSealConfig,
    gen_tracker: &AtomicU64,
) -> Result<PersistedDaemonSnapshot, StoreError> {
    if envelope.format != SEALED_SNAPSHOT_FORMAT {
        return Err(StoreError::SealInvalid(format!(
            "unsupported sealed snapshot format `{}`",
            envelope.format
        )));
    }
    if envelope.schema_version != SNAPSHOT_SCHEMA_VERSION {
        return Err(StoreError::Codec(format!(
            "unsupported snapshot schema_version {}",
            envelope.schema_version
        )));
    }
    let expected_key_id = cfg.signing_key.key_id();
    if envelope.key_id != expected_key_id {
        return Err(StoreError::SealInvalid(
            "snapshot sealing key_id mismatch".to_owned(),
        ));
    }
    if envelope.generation == 0 {
        return Err(StoreError::SealInvalid(
            "snapshot generation must be >= 1".to_owned(),
        ));
    }
    let hwm_behind = match hwm_opt {
        Some(hwm) if envelope.generation == hwm.generation => {
            if sha256_hex(raw_bytes) != hwm.snapshot_sha256 {
                return Err(StoreError::SealInvalid(
                    "snapshot digest mismatch against signed high-water mark".to_owned(),
                ));
            }
            false
        }
        Some(hwm) if envelope.generation < hwm.generation => {
            return Err(StoreError::Rollback(format!(
                "snapshot generation {} is older than high-water mark {}",
                envelope.generation, hwm.generation
            )));
        }
        // A save writes the snapshot before its mark, so a crash between the two leaves the
        // snapshot exactly one generation ahead; the seal still has to open below.
        Some(hwm) if hwm.generation.checked_add(1) == Some(envelope.generation) => true,
        None if envelope.generation == 1 => true,
        Some(hwm) => {
            return Err(StoreError::SealInvalid(format!(
                "snapshot generation {} is ahead of high-water mark {}",
                envelope.generation, hwm.generation
            )));
        }
        None => {
            return Err(StoreError::Rollback(
                "signed high-water mark missing for sealed snapshot".to_owned(),
            ));
        }
    };

    let sealing_key = cfg
        .sealing_key
        .as_ref()
        .ok_or_else(|| StoreError::SealInvalid("snapshot sealing key missing".to_owned()))?;
    let aad = snapshot_aad(
        &envelope.key_id,
        envelope.schema_version,
        envelope.generation,
    );
    let plaintext = Zeroizing::new(
        open_token(
            sealing_key,
            SNAPSHOT_SEAL_DOMAIN,
            aad.as_bytes(),
            &envelope.sealed_payload,
        )
        .map_err(|e| StoreError::SealInvalid(format!("unseal snapshot payload: {e}")))?,
    );
    let snap: PersistedDaemonSnapshot = serde_json::from_slice(&plaintext)
        .map_err(|e| StoreError::Codec(format!("decode unsealed snapshot JSON: {e}")))?;
    if snap.schema_version != SNAPSHOT_SCHEMA_VERSION {
        return Err(StoreError::Codec(format!(
            "inner snapshot schema_version {} mismatches envelope {}",
            snap.schema_version, envelope.schema_version
        )));
    }
    if hwm_behind && !cfg.read_only {
        write_hwm(cfg, envelope.generation, raw_bytes)?;
    }
    gen_tracker.store(envelope.generation, Ordering::Release);
    Ok(snap)
}

fn write_hwm(
    cfg: &SnapshotSealConfig,
    generation: u64,
    envelope_bytes: &[u8],
) -> Result<(), StoreError> {
    let key_id = cfg.signing_key.key_id().to_owned();
    let snapshot_sha256 = sha256_hex(envelope_bytes);
    let payload = hwm_signing_payload(
        &key_id,
        generation,
        SNAPSHOT_SCHEMA_VERSION,
        &snapshot_sha256,
    );
    let hwm = SnapshotHwm {
        key_id,
        generation,
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        snapshot_sha256,
        signature: cfg
            .signing_key
            .sign_bytes(SNAPSHOT_HWM_DOMAIN, payload.as_bytes()),
    };
    let hwm_bytes =
        serde_json::to_vec_pretty(&hwm).map_err(|e| StoreError::Codec(e.to_string()))?;
    atomic_write_private(&cfg.hwm_path, &hwm_bytes).map_err(|detail| StoreError::Io {
        path: redact_path_label(&cfg.hwm_path),
        detail,
    })
}

/// Plaintext state may carry any extra top-level key, so only the envelope's own format tag or
/// sealed payload marks a file as sealed.
fn looks_like_sealed_envelope(value: &serde_json::Value) -> bool {
    value.get("format").and_then(serde_json::Value::as_str) == Some(SEALED_SNAPSHOT_FORMAT)
        || value.get("sealed_payload").is_some()
}

fn read_and_verify_hwm(
    hwm_path: &Path,
    signing_key: &SigningKeypair,
) -> Result<Option<SnapshotHwm>, StoreError> {
    let raw = match read_bounded_nofollow(hwm_path, max_hwm_bytes()?) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(StoreError::Io {
                path: redact_path_label(hwm_path),
                detail: err.to_string(),
            });
        }
    };
    let hwm: SnapshotHwm = serde_json::from_slice(&raw).map_err(|err| {
        StoreError::SealInvalid(format!("corrupt snapshot high-water mark JSON: {err}"))
    })?;
    if hwm.key_id != signing_key.key_id() {
        return Err(StoreError::SealInvalid(
            "snapshot high-water mark key_id mismatch".to_owned(),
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
        hwm.generation,
        hwm.schema_version,
        &hwm.snapshot_sha256,
    );
    verify_bytes(
        &signing_key.public_key_b64(),
        SNAPSHOT_HWM_DOMAIN,
        payload.as_bytes(),
        &hwm.signature,
    )
    .map_err(|e| {
        StoreError::SealInvalid(format!("snapshot high-water mark signature invalid: {e}"))
    })?;
    Ok(Some(hwm))
}

fn snapshot_aad(key_id: &str, schema_version: u32, generation: u64) -> String {
    format!("{SEALED_SNAPSHOT_FORMAT}|{key_id}|{schema_version}|{generation}")
}

fn hwm_signing_payload(
    key_id: &str,
    generation: u64,
    schema_version: u32,
    snapshot_sha256: &str,
) -> String {
    format!("grdr-snapshot-hwm-v1|{key_id}|{generation}|{schema_version}|{snapshot_sha256}")
}
