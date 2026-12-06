// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Authenticated snapshot sealing, monotonic generation tracking, and signed high-water mark verification.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_crypto::{
    AeadKey, SigningKeypair, Zeroizing, encode_lower_hex, fill_random, open_token, seal_token,
    sha256_hex,
};
use serde::{Deserialize, Serialize};

use crate::fs_hardening::{
    atomic_write_private, is_symlink_or_reparse, read_bounded_nofollow, redact_path_label,
};
use crate::snapshot_hwm::{SnapshotHwm, is_valid_lineage_id, read_and_verify_hwm, write_hwm};
pub use crate::snapshot_hwm::{VerifiedSnapshotHwm, max_hwm_bytes, read_verified_snapshot_hwm};
use crate::{PersistedDaemonSnapshot, SNAPSHOT_SCHEMA_VERSION, StoreError};

pub const CODE_STORE_SEAL_INVALID: &str = "GRDR-LSTORE-0017";
pub const CODE_STORE_MISSING_SEAL: &str = "GRDR-LSTORE-0018";
pub const CODE_STORE_ROLLBACK: &str = "GRDR-LSTORE-0019";

const SEALED_SNAPSHOT_FORMAT: &str = "grdr-sealed-snapshot-v1";
const SNAPSHOT_SEAL_DOMAIN: &str = "grdr.local.snapshot.seal.v1";
const LINEAGE_NONCE_BYTES: usize = 16;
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
    lineage_id: String,
    generation: u64,
    sealed_payload: String,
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
    lineage_tracker: &Mutex<Option<String>>,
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
    open_verified_envelope(&raw, envelope, hwm_opt, cfg, gen_tracker, lineage_tracker).map(Some)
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
    lineage_tracker: &Mutex<Option<String>>,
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
    let hwm_opt = read_and_verify_hwm(&cfg.hwm_path, &cfg.signing_key)?;
    let disk_gen = hwm_opt.as_ref().map_or(0, |hwm| hwm.generation);
    let current_gen = disk_gen.max(gen_tracker.load(Ordering::Acquire));
    let next_gen = current_gen
        .checked_add(1)
        .ok_or_else(|| StoreError::Rollback("snapshot generation counter overflow".to_owned()))?;
    let lineage_id = resolve_save_lineage(hwm_opt, lineage_tracker)?;

    let sealing_key = cfg
        .sealing_key
        .as_ref()
        .ok_or_else(|| StoreError::Key("snapshot sealing key unavailable".to_owned()))?;
    let plaintext = Zeroizing::new(
        serde_json::to_vec_pretty(snapshot).map_err(|e| StoreError::Codec(e.to_string()))?,
    );
    let key_id = cfg.signing_key.key_id().to_owned();
    let aad = snapshot_aad(&key_id, &lineage_id, SNAPSHOT_SCHEMA_VERSION, next_gen);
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
        lineage_id: lineage_id.clone(),
        generation: next_gen,
        sealed_payload,
    };
    let envelope_bytes =
        serde_json::to_vec_pretty(&envelope).map_err(|e| StoreError::Codec(e.to_string()))?;

    atomic_write_private(snapshot_path, &envelope_bytes).map_err(|detail| StoreError::Io {
        path: redact_path_label(snapshot_path),
        detail,
    })?;
    write_hwm(
        cfg,
        &lineage_id,
        next_gen,
        &envelope_bytes,
        snapshot.last_state_reset_id.as_deref(),
    )?;
    *lineage_tracker
        .lock()
        .map_err(|_| StoreError::Codec("snapshot lineage lock poisoned".to_owned()))? =
        Some(lineage_id);
    gen_tracker.store(next_gen, Ordering::Release);
    Ok(())
}

fn open_verified_envelope(
    raw_bytes: &[u8],
    envelope: SealedSnapshotEnvelope,
    hwm_opt: Option<SnapshotHwm>,
    cfg: &SnapshotSealConfig,
    gen_tracker: &AtomicU64,
    lineage_tracker: &Mutex<Option<String>>,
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
    if !is_valid_lineage_id(&envelope.lineage_id) {
        return Err(StoreError::SealInvalid(
            "snapshot envelope lineage_id invalid".to_owned(),
        ));
    }
    if envelope.generation == 0 {
        return Err(StoreError::SealInvalid(
            "snapshot generation must be >= 1".to_owned(),
        ));
    }
    let expected_lineage = lineage_tracker
        .lock()
        .map_err(|_| StoreError::Codec("snapshot lineage lock poisoned".to_owned()))?
        .clone();
    let hwm_behind = match hwm_opt {
        Some(hwm) if envelope.generation == hwm.generation => {
            if sha256_hex(raw_bytes) != hwm.snapshot_sha256 {
                return Err(StoreError::SealInvalid(
                    "snapshot digest mismatch against signed high-water mark".to_owned(),
                ));
            }
            if envelope.lineage_id != hwm.lineage_id {
                return Err(StoreError::Rollback(format!(
                    "snapshot lineage `{}` does not match signed high-water mark lineage `{}`",
                    envelope.lineage_id, hwm.lineage_id
                )));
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
        // snapshot one generation ahead in the same lineage; the seal still has to open below.
        Some(hwm) if hwm.generation.checked_add(1) == Some(envelope.generation) => {
            if envelope.lineage_id != hwm.lineage_id {
                return Err(StoreError::Rollback(format!(
                    "snapshot lineage `{}` does not match signed high-water mark lineage `{}`",
                    envelope.lineage_id, hwm.lineage_id
                )));
            }
            true
        }
        None if envelope.generation == 1 => {
            if expected_lineage
                .as_deref()
                .is_some_and(|expected| expected != envelope.lineage_id)
            {
                return Err(StoreError::Rollback(
                    "unmarked snapshot lineage does not match active store lineage".to_owned(),
                ));
            }
            true
        }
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
        &envelope.lineage_id,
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
        write_hwm(
            cfg,
            &envelope.lineage_id,
            envelope.generation,
            raw_bytes,
            snap.last_state_reset_id.as_deref(),
        )?;
    }
    *lineage_tracker
        .lock()
        .map_err(|_| StoreError::Codec("snapshot lineage lock poisoned".to_owned()))? =
        Some(envelope.lineage_id);
    gen_tracker.store(envelope.generation, Ordering::Release);
    Ok(snap)
}

/// Plaintext state may carry any extra top-level key, so only the envelope's own format tag or
/// sealed payload marks a file as sealed.
fn looks_like_sealed_envelope(value: &serde_json::Value) -> bool {
    value.get("format").and_then(serde_json::Value::as_str) == Some(SEALED_SNAPSHOT_FORMAT)
        || value.get("sealed_payload").is_some()
}

fn resolve_save_lineage(
    hwm_opt: Option<SnapshotHwm>,
    lineage_tracker: &Mutex<Option<String>>,
) -> Result<String, StoreError> {
    if let Some(hwm) = hwm_opt {
        return Ok(hwm.lineage_id);
    }
    let tracked = lineage_tracker
        .lock()
        .map_err(|_| StoreError::Codec("snapshot lineage lock poisoned".to_owned()))?
        .clone();
    match tracked {
        Some(existing) => Ok(existing),
        None => generate_lineage_id(),
    }
}

fn generate_lineage_id() -> Result<String, StoreError> {
    let mut raw = [0u8; LINEAGE_NONCE_BYTES];
    fill_random(&mut raw)
        .map_err(|e| StoreError::Key(format!("generate snapshot lineage id: {e}")))?;
    Ok(encode_lower_hex(&raw))
}

fn snapshot_aad(key_id: &str, lineage_id: &str, schema_version: u32, generation: u64) -> String {
    format!("{SEALED_SNAPSHOT_FORMAT}|{key_id}|{lineage_id}|{schema_version}|{generation}")
}
