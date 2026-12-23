// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Encrypted `engine.snapshot` persistence with monotonic signed HWM and control-plane
//! `snapshot_sync`/`trust_keys_sync` spawn sequencing.

use std::path::{Path, PathBuf};

use grdr_crypto::{
    SigningKeypair, encode_lower_hex, open_token, random_bytes_16, seal_token, sha256_hex,
    verify_bytes,
};
use grdr_model::{KeyPurpose, SigningKeypairExt as _, TrustedKeyInfo, keys_without_kernel_object};
use grdr_peer_os::fs_open::check_no_ancestor_symlinks;
use grdr_store_local::daemon_codecs::encode_pack_json;
use grdr_store_local::fs_hardening::{
    atomic_write_private_in_verified_dir_with_sync, is_symlink_or_reparse, redact_path_label,
};
use grdr_wire::messages::EngineAuthoredRecord;
use serde::{Deserialize, Serialize};

use crate::dir_guard::{DirTrust, ensure_data_dir_for_state, ensure_dir_secure};
pub(crate) use crate::dir_guard::{read_verified_private_text, verify_private_dir_if_exists};
pub(crate) use crate::engine_findings::append_daemon_finding;
use crate::intel_packs::sync_org_intel_packs;
use crate::p8_scrub::scrub_p8_json_bytes;
use crate::state::{DaemonData, DaemonState};
use crate::supervisor::child_link::ChildLink;

const ENGINE_STATE_SUBDIR: &str = "engine-state";
pub(crate) const ENGINE_SNAPSHOT_FILE: &str = "engine.snapshot";
pub(crate) const ENGINE_SNAPSHOT_HWM_FILE: &str = "engine-snapshot-hwm.sig";
const COMPILED_DOWN_FILE_NAME: &str = "compiled-down.json";
const SNAPSHOT_AEAD_DOMAIN: &str = "grdr.daemon.engine-snapshot.v2";
const SNAPSHOT_HWM_DOMAIN: &str = "grdr.daemon.engine-snapshot-hwm.v1";
const SNAPSHOT_MAC_KEY_DOMAIN: &str = "grdr.daemon.engine-snapshot-mac.v1";
const SNAPSHOT_FILE_PREFIX: &str = "grdrsnap1:";
const ENGINE_CMD_SNAPSHOT_SYNC: &str = "snapshot_sync";
const ENGINE_CMD_SNAPSHOT_EXPORT: &str = "snapshot_export";
const ENGINE_CMD_TRUST_KEYS_SYNC: &str = "trust_keys_sync";
const MAX_SNAPSHOT_FILE_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_HWM_FILE_BYTES: u64 = 16 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct SnapshotRestoreWire {
    snapshot_key_hex: String,
    pack_blobs: Vec<Vec<u8>>,
    trusted_keys: Vec<TrustedKeyInfo>,
    enforce_pack_signatures: bool,
    snapshot: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct TrustKeysSyncWire {
    trusted_keys: Vec<TrustedKeyInfo>,
    enforce_signatures: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EngineSnapshotHwm {
    device_id: String,
    lineage_id: String,
    epoch: u64,
    seq: u64,
    snapshot_sha256: String,
    signature: String,
}

#[must_use]
pub(crate) fn engine_state_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(ENGINE_STATE_SUBDIR)
}

pub(crate) fn derive_snapshot_mac_key_hex(signing_key: &SigningKeypair) -> String {
    let raw = signing_key.sign_bytes(SNAPSHOT_MAC_KEY_DOMAIN, b"engine-snapshot-mac");
    let mut digest = sha256_hex(raw.as_bytes());
    if digest.bytes().all(|b| b == b'0') {
        digest.replace_range(..2, "01");
    }
    digest
}

pub(crate) fn persist_encrypted_engine_snapshot(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    device_id: &str,
    epoch: u64,
    dir_trust: DirTrust,
    plaintext_snapshot_json: &[u8],
) -> Result<(), String> {
    persist_encrypted_engine_snapshot_with_sync(
        data_dir,
        state_dir,
        signing_key,
        device_id,
        epoch,
        dir_trust,
        plaintext_snapshot_json,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_encrypted_engine_snapshot_with_sync(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    device_id: &str,
    epoch: u64,
    dir_trust: DirTrust,
    plaintext_snapshot_json: &[u8],
    fsync: bool,
) -> Result<(), String> {
    let eng_dir = engine_state_dir(state_dir);
    ensure_data_dir_for_state(data_dir, state_dir, dir_trust)?;
    ensure_dir_secure(&eng_dir, false, dir_trust)?;

    let prev_hwm = read_and_verify_hwm(data_dir, signing_key, device_id, dir_trust)?;
    let lineage_id = match prev_hwm.as_ref() {
        Some(hwm) => hwm.lineage_id.clone(),
        None => encode_lower_hex(
            &random_bytes_16()
                .map_err(|e| format!("generate engine snapshot lineage id failed: {e}"))?,
        ),
    };
    let next_seq = prev_hwm.as_ref().map_or(1, |h| h.seq.saturating_add(1));
    let aad = format!("{device_id}\0{lineage_id}\0{epoch}\0{next_seq}");
    let aead_key = signing_key.derive_aead_key(SNAPSHOT_AEAD_DOMAIN);
    let token = seal_token(
        &aead_key,
        SNAPSHOT_AEAD_DOMAIN,
        aad.as_bytes(),
        plaintext_snapshot_json,
    )
    .map_err(|err| format!("seal engine.snapshot failed: {err}"))?;
    let body = format!("{SNAPSHOT_FILE_PREFIX}{lineage_id}:{epoch}:{next_seq}:{token}");
    let snapshot_sha256 = sha256_hex(body.as_bytes());

    let snap_path = eng_dir.join(ENGINE_SNAPSHOT_FILE);
    atomic_write_private_in_verified_dir_with_sync(&snap_path, body.as_bytes(), fsync)?;

    let hwm_msg = format!("{device_id}\0{lineage_id}\0{epoch}\0{next_seq}\0{snapshot_sha256}");
    let hwm = EngineSnapshotHwm {
        device_id: device_id.to_owned(),
        lineage_id,
        epoch,
        seq: next_seq,
        snapshot_sha256,
        signature: signing_key.sign_bytes(SNAPSHOT_HWM_DOMAIN, hwm_msg.as_bytes()),
    };
    let hwm_json = serde_json::to_vec(&hwm).map_err(|e| format!("serialize snapshot HWM: {e}"))?;
    atomic_write_private_in_verified_dir_with_sync(
        &data_dir.join(ENGINE_SNAPSHOT_HWM_FILE),
        &hwm_json,
        fsync,
    )
}

pub(crate) fn load_encrypted_engine_snapshot(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    device_id: &str,
    dir_trust: DirTrust,
) -> Result<Option<serde_json::Value>, String> {
    let eng_dir = engine_state_dir(state_dir);
    verify_private_dir_if_exists(data_dir, dir_trust)?;
    verify_private_dir_if_exists(&eng_dir, dir_trust)?;

    let hwm_opt = read_and_verify_hwm(data_dir, signing_key, device_id, dir_trust)?;
    let snap_path = eng_dir.join(ENGINE_SNAPSHOT_FILE);
    check_no_ancestor_symlinks(&snap_path).map_err(|e| {
        format!(
            "unsafe snapshot path {}: {e}",
            redact_path_label(&snap_path)
        )
    })?;
    match std::fs::symlink_metadata(&snap_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if hwm_opt.is_some() {
                return Err(
                    "GRDR-DAEM-0001: engine.snapshot missing while signed HWM exists (rollback refused)"
                        .to_owned(),
                );
            }
            return Ok(None);
        }
        Err(err) => {
            return Err(format!("stat {}: {err}", redact_path_label(&snap_path)));
        }
        Ok(meta) => {
            if is_symlink_or_reparse(&meta)
                || !meta.is_file()
                || meta.len() > MAX_SNAPSHOT_FILE_BYTES
            {
                return Err(format!(
                    "GRDR-DAEM-0001: invalid or oversized engine.snapshot at {}",
                    redact_path_label(&snap_path)
                ));
            }
        }
    }

    let raw = read_verified_private_text(&snap_path, MAX_SNAPSHOT_FILE_BYTES, dir_trust)?;
    let (lineage_id, epoch, seq, token) = parse_snapshot_wire_line(&raw)?;
    let restorable = match hwm_opt {
        Some(hwm) => {
            if lineage_id != hwm.lineage_id {
                return Err(
                    "GRDR-DAEM-0001: engine.snapshot lineage mismatch against signed HWM (rollback refused)"
                        .to_owned(),
                );
            }
            if epoch < hwm.epoch || (epoch == hwm.epoch && seq < hwm.seq) {
                return Err(format!(
                    "GRDR-DAEM-0001: engine.snapshot rollback rejected ({epoch}:{seq} < {}:{})",
                    hwm.epoch, hwm.seq
                ));
            }
            if epoch == hwm.epoch
                && seq == hwm.seq
                && sha256_hex(raw.as_bytes()) != hwm.snapshot_sha256
            {
                return Err(
                    "GRDR-DAEM-0001: engine.snapshot hash mismatch against signed HWM".to_owned(),
                );
            }
            if seq != hwm.seq && hwm.seq.checked_add(1) != Some(seq) {
                return Err(format!(
                    "GRDR-DAEM-0001: engine.snapshot sequence {seq} ahead of signed HWM {}",
                    hwm.seq
                ));
            }
            true
        }
        // A crash between the first save and its mark leaves sequence 1 alone, and so does a first
        // snapshot put back after its later marks were deleted. Neither is restored: the engine
        // rebuilds its state, as when both files are gone. Its seal must still open below.
        None if seq == 1 => false,
        None => {
            return Err(
                "GRDR-DAEM-0001: engine.snapshot present without its signed HWM (rollback refused)"
                    .to_owned(),
            );
        }
    };

    let aad = format!("{device_id}\0{lineage_id}\0{epoch}\0{seq}");
    let aead_key = signing_key.derive_aead_key(SNAPSHOT_AEAD_DOMAIN);
    let plain = open_token(&aead_key, SNAPSHOT_AEAD_DOMAIN, aad.as_bytes(), token)
        .map_err(|err| format!("GRDR-DAEM-0001: decrypt engine.snapshot failed: {err}"))?;
    let decoded: serde_json::Value = serde_json::from_slice(&plain)
        .map_err(|err| format!("GRDR-DAEM-0001: decode engine.snapshot JSON failed: {err}"))?;
    Ok(restorable.then_some(decoded))
}

pub(crate) fn initialize_engine_child(
    child: &ChildLink,
    state: &DaemonState,
) -> Result<(), String> {
    let (signing_key, device_id, epoch, pack_blobs, engine_keys, bundle, in_recovery) = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_string())?;
        let in_recovery = guard.lifecycle.is_recovery();
        let mut pack_blobs = Vec::with_capacity(guard.packs.len());
        for pack in &guard.packs {
            pack_blobs.push(encode_pack_json(pack).map_err(|e| e.to_string())?);
        }
        let bundle = crate::receipt_audit::build_bundle_frame(&guard)?;
        (
            guard.signing_key.clone(),
            guard.device_id.clone(),
            guard.epoch,
            pack_blobs,
            if in_recovery {
                Vec::new()
            } else {
                engine_verification_keys(&guard)
            },
            bundle,
            in_recovery,
        )
    };

    let trust_payload = serde_json::to_vec(&TrustKeysSyncWire {
        trusted_keys: engine_keys.clone(),
        enforce_signatures: true,
    })
    .map_err(|e| format!("encode trust_keys_sync: {e}"))?;
    child
        .send_control_request(ENGINE_CMD_TRUST_KEYS_SYNC, trust_payload)
        .map_err(|e| e.to_string())?;

    if in_recovery {
        child.send_bundle(bundle).map_err(|e| e.to_string())?;
        child.bundle().record_confirmed();
        return Ok(());
    }

    sync_org_intel_packs(child, state);

    let (data_dir, state_dir, dir_trust, trusted_keys) = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_string())?;
        (
            guard.data_dir.clone(),
            guard.state_dir.clone(),
            guard.dir_trust,
            keys_without_kernel_object(&guard.trusted_keys),
        )
    };
    crate::catalogue_packs::sync_catalogue_packs(child, state, &data_dir, &trusted_keys, dir_trust);
    let snapshot =
        load_encrypted_engine_snapshot(&data_dir, &state_dir, &signing_key, &device_id, dir_trust)?;
    let restore_env = SnapshotRestoreWire {
        snapshot_key_hex: derive_snapshot_mac_key_hex(&signing_key),
        pack_blobs,
        trusted_keys: engine_keys,
        enforce_pack_signatures: true,
        snapshot,
    };
    let encoded =
        serde_json::to_vec(&restore_env).map_err(|e| format!("encode snapshot_sync: {e}"))?;
    child
        .send_control_request(ENGINE_CMD_SNAPSHOT_SYNC, encoded)
        .map_err(|e| e.to_string())?;

    child.send_bundle(bundle).map_err(|e| e.to_string())?;
    export_and_persist_child_snapshot(
        child,
        &data_dir,
        &state_dir,
        &signing_key,
        &device_id,
        epoch,
        dir_trust,
    )?;
    child.bundle().record_confirmed();
    Ok(())
}

pub(crate) fn export_and_persist_child_snapshot(
    child: &ChildLink,
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    device_id: &str,
    epoch: u64,
    dir_trust: DirTrust,
) -> Result<(), String> {
    let (_, payload) = child
        .send_control_request(ENGINE_CMD_SNAPSHOT_EXPORT, Vec::new())
        .map_err(|e| e.to_string())?;
    persist_encrypted_engine_snapshot(
        data_dir,
        state_dir,
        signing_key,
        device_id,
        epoch,
        dir_trust,
        &payload,
    )
}

pub(crate) fn sync_child_trust_keys(child: &ChildLink, state: &DaemonState) -> Result<(), String> {
    let engine_keys = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_string())?;
        engine_verification_keys(&guard)
    };
    let payload = serde_json::to_vec(&TrustKeysSyncWire {
        trusted_keys: engine_keys,
        enforce_signatures: true,
    })
    .map_err(|e| format!("encode trust_keys_sync: {e}"))?;
    child
        .send_control_request(ENGINE_CMD_TRUST_KEYS_SYNC, payload)
        .map(|_| ())
        .map_err(|e| e.to_string())?;
    crate::intel_packs::maybe_sync_org_intel_after_trust_update(child, state);
    Ok(())
}

pub(crate) fn sync_engine_trust_keys(
    state: &DaemonState,
    _order: &crate::engine_bundle::BundleOrder<'_>,
) -> Result<(), String> {
    let Some(link) = crate::child_loop::live_link(&state.engine) else {
        return Ok(());
    };
    link.bundle().record_trust_keys_owed(false);
    sync_child_trust_keys(&link, state).map_err(crate::engine_bundle::engine_update_pending)?;
    link.bundle().record_trust_keys_synced();
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn persist_auxiliary_authored_record(
    guard: &DaemonData,
    allow_snapshot_writes: bool,
    rec: &EngineAuthoredRecord,
) -> Result<(), String> {
    persist_auxiliary_authored_record_with_sync(guard, allow_snapshot_writes, rec, true)
}

pub(crate) fn persist_auxiliary_authored_record_with_sync(
    guard: &DaemonData,
    allow_snapshot_writes: bool,
    rec: &EngineAuthoredRecord,
    fsync: bool,
) -> Result<(), String> {
    let eng_dir = engine_state_dir(&guard.state_dir);
    match rec.record_type.as_str() {
        "engine_snapshot" => {
            if !allow_snapshot_writes {
                return Ok(());
            }
            persist_encrypted_engine_snapshot_with_sync(
                &guard.data_dir,
                &guard.state_dir,
                &guard.signing_key,
                &guard.device_id,
                guard.epoch,
                guard.dir_trust,
                &rec.payload,
                fsync,
            )
        }
        "compiled_down" => {
            if !allow_snapshot_writes {
                return Ok(());
            }
            ensure_dir_secure(&eng_dir, false, guard.dir_trust)?;
            atomic_write_private_in_verified_dir_with_sync(
                &eng_dir.join(COMPILED_DOWN_FILE_NAME),
                &rec.payload,
                fsync,
            )
        }
        "detection_finding" => {
            let scrubbed = scrub_p8_json_bytes(&rec.payload);
            crate::engine_findings::append_finding_jsonl(&eng_dir, guard.dir_trust, &scrubbed)
        }
        _ => Ok(()),
    }
}

fn read_and_verify_hwm(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    device_id: &str,
    dir_trust: DirTrust,
) -> Result<Option<EngineSnapshotHwm>, String> {
    let hwm_path = data_dir.join(ENGINE_SNAPSHOT_HWM_FILE);
    check_no_ancestor_symlinks(&hwm_path).map_err(|e| e.to_string())?;
    match std::fs::symlink_metadata(&hwm_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("stat HWM {}: {err}", redact_path_label(&hwm_path))),
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_file() || meta.len() > MAX_HWM_FILE_BYTES {
                return Err("GRDR-DAEM-0001: invalid or oversized snapshot HWM file".to_owned());
            }
        }
    }
    let raw = read_verified_private_text(&hwm_path, MAX_HWM_FILE_BYTES, dir_trust)?;
    let hwm: EngineSnapshotHwm = serde_json::from_str(&raw)
        .map_err(|e| format!("GRDR-DAEM-0001: corrupt snapshot HWM JSON: {e}"))?;
    if hwm.device_id != device_id {
        return Err("GRDR-DAEM-0001: snapshot HWM device_id mismatch".to_owned());
    }
    if hwm.lineage_id.is_empty() || !hwm.lineage_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("GRDR-DAEM-0001: snapshot HWM lineage_id invalid".to_owned());
    }
    let msg = format!(
        "{}\0{}\0{}\0{}\0{}",
        hwm.device_id, hwm.lineage_id, hwm.epoch, hwm.seq, hwm.snapshot_sha256
    );
    verify_bytes(
        &signing_key.public_key_b64(),
        SNAPSHOT_HWM_DOMAIN,
        msg.as_bytes(),
        &hwm.signature,
    )
    .map_err(|e| format!("GRDR-DAEM-0001: snapshot HWM signature invalid: {e}"))?;
    Ok(Some(hwm))
}

fn parse_snapshot_wire_line(raw: &str) -> Result<(&str, u64, u64, &str), String> {
    let rest = raw
        .trim()
        .strip_prefix(SNAPSHOT_FILE_PREFIX)
        .ok_or_else(|| "GRDR-DAEM-0001: engine.snapshot missing grdrsnap1 prefix".to_owned())?;
    let (lineage_id, after_lineage) = rest
        .split_once(':')
        .ok_or_else(|| "GRDR-DAEM-0001: malformed engine.snapshot lineage".to_owned())?;
    if lineage_id.is_empty() || !lineage_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("GRDR-DAEM-0001: invalid engine.snapshot lineage".to_owned());
    }
    let (epoch_str, after_epoch) = after_lineage
        .split_once(':')
        .ok_or_else(|| "GRDR-DAEM-0001: malformed engine.snapshot epoch".to_owned())?;
    let (seq_str, token) = after_epoch
        .split_once(':')
        .ok_or_else(|| "GRDR-DAEM-0001: malformed engine.snapshot seq".to_owned())?;
    let epoch = epoch_str
        .parse::<u64>()
        .map_err(|_| "GRDR-DAEM-0001: invalid engine.snapshot epoch".to_owned())?;
    let seq = seq_str
        .parse::<u64>()
        .map_err(|_| "GRDR-DAEM-0001: invalid engine.snapshot seq".to_owned())?;
    if token.is_empty() {
        return Err("GRDR-DAEM-0001: empty engine.snapshot token".to_owned());
    }
    Ok((lineage_id, epoch, seq, token))
}

fn engine_verification_keys(guard: &crate::types::DaemonData) -> Vec<TrustedKeyInfo> {
    let mut keys = keys_without_kernel_object(&guard.trusted_keys);
    keys.push(
        guard
            .signing_key
            .public_info_for(&KeyPurpose::DEVICE_SIGNED),
    );
    keys.extend(guard.grant_signer.verifier().cloned());
    keys
}

#[cfg(test)]
#[path = "engine_snapshot_tests.rs"]
mod tests;
