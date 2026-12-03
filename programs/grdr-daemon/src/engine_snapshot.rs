// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Encrypted `engine.snapshot` persistence with monotonic signed HWM, control-plane
//! `snapshot_sync`/`trust_keys_sync` spawn sequencing, and bounded `findings-spool.jsonl` sinks.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use grdr_crypto::{SigningKeypair, open_token, seal_token, sha256_hex, verify_bytes};
use grdr_model::{KeyPurpose, SigningKeypairExt as _, TrustedKeyInfo, keys_without_kernel_object};
use grdr_peer_os::fs_open::{
    OpenNofollowAccess, check_no_ancestor_symlinks, open_nofollow_dir, open_nofollow_file,
    verify_open_dir_trust, verify_open_file_trust,
};
use grdr_store_local::daemon_codecs::encode_pack_json;
use grdr_store_local::fs_hardening::{
    atomic_write_private_in_verified_dir, is_symlink_or_reparse, open_nofollow_append_create,
    redact_path_label,
};
use grdr_wire::messages::EngineAuthoredRecord;
use serde::{Deserialize, Serialize};

use crate::dir_guard::{ensure_dir_secure, scrub_p8_json_bytes};
use crate::intel_packs::sync_org_intel_packs;
use crate::state::DaemonState;
use crate::supervisor::SupervisedChild;

const ENGINE_STATE_SUBDIR: &str = "engine-state";
const SNAPSHOT_FILE_NAME: &str = "engine.snapshot";
const SNAPSHOT_HWM_FILE_NAME: &str = "engine-snapshot-hwm.sig";
const COMPILED_DOWN_FILE_NAME: &str = "compiled-down.json";
const FINDINGS_LOG_FILE_NAME: &str = "findings-spool.jsonl";
const FINDINGS_ROTATED_1: &str = "findings-spool.jsonl.1";
const FINDINGS_ROTATED_2: &str = "findings-spool.jsonl.2";
const SNAPSHOT_AEAD_DOMAIN: &str = "grdr.daemon.engine-snapshot.v2";
const SNAPSHOT_HWM_DOMAIN: &str = "grdr.daemon.engine-snapshot-hwm.v1";
const SNAPSHOT_MAC_KEY_DOMAIN: &str = "grdr.daemon.engine-snapshot-mac.v1";
const SNAPSHOT_FILE_PREFIX: &str = "grdrsnap1:";
const ENGINE_CMD_SNAPSHOT_SYNC: &str = "snapshot_sync";
const ENGINE_CMD_SNAPSHOT_EXPORT: &str = "snapshot_export";
const ENGINE_CMD_TRUST_KEYS_SYNC: &str = "trust_keys_sync";
const MAX_SNAPSHOT_FILE_BYTES: u64 = 1024 * 1024;
const MAX_HWM_FILE_BYTES: u64 = 16 * 1024;
const MAX_FINDING_LINE_BYTES: usize = 64 * 1024;
const MAX_FINDINGS_LOG_BYTES: u64 = 2 * 1024 * 1024;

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
    plaintext_snapshot_json: &[u8],
) -> Result<(), String> {
    let eng_dir = engine_state_dir(state_dir);
    ensure_dir_secure(data_dir, false)?;
    ensure_dir_secure(&eng_dir, false)?;

    let prev_hwm = read_and_verify_hwm(data_dir, signing_key, device_id)?;
    let next_seq = prev_hwm.as_ref().map_or(1, |h| h.seq.saturating_add(1));
    let aad = format!("{device_id}\0{epoch}\0{next_seq}");
    let aead_key = signing_key.derive_aead_key(SNAPSHOT_AEAD_DOMAIN);
    let token = seal_token(
        &aead_key,
        SNAPSHOT_AEAD_DOMAIN,
        aad.as_bytes(),
        plaintext_snapshot_json,
    )
    .map_err(|err| format!("seal engine.snapshot failed: {err}"))?;
    let body = format!("{SNAPSHOT_FILE_PREFIX}{epoch}:{next_seq}:{token}");
    let snapshot_sha256 = sha256_hex(body.as_bytes());

    let snap_path = eng_dir.join(SNAPSHOT_FILE_NAME);
    atomic_write_private_in_verified_dir(&snap_path, body.as_bytes())?;

    let hwm_msg = format!("{device_id}\0{epoch}\0{next_seq}\0{snapshot_sha256}");
    let hwm = EngineSnapshotHwm {
        device_id: device_id.to_owned(),
        epoch,
        seq: next_seq,
        snapshot_sha256,
        signature: signing_key.sign_bytes(SNAPSHOT_HWM_DOMAIN, hwm_msg.as_bytes()),
    };
    let hwm_json = serde_json::to_vec(&hwm).map_err(|e| format!("serialize snapshot HWM: {e}"))?;
    atomic_write_private_in_verified_dir(&data_dir.join(SNAPSHOT_HWM_FILE_NAME), &hwm_json)
}

pub(crate) fn load_encrypted_engine_snapshot(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    device_id: &str,
) -> Result<Option<serde_json::Value>, String> {
    let eng_dir = engine_state_dir(state_dir);
    verify_private_dir_if_exists(data_dir)?;
    verify_private_dir_if_exists(&eng_dir)?;

    let hwm_opt = read_and_verify_hwm(data_dir, signing_key, device_id)?;
    let snap_path = eng_dir.join(SNAPSHOT_FILE_NAME);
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

    let raw = read_verified_private_text(&snap_path, MAX_SNAPSHOT_FILE_BYTES)?;
    let (epoch, seq, token) = parse_snapshot_wire_line(&raw)?;
    if let Some(hwm) = hwm_opt {
        if epoch < hwm.epoch || (epoch == hwm.epoch && seq < hwm.seq) {
            return Err(format!(
                "GRDR-DAEM-0001: engine.snapshot rollback rejected ({epoch}:{seq} < {}:{})",
                hwm.epoch, hwm.seq
            ));
        }
        if epoch == hwm.epoch && seq == hwm.seq && sha256_hex(raw.as_bytes()) != hwm.snapshot_sha256
        {
            return Err(
                "GRDR-DAEM-0001: engine.snapshot hash mismatch against signed HWM".to_owned(),
            );
        }
    }

    let aad = format!("{device_id}\0{epoch}\0{seq}");
    let aead_key = signing_key.derive_aead_key(SNAPSHOT_AEAD_DOMAIN);
    let plain = open_token(&aead_key, SNAPSHOT_AEAD_DOMAIN, aad.as_bytes(), token)
        .map_err(|err| format!("GRDR-DAEM-0001: decrypt engine.snapshot failed: {err}"))?;
    let decoded: serde_json::Value = serde_json::from_slice(&plain)
        .map_err(|err| format!("GRDR-DAEM-0001: decode engine.snapshot JSON failed: {err}"))?;
    Ok(Some(decoded))
}

pub(crate) fn initialize_engine_child(
    child: &mut SupervisedChild,
    state: &DaemonState,
) -> Result<(), String> {
    let (
        data_dir,
        state_dir,
        signing_key,
        device_id,
        epoch,
        pack_blobs,
        trusted_keys,
        engine_keys,
        bundle,
    ) = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_string())?;
        let mut pack_blobs = Vec::with_capacity(guard.packs.len());
        for pack in &guard.packs {
            pack_blobs.push(encode_pack_json(pack).map_err(|e| e.to_string())?);
        }
        let bundle = crate::receipt_audit::build_bundle_frame(&guard)?;
        (
            guard.data_dir.clone(),
            guard.state_dir.clone(),
            guard.signing_key.clone(),
            guard.device_id.clone(),
            guard.epoch,
            pack_blobs,
            keys_without_kernel_object(&guard.trusted_keys),
            engine_verification_keys(&guard),
            bundle,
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

    sync_org_intel_packs(child, state, &data_dir, &trusted_keys);

    let snapshot = load_encrypted_engine_snapshot(&data_dir, &state_dir, &signing_key, &device_id)?;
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
    )
}

pub(crate) fn export_and_persist_child_snapshot(
    child: &mut SupervisedChild,
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    device_id: &str,
    epoch: u64,
) -> Result<(), String> {
    let (_, payload) = child
        .send_control_request(ENGINE_CMD_SNAPSHOT_EXPORT, Vec::new())
        .map_err(|e| e.to_string())?;
    persist_encrypted_engine_snapshot(data_dir, state_dir, signing_key, device_id, epoch, &payload)
}

pub(crate) fn sync_engine_trust_keys(state: &DaemonState) -> Result<(), String> {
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
    let mut slot = state
        .engine
        .lock()
        .map_err(|_| "engine slot lock poisoned".to_string())?;
    match slot.child.as_mut() {
        Some(child) => child
            .send_control_request(ENGINE_CMD_TRUST_KEYS_SYNC, payload)
            .map(|_| ())
            .map_err(|e| e.to_string()),
        None => Ok(()),
    }
}

pub(crate) fn persist_auxiliary_authored_record(
    data_dir: &Path,
    state_dir: &Path,
    signing_key: &SigningKeypair,
    device_id: &str,
    epoch: u64,
    rec: &EngineAuthoredRecord,
) -> Result<(), String> {
    let eng_dir = engine_state_dir(state_dir);
    match rec.record_type.as_str() {
        "engine_snapshot" => persist_encrypted_engine_snapshot(
            data_dir,
            state_dir,
            signing_key,
            device_id,
            epoch,
            &rec.payload,
        ),
        "compiled_down" => {
            ensure_dir_secure(&eng_dir, false)?;
            atomic_write_private_in_verified_dir(
                &eng_dir.join(COMPILED_DOWN_FILE_NAME),
                &rec.payload,
            )
        }
        "detection_finding" => {
            let scrubbed = scrub_p8_json_bytes(&rec.payload);
            append_finding_jsonl(&eng_dir, &scrubbed)
        }
        _ => Ok(()),
    }
}

pub(crate) fn append_daemon_finding(
    state_dir: &Path,
    finding: &grdr_model::Finding,
) -> Result<(), String> {
    let line = serde_json::to_vec(finding).map_err(|e| format!("encode finding: {e}"))?;
    let eng_dir = engine_state_dir(state_dir);
    ensure_dir_secure(&eng_dir, false)?;
    append_finding_jsonl(&eng_dir, &scrub_p8_json_bytes(&line))
}

fn append_finding_jsonl(eng_dir: &Path, payload: &[u8]) -> Result<(), String> {
    if payload.is_empty() || payload.len() > MAX_FINDING_LINE_BYTES {
        return Err("finding payload empty or exceeds 64 KiB cap".to_owned());
    }
    if payload.contains(&b'\n') || payload.contains(&b'\r') {
        return Err("finding payload contains disallowed newline byte".to_owned());
    }
    ensure_dir_secure(eng_dir, false)?;
    let path = eng_dir.join(FINDINGS_LOG_FILE_NAME);
    check_no_ancestor_symlinks(&path).map_err(|e| e.to_string())?;
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            return Err(format!(
                "refusing symlink or non-regular file at {}",
                redact_path_label(&path)
            ));
        }
        if meta.len() >= MAX_FINDINGS_LOG_BYTES {
            let r1 = eng_dir.join(FINDINGS_ROTATED_1);
            let r2 = eng_dir.join(FINDINGS_ROTATED_2);
            check_no_ancestor_symlinks(&r1).map_err(|e| e.to_string())?;
            check_no_ancestor_symlinks(&r2).map_err(|e| e.to_string())?;
            match std::fs::symlink_metadata(&r1) {
                Ok(r1_meta) => {
                    if is_symlink_or_reparse(&r1_meta) || !r1_meta.is_file() {
                        return Err(format!(
                            "refusing symlink or non-regular rotated log at {}",
                            redact_path_label(&r1)
                        ));
                    }
                    std::fs::rename(&r1, &r2).map_err(|e| format!("rotate finding log .2: {e}"))?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(format!(
                        "stat rotated log {}: {err}",
                        redact_path_label(&r1)
                    ));
                }
            }
            if let Ok(r2_meta) = std::fs::symlink_metadata(&r2)
                && (is_symlink_or_reparse(&r2_meta) || !r2_meta.is_file())
            {
                return Err(format!(
                    "refusing symlink or non-regular rotated log at {}",
                    redact_path_label(&r2)
                ));
            }
            std::fs::rename(&path, &r1).map_err(|e| format!("rotate finding log .1: {e}"))?;
        }
    }
    let mut file =
        open_nofollow_append_create(&path).map_err(|e| format!("open findings log: {e}"))?;
    file.write_all(payload)
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|e| format!("write finding entry: {e}"))
}

pub(crate) fn verify_private_dir_if_exists(dir: &Path) -> Result<(), String> {
    check_no_ancestor_symlinks(dir)
        .map_err(|e| format!("unsafe path {}: {e}", redact_path_label(dir)))?;
    match std::fs::symlink_metadata(dir) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("stat dir {}: {err}", redact_path_label(dir))),
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!(
                    "refusing symlink or non-dir at {}",
                    redact_path_label(dir)
                ));
            }
        }
    }
    let handle =
        open_nofollow_dir(dir).map_err(|e| format!("open dir {}: {e}", redact_path_label(dir)))?;
    verify_open_dir_trust(&handle, dir, false)
        .map_err(|e| format!("untrusted dir {}: {e}", redact_path_label(dir)))
}

pub(crate) fn read_verified_private_text(path: &Path, max_bytes: u64) -> Result<String, String> {
    let mut file = open_nofollow_file(path, OpenNofollowAccess::ReadOnly, 0o600)
        .map_err(|e| format!("open {}: {e}", redact_path_label(path)))?;
    verify_open_file_trust(&file, false)
        .map_err(|e| format!("trust check {}: {e}", redact_path_label(path)))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("metadata {}: {e}", redact_path_label(path)))?;
    if meta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds {} byte cap",
            redact_path_label(path),
            max_bytes
        ));
    }
    let mut buf = String::new();
    (&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_string(&mut buf)
        .map_err(|e| format!("read {}: {e}", redact_path_label(path)))?;
    if u64::try_from(buf.len()).map_or(true, |len| len > max_bytes) {
        return Err(format!(
            "file {} grew past the {} byte cap while reading",
            redact_path_label(path),
            max_bytes
        ));
    }
    Ok(buf)
}

fn read_and_verify_hwm(
    data_dir: &Path,
    signing_key: &SigningKeypair,
    device_id: &str,
) -> Result<Option<EngineSnapshotHwm>, String> {
    let hwm_path = data_dir.join(SNAPSHOT_HWM_FILE_NAME);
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
    let raw = read_verified_private_text(&hwm_path, MAX_HWM_FILE_BYTES)?;
    let hwm: EngineSnapshotHwm = serde_json::from_str(&raw)
        .map_err(|e| format!("GRDR-DAEM-0001: corrupt snapshot HWM JSON: {e}"))?;
    if hwm.device_id != device_id {
        return Err("GRDR-DAEM-0001: snapshot HWM device_id mismatch".to_owned());
    }
    let msg = format!(
        "{}\0{}\0{}\0{}",
        hwm.device_id, hwm.epoch, hwm.seq, hwm.snapshot_sha256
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

fn parse_snapshot_wire_line(raw: &str) -> Result<(u64, u64, &str), String> {
    let rest = raw
        .trim()
        .strip_prefix(SNAPSHOT_FILE_PREFIX)
        .ok_or_else(|| "GRDR-DAEM-0001: engine.snapshot missing grdrsnap1 prefix".to_owned())?;
    let (epoch_str, after_epoch) = rest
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
    Ok((epoch, seq, token))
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
