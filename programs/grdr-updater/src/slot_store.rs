// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Versioned A/B slot directories (`slots/{a,b}/v-<ver>/`) and Ed25519-signed `slots/active-slot.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_crypto::{SigningKeypair, verify_bytes};
use grdr_update::UpdateSlot;
use grdr_update::mirror::is_safe_relative_path;
use serde::{Deserialize, Serialize};

use crate::confine::confine_path_under_root;
use crate::error::UpdaterError;
use crate::fs_safe::{
    atomic_write_bytes, atomic_write_mode_bytes, ensure_safe_dir, path_exists_nofollow,
    read_bounded_bytes,
};
use crate::slot_journal::{SlotSnapshot, validate_sha256_hex};

pub const SLOTS_DIR: &str = "slots";
pub const ACTIVE_SLOT_POINTER_FILE: &str = "slots/active-slot.json";
pub const DEFAULT_SLOT_ENTRY_BINARY: &str = if cfg!(windows) {
    "grdr-daemon.exe"
} else {
    "grdr-daemon"
};
const ACTIVE_POINTER_DOMAIN: &str = "grdr-active-slot-pointer-v1";
pub(crate) const MAX_SLOT_BINARY_BYTES: u64 = 134_217_728;
const MAX_POINTER_BYTES: u64 = 16_384;

/// Initial image metadata resolved from the live running Guardrails executable.
pub struct InitialSlotImage {
    pub version: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ActiveSlotPointerPayload {
    active_slot: UpdateSlot,
    version: String,
    generation: u64,
    entry_rel_path: String,
    sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SignedActiveSlotPointer {
    payload: ActiveSlotPointerPayload,
    key_id: String,
    signature_b64: String,
}

#[must_use]
pub fn slot_dir_name(slot: UpdateSlot) -> &'static str {
    match slot {
        UpdateSlot::SlotA => "a",
        UpdateSlot::SlotB => "b",
    }
}

/// Normalize a slot version into a bounded safe single directory segment (`v-<sanitized>`).
pub fn versioned_slot_dir(
    state_root: &Path,
    slot: UpdateSlot,
    version: &str,
) -> Result<PathBuf, UpdaterError> {
    let trimmed = version.trim();
    if trimmed.is_empty()
        || trimmed.len() > 96
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
    {
        return Err(UpdaterError::PathUnsafe {
            detail: format!("unsafe slot version segment `{version}`"),
        });
    }
    Ok(state_root
        .join(SLOTS_DIR)
        .join(slot_dir_name(slot))
        .join(format!("v-{trimmed}")))
}

#[must_use]
pub fn legacy_slot_binary_path(state_root: &Path, slot: UpdateSlot) -> PathBuf {
    let name = match slot {
        UpdateSlot::SlotA => "slot_a.bin",
        UpdateSlot::SlotB => "slot_b.bin",
    };
    state_root.join(name)
}

pub fn entry_binary_path_for(
    state_root: &Path,
    slot: UpdateSlot,
    version: &str,
    entry_rel_path: Option<&str>,
) -> PathBuf {
    let rel = entry_rel_path.unwrap_or(DEFAULT_SLOT_ENTRY_BINARY);
    if let Ok(dir) = versioned_slot_dir(state_root, slot, version) {
        let candidate = dir.join(rel);
        if path_exists_nofollow(&candidate).unwrap_or(false) {
            return candidate;
        }
        let legacy = legacy_slot_binary_path(state_root, slot);
        if path_exists_nofollow(&legacy).unwrap_or(false) {
            return legacy;
        }
        return candidate;
    }
    legacy_slot_binary_path(state_root, slot)
}

pub fn discover_initial_slot_image() -> Result<InitialSlotImage, UpdaterError> {
    let exe_path = std::env::current_exe().map_err(|e| UpdaterError::Io {
        detail: format!("resolve current executable for slot journal init: {e}"),
    })?;
    let bytes = read_bounded_bytes(&exe_path, MAX_SLOT_BINARY_BYTES)?;
    Ok(InitialSlotImage {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        bytes,
    })
}

pub fn materialize_slot_files(
    state_root: &Path,
    slot: UpdateSlot,
    version: &str,
    files: &BTreeMap<String, (u32, Vec<u8>)>,
) -> Result<PathBuf, UpdaterError> {
    if files.is_empty() {
        return Err(UpdaterError::SlotTransitionInvalid {
            detail: "cannot materialize empty slot directory".into(),
        });
    }
    let slots_parent = state_root.join(SLOTS_DIR).join(slot_dir_name(slot));
    ensure_safe_dir(&slots_parent)?;
    let slot_dir = versioned_slot_dir(state_root, slot, version)?;
    ensure_safe_dir(&slot_dir)?;

    let canonical_root = std::fs::canonicalize(state_root).map_err(|e| UpdaterError::Io {
        detail: format!("canonicalize state root for slot write: {e}"),
    })?;

    for (rel_path, (mode, bytes)) in files {
        if !is_safe_relative_path(rel_path) {
            return Err(UpdaterError::PathUnsafe {
                detail: format!("unsafe slot file path `{rel_path}`"),
            });
        }
        let dst = slot_dir.join(rel_path);
        let parent = dst.parent().ok_or_else(|| UpdaterError::PathUnsafe {
            detail: format!("slot path missing parent directory `{rel_path}`"),
        })?;
        ensure_safe_dir(parent)?;
        let confined_parent = confine_path_under_root(&canonical_root, parent)?;
        let file_name = dst.file_name().ok_or_else(|| UpdaterError::PathUnsafe {
            detail: format!("slot path missing file name `{rel_path}`"),
        })?;
        let confined = confined_parent.join(file_name);
        atomic_write_mode_bytes(&confined, bytes, *mode & 0o777)?;
    }
    Ok(slot_dir)
}

pub fn persist_active_slot_pointer(
    state_root: &Path,
    signer: &SigningKeypair,
    active: &SlotSnapshot,
    entry_rel_path: &str,
) -> Result<(), UpdaterError> {
    if !is_safe_relative_path(entry_rel_path) {
        return Err(UpdaterError::PathUnsafe {
            detail: format!("unsafe active pointer entry path `{entry_rel_path}`"),
        });
    }
    ensure_safe_dir(&state_root.join(SLOTS_DIR))?;
    let payload = ActiveSlotPointerPayload {
        active_slot: active.slot,
        version: active.version.clone(),
        generation: active.generation,
        entry_rel_path: entry_rel_path.to_owned(),
        sha256: active.sha256.clone(),
    };
    let canonical = serde_json::to_vec(&payload).map_err(|e| UpdaterError::Io {
        detail: format!("serialize active slot pointer: {e}"),
    })?;
    let sig_b64 = signer.sign_bytes(ACTIVE_POINTER_DOMAIN, &canonical);
    let envelope = SignedActiveSlotPointer {
        payload,
        key_id: signer.key_id().to_owned(),
        signature_b64: sig_b64,
    };
    let encoded = serde_json::to_vec_pretty(&envelope).map_err(|e| UpdaterError::Io {
        detail: format!("encode active slot pointer: {e}"),
    })?;
    atomic_write_bytes(&state_root.join(ACTIVE_SLOT_POINTER_FILE), &encoded)
}

pub fn verify_active_slot_pointer(
    state_root: &Path,
    signer: &SigningKeypair,
    expected: &SlotSnapshot,
) -> Result<(), UpdaterError> {
    let pointer_path = state_root.join(ACTIVE_SLOT_POINTER_FILE);
    if !path_exists_nofollow(&pointer_path)? {
        return Ok(());
    }
    let raw = read_bounded_bytes(&pointer_path, MAX_POINTER_BYTES)?;
    let env: SignedActiveSlotPointer =
        serde_json::from_slice(&raw).map_err(|e| UpdaterError::SlotTransitionInvalid {
            detail: format!("corrupt active slot pointer: {e}"),
        })?;
    if env.key_id != signer.key_id() {
        return Err(UpdaterError::JournalUntrusted {
            detail: format!(
                "active slot pointer signed by unexpected key `{}`",
                env.key_id
            ),
        });
    }
    let canonical = serde_json::to_vec(&env.payload).map_err(|e| UpdaterError::Io {
        detail: format!("canonicalize active slot pointer: {e}"),
    })?;
    let pub_b64 = signer.public_key_b64();
    verify_bytes(
        &pub_b64,
        ACTIVE_POINTER_DOMAIN,
        &canonical,
        &env.signature_b64,
    )
    .map_err(|e| UpdaterError::JournalUntrusted {
        detail: format!("active slot pointer signature verification failed: {e}"),
    })?;
    validate_sha256_hex(&env.payload.sha256)?;
    if env.payload.active_slot != expected.slot
        || env.payload.version != expected.version
        || env.payload.generation != expected.generation
        || env.payload.sha256 != expected.sha256
    {
        return Err(UpdaterError::SlotTransitionInvalid {
            detail: "signed active-slot pointer diverges from slot journal".into(),
        });
    }
    Ok(())
}
