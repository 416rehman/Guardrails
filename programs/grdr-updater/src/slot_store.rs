// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Versioned A/B slot directories (`slots/{a,b}/v-<ver>/`) and Ed25519-signed `slots/active-slot.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_crypto::{Sha256Hasher, SigningKeypair, verify_bytes};
use grdr_update::UpdateSlot;
use grdr_update::mirror::is_safe_relative_path;
use serde::{Deserialize, Serialize};

use crate::confine::confine_path_under_root;
use crate::error::UpdaterError;
use crate::fs_safe::{
    atomic_write_bytes, atomic_write_mode_bytes, ensure_ancestors_not_symlink, ensure_safe_dir,
    is_symlink_or_reparse, open_verified_regular_file, path_exists_nofollow, read_bounded_bytes,
    reject_parent_traversal, sync_parent_dir,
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

struct HasherSink<'a>(&'a mut Sha256Hasher);

impl std::io::Write for HasherSink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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

pub fn hash_regular_file_sha256(path: &Path) -> Result<String, UpdaterError> {
    let mut file = open_verified_regular_file(path)?;
    let mut hasher = Sha256Hasher::new();
    let mut sink = HasherSink(&mut hasher);
    std::io::copy(&mut file, &mut sink).map_err(|e| UpdaterError::Io {
        detail: format!("failed to stream {}: {e}", path.display()),
    })?;
    Ok(hasher.finalize_hex())
}

pub fn remove_regular_file_if_exists(path: &Path) -> Result<(), UpdaterError> {
    reject_parent_traversal(path)?;
    ensure_ancestors_not_symlink(path)?;
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(UpdaterError::Io {
            detail: format!("failed to inspect {}: {err}", path.display()),
        }),
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                return Err(UpdaterError::PathUnsafe {
                    detail: format!("refusing symlink or non-regular path {}", path.display()),
                });
            }
            if let Err(err) = std::fs::remove_file(path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(UpdaterError::Io {
                    detail: format!("failed to remove {}: {err}", path.display()),
                });
            }
            if let Some(parent) = path.parent() {
                sync_parent_dir(parent)?;
            }
            Ok(())
        }
    }
}

pub fn ensure_executable_file(path: &Path) -> Result<(), UpdaterError> {
    let file = open_verified_regular_file(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o755))
            .map_err(|e| UpdaterError::Io {
                detail: format!("failed to enforce 0o755 mode on {}: {e}", path.display()),
            })?;
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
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
