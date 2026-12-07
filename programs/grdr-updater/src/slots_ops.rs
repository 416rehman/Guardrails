// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pack channel activation, manual/crash rollback helpers, and binary integrity checks.

use std::path::{Path, PathBuf};

use grdr_update::{PackKind, UpdateSlot, canonical_sha256};

use crate::confine::confine_path_under_root;
use crate::error::UpdaterError;
use crate::fs_safe::{
    atomic_write_bytes, atomic_write_executable_bytes, ensure_not_symlink, path_exists_nofollow,
    read_bounded_bytes,
};
use crate::p7_delta::max_bytes_for_pack;
use crate::slot_journal::{
    BinaryIntegrityOutcome, PackChannelRecord, PendingCommitWindow, SlotJournal, SlotSnapshot,
    UpdateAuthority, persist_signed_journal, sync_slot_state_floor, validate_channel_name,
};
use crate::slot_store::{
    DEFAULT_SLOT_ENTRY_BINARY, MAX_SLOT_BINARY_BYTES, entry_binary_path_for,
    persist_active_slot_pointer, versioned_slot_dir,
};
use crate::slots::SlotActivationManager;
use crate::verify::VerifiedUpdateArtifact;

impl SlotActivationManager {
    /// Activate a verified non-binary content/policy/detection/intel pack under any authority.
    pub fn activate_verified_pack(
        &mut self,
        verified: &VerifiedUpdateArtifact,
    ) -> Result<PackChannelRecord, UpdaterError> {
        if verified.pack_kind() == PackKind::Binary {
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: "PackKind::Binary must use activate_verified_binary".into(),
            });
        }
        if let Some(reason) = &self.journal.paused_reason {
            return Err(UpdaterError::UpdatePaused {
                reason: reason.clone(),
            });
        }
        let channel = verified.channel();
        validate_channel_name(channel)?;
        let generation = verified.generation();
        let sha256 = verified.sha256().to_string();
        let version = verified.version().to_string();
        let pack_file = self.state_root.join(format!("pack_{channel}.json"));
        let lkg_file = self.state_root.join(format!("pack_{channel}.lkg.json"));

        let next_record = if let Some(existing) = self.journal.pack_channels.get(channel) {
            if generation <= existing.active_generation {
                return Err(UpdaterError::StaleOrRollback {
                    detail: format!(
                        "pack channel '{channel}' generation {generation} <= active {}",
                        existing.active_generation
                    ),
                });
            }
            if path_exists_nofollow(&pack_file)? {
                let prev_bytes =
                    read_bounded_bytes(&pack_file, max_bytes_for_pack(verified.pack_kind()))?;
                if canonical_sha256(&prev_bytes) != existing.active_sha256 {
                    return Err(UpdaterError::SlotTransitionInvalid {
                        detail: format!(
                            "existing active pack '{channel}' digest mismatch before LKG save"
                        ),
                    });
                }
                atomic_write_bytes(&lkg_file, &prev_bytes)?;
            }
            PackChannelRecord {
                channel: channel.to_string(),
                active_version: version,
                active_generation: generation,
                active_sha256: sha256,
                lkg_version: Some(existing.active_version.clone()),
                lkg_generation: Some(existing.active_generation),
                lkg_sha256: Some(existing.active_sha256.clone()),
            }
        } else {
            PackChannelRecord {
                channel: channel.to_string(),
                active_version: version,
                active_generation: generation,
                active_sha256: sha256,
                lkg_version: None,
                lkg_generation: None,
                lkg_sha256: None,
            }
        };

        atomic_write_bytes(&pack_file, verified.verified_bytes())?;
        self.journal
            .pack_channels
            .insert(channel.to_string(), next_record.clone());
        self.persist()?;
        Ok(next_record)
    }

    pub fn verify_managed_binary_integrity(
        &self,
        binary_path: &Path,
        expected_sha256: &str,
    ) -> Result<BinaryIntegrityOutcome, UpdaterError> {
        ensure_not_symlink(binary_path)?;
        let bytes = read_bounded_bytes(binary_path, MAX_SLOT_BINARY_BYTES)?;
        let actual = canonical_sha256(&bytes);
        if actual == expected_sha256 {
            Ok(BinaryIntegrityOutcome::MatchesExpected)
        } else {
            Ok(BinaryIntegrityOutcome::ExternalBinaryTamperDetected {
                expected_sha256: expected_sha256.to_string(),
                actual_sha256: actual,
            })
        }
    }

    #[must_use]
    pub const fn journal(&self) -> &SlotJournal {
        &self.journal
    }

    #[must_use]
    pub const fn active_slot(&self) -> &SlotSnapshot {
        &self.journal.active
    }

    #[must_use]
    pub const fn security_floor(&self) -> u64 {
        self.journal.security_floor
    }

    #[must_use]
    pub fn slot_binary_path(&self, slot: UpdateSlot) -> PathBuf {
        let snap = if self.journal.active.slot == slot {
            Some(&self.journal.active)
        } else {
            self.journal.previous.as_ref().filter(|p| p.slot == slot)
        };
        if let Some(s) = snap {
            entry_binary_path_for(
                &self.state_root,
                slot,
                &s.version,
                s.entry_rel_path.as_deref(),
            )
        } else {
            crate::slot_store::legacy_slot_binary_path(&self.state_root, slot)
        }
    }

    #[must_use]
    pub fn slot_directory(&self, slot: UpdateSlot) -> Option<PathBuf> {
        let snap = if self.journal.active.slot == slot {
            Some(&self.journal.active)
        } else {
            self.journal.previous.as_ref().filter(|p| p.slot == slot)
        }?;
        versioned_slot_dir(&self.state_root, slot, &snap.version).ok()
    }

    pub(crate) fn enforce_binary_mutation_allowed(
        &self,
        action: &str,
        candidate_version: &str,
    ) -> Result<(), UpdaterError> {
        if self.journal.authority != UpdateAuthority::SelfManaged {
            return Err(UpdaterError::AuthorityDisallowed {
                authority: format!("{:?}", self.journal.authority),
                action: action.into(),
            });
        }
        if let Some(reason) = &self.journal.paused_reason {
            return Err(UpdaterError::UpdatePaused {
                reason: reason.clone(),
            });
        }
        if let Some(pinned) = &self.journal.pinned_version
            && pinned != candidate_version
        {
            return Err(UpdaterError::VersionPinned {
                pinned: pinned.clone(),
                candidate: candidate_version.to_owned(),
            });
        }
        Ok(())
    }

    pub(crate) fn revert_to_previous_inner(
        &mut self,
        reason: &str,
        clear_window: bool,
    ) -> Result<SlotSnapshot, UpdaterError> {
        let prev =
            self.journal
                .previous
                .clone()
                .ok_or_else(|| UpdaterError::SlotTransitionInvalid {
                    detail: "no previous verified slot available for rollback".into(),
                })?;
        if prev.generation < self.journal.security_floor {
            return Err(UpdaterError::SecurityFloorViolation {
                current_floor: self.journal.security_floor,
                candidate_generation: prev.generation,
            });
        }

        let prev_bin = entry_binary_path_for(
            &self.state_root,
            prev.slot,
            &prev.version,
            prev.entry_rel_path.as_deref(),
        );
        let canonical_root =
            std::fs::canonicalize(&self.state_root).map_err(|e| UpdaterError::Io {
                detail: format!("failed to canonicalize state root during rollback: {e}"),
            })?;
        let confined_prev = confine_path_under_root(&canonical_root, &prev_bin)?;
        let prev_bytes = read_bounded_bytes(&confined_prev, MAX_SLOT_BINARY_BYTES)?;
        if canonical_sha256(&prev_bytes) != prev.sha256 {
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: format!(
                    "rollback slot {} binary integrity mismatch against {}",
                    prev.version, prev.sha256
                ),
            });
        }
        let rolled_state = self
            .journal
            .slot_state
            .clone()
            .rollback_to_previous(&prev.version, prev.generation, &prev.sha256, reason)
            .map_err(|e| UpdaterError::SlotTransitionInvalid {
                detail: e.to_string(),
            })?;

        let failed_active = self.journal.active.clone();
        self.journal.active = prev.clone();
        self.journal.previous = Some(failed_active);
        self.journal.slot_state = rolled_state;
        sync_slot_state_floor(&mut self.journal);
        if clear_window || !matches!(self.journal.pending_commit, PendingCommitWindow::Idle) {
            self.journal.pending_commit = PendingCommitWindow::Idle;
        }
        self.journal.consecutive_crashes = 0;
        self.journal.last_result = Some(format!("rolled_back:{}", prev.version));
        let rel = prev
            .entry_rel_path
            .as_deref()
            .unwrap_or(DEFAULT_SLOT_ENTRY_BINARY);
        if prev_bin.starts_with(self.state_root.join(crate::slot_store::SLOTS_DIR)) {
            persist_active_slot_pointer(&self.state_root, &self.journal_signer, &prev, rel)?;
        }
        let _ = atomic_write_executable_bytes(&confined_prev, &prev_bytes);
        self.persist()?;
        Ok(prev)
    }

    pub(crate) fn verify_active_binary_on_disk(
        &self,
        allow_unpopulated_initial: bool,
    ) -> Result<(), UpdaterError> {
        let active_path = self.slot_binary_path(self.journal.active.slot);
        if !path_exists_nofollow(&active_path)? {
            if allow_unpopulated_initial
                && self.journal.previous.is_none()
                && self.journal.active.entry_rel_path.is_none()
            {
                return Ok(());
            }
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: format!(
                    "active slot binary {} missing on disk",
                    active_path.display()
                ),
            });
        }
        let actual_bytes = read_bounded_bytes(&active_path, MAX_SLOT_BINARY_BYTES)?;
        let actual_sha = canonical_sha256(&actual_bytes);
        if actual_sha != self.journal.active.sha256 {
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: format!(
                    "active slot binary digest {actual_sha} != expected {}",
                    self.journal.active.sha256
                ),
            });
        }
        Ok(())
    }

    pub(crate) fn persist(&self) -> Result<(), UpdaterError> {
        persist_signed_journal(&self.journal_path, &self.journal_signer, &self.journal)
    }
}
