// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Pack channel activation, manual/crash rollback helpers, and binary integrity checks.

use std::path::{Path, PathBuf};

use grdr_update::{PackKind, UpdateSlot, canonical_sha256};

use crate::confine::confine_path_under_root;
use crate::error::UpdaterError;
use crate::fs_safe::{atomic_write_bytes, path_exists_nofollow, read_bounded_bytes};
use crate::p7_delta::max_bytes_for_pack;
use crate::slot_journal::{
    BinaryIntegrityOutcome, PackChannelRecord, PendingCommitWindow, SlotJournal, SlotSnapshot,
    UpdateAuthority, persist_signed_journal, sign_journal, sync_slot_state_floor,
    validate_channel_name,
};
use crate::slot_store::{
    ACTIVE_SLOT_POINTER_FILE, DEFAULT_SLOT_ENTRY_BINARY, ensure_executable_file,
    entry_binary_path_for, hash_regular_file_sha256, remove_regular_file_if_exists,
    sign_active_slot_pointer, versioned_slot_dir,
};
use crate::slots::SlotActivationManager;
use crate::verify::VerifiedUpdateArtifact;

/// What a slot transition writes alongside the signed journal.
#[derive(Clone, Copy)]
pub(crate) enum PointerUpdate<'a> {
    Keep,
    Write(&'a SlotSnapshot, &'a str),
    Remove,
    PackFiles {
        pack_file: &'a Path,
        pack_bytes: &'a [u8],
        lkg_file: &'a Path,
        lkg_bytes: Option<&'a [u8]>,
    },
}

impl SlotActivationManager {
    /// Make `next` the journal, with the pointer or pack writes that go with it.
    ///
    /// Every signature is made before any file is written, so a store that cannot sign leaves
    /// pack files, the pointer, the journal and `self.journal` as they were.
    pub(crate) fn commit_transition(
        &mut self,
        next: SlotJournal,
        pointer: PointerUpdate<'_>,
    ) -> Result<(), UpdaterError> {
        let pointer_bytes = match pointer {
            PointerUpdate::Write(active, rel) => {
                Some(sign_active_slot_pointer(&self.journal_signer, active, rel)?)
            }
            PointerUpdate::Keep | PointerUpdate::Remove | PointerUpdate::PackFiles { .. } => None,
        };
        let journal_bytes = sign_journal(&self.journal_signer, &next)?;
        let pointer_path = self.state_root.join(ACTIVE_SLOT_POINTER_FILE);
        match (pointer, pointer_bytes) {
            (PointerUpdate::Remove, _) => remove_regular_file_if_exists(&pointer_path)?,
            (
                PointerUpdate::PackFiles {
                    pack_file,
                    pack_bytes,
                    lkg_file,
                    lkg_bytes,
                },
                _,
            ) => {
                if let Some(prev) = lkg_bytes {
                    atomic_write_bytes(lkg_file, prev)?;
                }
                atomic_write_bytes(pack_file, pack_bytes)?;
            }
            (_, Some(bytes)) => atomic_write_bytes(&pointer_path, &bytes)?,
            (_, None) => {}
        }
        atomic_write_bytes(&self.journal_path, &journal_bytes)?;
        self.journal = next;
        Ok(())
    }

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

        let mut prev_lkg_bytes = None;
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
                prev_lkg_bytes = Some(prev_bytes);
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

        let mut next = self.journal.clone();
        next.pack_channels
            .insert(channel.to_string(), next_record.clone());
        self.commit_transition(
            next,
            PointerUpdate::PackFiles {
                pack_file: &pack_file,
                pack_bytes: verified.verified_bytes(),
                lkg_file: &lkg_file,
                lkg_bytes: prev_lkg_bytes.as_deref(),
            },
        )?;
        Ok(next_record)
    }

    pub fn verify_managed_binary_integrity(
        &self,
        binary_path: &Path,
        expected_sha256: &str,
    ) -> Result<BinaryIntegrityOutcome, UpdaterError> {
        let actual = hash_regular_file_sha256(binary_path)?;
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
        let verified_prev_bin =
            if prev.entry_rel_path.is_none() && !path_exists_nofollow(&prev_bin)? {
                None
            } else {
                let confined_prev = confine_path_under_root(&canonical_root, &prev_bin)?;
                let actual_prev_sha = hash_regular_file_sha256(&confined_prev)?;
                if actual_prev_sha != prev.sha256 {
                    return Err(UpdaterError::SlotTransitionInvalid {
                        detail: format!(
                            "rollback slot {} binary integrity mismatch against {}",
                            prev.version, prev.sha256
                        ),
                    });
                }
                Some(confined_prev)
            };
        let rolled_state = self
            .journal
            .slot_state
            .clone()
            .rollback_to_previous(&prev.version, prev.generation, &prev.sha256, reason)
            .map_err(|e| UpdaterError::SlotTransitionInvalid {
                detail: e.to_string(),
            })?;

        let failed_active = self.journal.active.clone();
        let mut next = self.journal.clone();
        next.active = prev.clone();
        next.previous = Some(failed_active);
        next.slot_state = rolled_state;
        sync_slot_state_floor(&mut next);
        if clear_window || !matches!(next.pending_commit, PendingCommitWindow::Idle) {
            next.pending_commit = PendingCommitWindow::Idle;
        }
        next.consecutive_crashes = 0;
        next.last_result = Some(format!("rolled_back:{}", prev.version));
        let rel = prev
            .entry_rel_path
            .as_deref()
            .unwrap_or(DEFAULT_SLOT_ENTRY_BINARY);
        let pointer = match &verified_prev_bin {
            Some(confined_prev) => {
                ensure_executable_file(confined_prev)?;
                if prev_bin.starts_with(self.state_root.join(crate::slot_store::SLOTS_DIR)) {
                    PointerUpdate::Write(&prev, rel)
                } else {
                    PointerUpdate::Keep
                }
            }
            None => PointerUpdate::Remove,
        };
        self.commit_transition(next, pointer)?;
        Ok(prev)
    }

    pub(crate) fn verify_active_binary_on_disk(
        &self,
        allow_unpopulated_initial: bool,
    ) -> Result<(), UpdaterError> {
        let active_path = self.slot_binary_path(self.journal.active.slot);
        if !path_exists_nofollow(&active_path)? {
            if allow_unpopulated_initial
                && self.journal.active.entry_rel_path.is_none()
                && (self.journal.previous.is_none()
                    || matches!(
                        self.journal.slot_state,
                        grdr_update::SlotState::RolledBack { .. }
                    ))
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
        let actual_sha = hash_regular_file_sha256(&active_path)?;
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
