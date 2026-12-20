// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Atomic A/B slot state machine (`slots/{a,b}/v-<ver>/`), pack channels, pinned/paused state,
//! reboot-safe 30-minute stabilization window, and 3-crash rollback (`D-11`, `D-22`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_update::{PackKind, UpdateSlot, canonical_sha256};

use crate::error::UpdaterError;
use crate::fs_safe::{atomic_write_bytes, ensure_safe_dir, path_exists_nofollow};
use crate::journal_signer::JournalSigner;
use crate::signed_state::SLOT_JOURNAL_FILE;
pub use crate::slot_journal::{
    BinaryIntegrityOutcome, PackChannelRecord, PendingCommitWindow, SignedSlotJournal, SlotJournal,
    SlotSnapshot, UpdateAuthority,
};
use crate::slot_journal::{
    initial_slot_journal, load_verified_journal, sign_journal, sync_slot_state_floor,
    validate_sha256_hex,
};
use crate::slot_store::{
    ACTIVE_SLOT_POINTER_FILE, DEFAULT_SLOT_ENTRY_BINARY, MAX_SLOT_BINARY_BYTES,
    hash_regular_file_sha256, materialize_slot_files, sign_active_slot_pointer,
    verify_active_slot_pointer,
};
use crate::slots_ops::PointerUpdate;
use crate::verify::VerifiedUpdateArtifact;

/// Startup failures during 30-minute stabilization window before automatic rollback.
pub const MAX_CONSECUTIVE_BOOT_CRASHES: u32 = 3;
/// Post-activation binary stabilization window in wall seconds (30 minutes).
pub const COMMIT_STABILIZATION_WINDOW_S: i64 = 1_800;

/// Atomic updater controller for versioned binary slot directories and signed pack channels.
pub type SlotPreflightFn<'a> = &'a dyn Fn(&Path, &Path) -> Result<(), UpdaterError>;

pub struct SlotActivationManager {
    pub(crate) state_root: PathBuf,
    pub(crate) journal_path: PathBuf,
    pub(crate) journal_signer: JournalSigner,
    pub(crate) journal: SlotJournal,
}

impl SlotActivationManager {
    /// Initialize a brand-new Slot A state root with a concrete initial binary payload.
    pub fn init_new(
        state_root: PathBuf,
        authority: UpdateAuthority,
        journal_signer: impl Into<JournalSigner>,
        initial_version: impl Into<String>,
        initial_generation: u64,
        initial_bytes: &[u8],
    ) -> Result<Self, UpdaterError> {
        let journal_signer = journal_signer.into();
        ensure_safe_dir(&state_root)?;
        let journal_path = state_root.join(SLOT_JOURNAL_FILE);
        if path_exists_nofollow(&journal_path)? {
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: "refusing init_new when slots.journal.json already exists".into(),
            });
        }
        let version = initial_version.into();
        let initial_sha = canonical_sha256(initial_bytes);
        let entry_rel = (authority == UpdateAuthority::SelfManaged)
            .then(|| DEFAULT_SLOT_ENTRY_BINARY.to_owned());

        let journal = initial_slot_journal(
            authority,
            version.clone(),
            initial_generation,
            initial_sha,
            entry_rel.clone(),
        );
        let mgr = Self {
            state_root: state_root.clone(),
            journal_path,
            journal_signer: journal_signer.clone(),
            journal,
        };
        let pointer = entry_rel
            .as_deref()
            .map(|rel| sign_active_slot_pointer(&journal_signer, &mgr.journal.active, rel))
            .transpose()?;
        let journal_bytes = sign_journal(&journal_signer, &mgr.journal)?;
        if let Some(rel) = &entry_rel {
            let files = BTreeMap::from([(rel.clone(), (0o755, initial_bytes.to_vec()))]);
            materialize_slot_files(&state_root, UpdateSlot::SlotA, &version, &files)?;
        }
        if let Some(pointer) = pointer {
            atomic_write_bytes(&state_root.join(ACTIVE_SLOT_POINTER_FILE), &pointer)?;
        }
        atomic_write_bytes(&mgr.journal_path, &journal_bytes)?;
        Ok(mgr)
    }

    /// Reopen and cryptographically verify an existing signed `slots.journal.json`.
    pub fn open_existing(
        state_root: PathBuf,
        authority: UpdateAuthority,
        journal_signer: impl Into<JournalSigner>,
    ) -> Result<Self, UpdaterError> {
        let journal_signer = journal_signer.into();
        ensure_safe_dir(&state_root)?;
        let journal_path = state_root.join(SLOT_JOURNAL_FILE);
        if !path_exists_nofollow(&journal_path)? {
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: "missing signed slots.journal.json".into(),
            });
        }
        let journal = load_verified_journal(&journal_path, authority, &journal_signer)?;
        let mgr = Self {
            state_root: state_root.clone(),
            journal_path,
            journal_signer: journal_signer.clone(),
            journal,
        };
        verify_active_slot_pointer(&state_root, &journal_signer, &mgr.journal.active)?;
        mgr.verify_active_binary_on_disk(true)?;
        Ok(mgr)
    }

    /// Load and verify `slots.journal.json` or initialize safely on Slot A.
    pub fn open_or_init(
        state_root: PathBuf,
        authority: UpdateAuthority,
        journal_signer: impl Into<JournalSigner>,
        initial_version: impl Into<String>,
        initial_generation: u64,
        initial_sha256: impl Into<String>,
    ) -> Result<Self, UpdaterError> {
        let journal_signer = journal_signer.into();
        ensure_safe_dir(&state_root)?;
        let initial_sha = initial_sha256.into();
        validate_sha256_hex(&initial_sha)?;
        let journal_path = state_root.join(SLOT_JOURNAL_FILE);

        if path_exists_nofollow(&journal_path)? {
            let journal = load_verified_journal(&journal_path, authority, &journal_signer)?;
            if journal.security_floor < initial_generation {
                return Err(UpdaterError::SecurityFloorViolation {
                    current_floor: initial_generation,
                    candidate_generation: journal.security_floor,
                });
            }
            let mgr = Self {
                state_root: state_root.clone(),
                journal_path,
                journal_signer: journal_signer.clone(),
                journal,
            };
            verify_active_slot_pointer(&state_root, &journal_signer, &mgr.journal.active)?;
            mgr.verify_active_binary_on_disk(true)?;
            return Ok(mgr);
        }

        if crate::signed_state::slot_binary_exists(&state_root)? {
            return Err(UpdaterError::SlotTransitionInvalid {
                detail:
                    "slot binary exists without slots.journal.json; refusing fresh journal reset"
                        .into(),
            });
        }

        let journal = initial_slot_journal(
            authority,
            initial_version.into(),
            initial_generation,
            initial_sha,
            None,
        );
        let mgr = Self {
            state_root,
            journal_path,
            journal_signer,
            journal,
        };
        mgr.persist()?;
        Ok(mgr)
    }

    /// Stage and activate a verified single-binary artifact into inactive slot directory.
    pub fn activate_verified_binary(
        &mut self,
        verified: &VerifiedUpdateArtifact,
        new_security_floor: Option<u64>,
        now_wall_unix_s: i64,
        boot_id: &str,
        now_mono_ms: u64,
    ) -> Result<SlotSnapshot, UpdaterError> {
        let candidate_bytes = verified.verified_bytes().to_vec();
        let entry_rel = DEFAULT_SLOT_ENTRY_BINARY.to_owned();
        let files = BTreeMap::from([(entry_rel.clone(), (0o755, candidate_bytes))]);
        self.activate_verified_slot_directory(
            verified,
            &files,
            &entry_rel,
            None,
            new_security_floor,
            now_wall_unix_s,
            boot_id,
            now_mono_ms,
        )
    }

    /// Stage and atomically activate a verified multi-binary slot directory after optional preflight.
    #[allow(clippy::too_many_arguments)]
    pub fn activate_verified_slot_directory(
        &mut self,
        verified: &VerifiedUpdateArtifact,
        files: &BTreeMap<String, (u32, Vec<u8>)>,
        entry_rel_path: &str,
        preflight: Option<SlotPreflightFn<'_>>,
        new_security_floor: Option<u64>,
        now_wall_unix_s: i64,
        boot_id: &str,
        now_mono_ms: u64,
    ) -> Result<SlotSnapshot, UpdaterError> {
        if verified.pack_kind() != PackKind::Binary {
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: format!(
                    "expected PackKind::Binary for slot transition, got {:?}",
                    verified.pack_kind()
                ),
            });
        }
        self.enforce_binary_mutation_allowed("activate_verified_binary", verified.version())?;
        if boot_id.trim().is_empty() {
            return Err(UpdaterError::ClockFailed {
                detail: "boot_id must not be empty when arming commit window".into(),
            });
        }

        let generation = verified.generation();
        if generation < self.journal.security_floor {
            return Err(UpdaterError::SecurityFloorViolation {
                current_floor: self.journal.security_floor,
                candidate_generation: generation,
            });
        }
        if let Some(floor) = new_security_floor
            && floor > generation
        {
            return Err(UpdaterError::SecurityFloorViolation {
                current_floor: floor,
                candidate_generation: generation,
            });
        }
        if !matches!(self.journal.pending_commit, PendingCommitWindow::Idle) {
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: "pending unconfirmed slot activation must commit before another activation"
                    .into(),
            });
        }

        let total_bytes: u64 = files.values().fold(0u64, |acc, (_, b)| {
            acc.saturating_add(u64::try_from(b.len()).unwrap_or(u64::MAX))
        });
        if total_bytes > MAX_SLOT_BINARY_BYTES {
            return Err(UpdaterError::BudgetExceeded {
                channel: verified.channel().to_string(),
                actual_bytes: total_bytes,
                max_bytes: MAX_SLOT_BINARY_BYTES,
            });
        }

        let version = verified.version().to_string();
        let sha256 = verified.sha256().to_string();
        let staged = self
            .journal
            .slot_state
            .clone()
            .stage_candidate(version.clone(), generation, sha256.clone())
            .map_err(|e| UpdaterError::SlotTransitionInvalid {
                detail: e.to_string(),
            })?;
        let marked = staged
            .mark_verified()
            .map_err(|e| UpdaterError::SlotTransitionInvalid {
                detail: e.to_string(),
            })?;
        let target_slot = match self.journal.active.slot {
            UpdateSlot::SlotA => UpdateSlot::SlotB,
            UpdateSlot::SlotB => UpdateSlot::SlotA,
        };
        let slot_dir = materialize_slot_files(&self.state_root, target_slot, &version, files)?;
        let entry_path = slot_dir.join(entry_rel_path);
        let entry_sha = hash_regular_file_sha256(&entry_path).map_err(|_| {
            UpdaterError::SlotTransitionInvalid {
                detail: format!("entry binary `{entry_rel_path}` missing in slot directory"),
            }
        })?;
        if let Some(check) = preflight
            && let Err(err) = check(&slot_dir, &entry_path)
        {
            let _ = std::fs::remove_dir_all(&slot_dir);
            return Err(err);
        }
        let next_state = marked
            .activate()
            .map_err(|e| UpdaterError::SlotTransitionInvalid {
                detail: e.to_string(),
            })?;

        let prev = self.journal.active.clone();
        let next_snapshot = SlotSnapshot {
            slot: target_slot,
            version: version.clone(),
            generation,
            sha256: entry_sha,
            entry_rel_path: Some(entry_rel_path.to_owned()),
        };

        let mut next = self.journal.clone();
        next.previous = Some(prev);
        next.active = next_snapshot.clone();
        next.slot_state = next_state;
        if let Some(floor) = new_security_floor {
            next.security_floor = floor.max(next.security_floor);
        }
        sync_slot_state_floor(&mut next);
        next.pending_commit = PendingCommitWindow::Pending {
            boot_id: boot_id.to_owned(),
            issued_wall_s: now_wall_unix_s,
            until_wall_s: now_wall_unix_s.saturating_add(COMMIT_STABILIZATION_WINDOW_S),
            accumulated_healthy_ms: 0,
            last_sample_mono_ms: now_mono_ms,
        };
        next.consecutive_crashes = 0;
        next.last_result = Some(format!("activated:{version}"));
        if let Err(err) =
            self.commit_transition(next, PointerUpdate::Write(&next_snapshot, entry_rel_path))
        {
            let _ = std::fs::remove_dir_all(&slot_dir);
            return Err(err);
        }
        Ok(next_snapshot)
    }

    /// Record a crash during active stabilization window; automatically reverts after 3 crashes.
    ///
    /// Survives host reboots (`boot_id` change / `now_mono_ms` reset) within `[issued_wall_s..=until_wall_s]`
    /// as long as cumulative healthy uptime does not exceed the 30-minute window.
    pub fn record_startup_crash(
        &mut self,
        reason: &str,
        now_wall_unix_s: i64,
        boot_id: &str,
        now_mono_ms: u64,
    ) -> Result<Option<SlotSnapshot>, UpdaterError> {
        let window_ms = stabilization_window_ms();
        let mut next = self.journal.clone();
        let PendingCommitWindow::Pending {
            boot_id: ref mut stored_boot,
            issued_wall_s,
            until_wall_s,
            ref mut accumulated_healthy_ms,
            ref mut last_sample_mono_ms,
        } = next.pending_commit
        else {
            return Ok(None);
        };

        let in_wall_window = (issued_wall_s..=until_wall_s).contains(&now_wall_unix_s);
        if !in_wall_window || *accumulated_healthy_ms > window_ms {
            return Ok(None);
        }
        if stored_boot != boot_id {
            *stored_boot = boot_id.to_owned();
            *last_sample_mono_ms = now_mono_ms;
        }

        next.consecutive_crashes = next.consecutive_crashes.saturating_add(1);
        if next.consecutive_crashes < MAX_CONSECUTIVE_BOOT_CRASHES {
            self.commit_transition(next, PointerUpdate::Keep)?;
            return Ok(None);
        }

        self.revert_to_previous_inner(reason, true).map(Some)
    }

    /// Confirm activation after accumulating >= 30m cumulative healthy uptime across reboots and wall deadline.
    pub fn confirm_stable_commit(
        &mut self,
        now_wall_unix_s: i64,
        boot_id: &str,
        now_mono_ms: u64,
    ) -> Result<(), UpdaterError> {
        if boot_id.trim().is_empty() {
            return Err(UpdaterError::ClockFailed {
                detail: "boot_id must not be empty when confirming commit".into(),
            });
        }
        let window_ms = stabilization_window_ms();
        let mut next = self.journal.clone();
        let (healthy_ms, deadline) = match &mut next.pending_commit {
            PendingCommitWindow::Idle => {
                return Err(UpdaterError::SlotTransitionInvalid {
                    detail: "no pending unconfirmed slot activation to commit".into(),
                });
            }
            PendingCommitWindow::Pending {
                boot_id: stored_boot,
                until_wall_s,
                accumulated_healthy_ms,
                last_sample_mono_ms,
                ..
            } => {
                let delta = if stored_boot == boot_id {
                    now_mono_ms.saturating_sub(*last_sample_mono_ms)
                } else {
                    *stored_boot = boot_id.to_owned();
                    now_mono_ms
                };
                *last_sample_mono_ms = now_mono_ms;
                *accumulated_healthy_ms = accumulated_healthy_ms.saturating_add(delta);
                (*accumulated_healthy_ms, *until_wall_s)
            }
        };
        if now_wall_unix_s < deadline {
            self.commit_transition(next, PointerUpdate::Keep)?;
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: format!(
                    "stabilization window active until {deadline} (now {now_wall_unix_s})"
                ),
            });
        }
        if healthy_ms < window_ms {
            self.commit_transition(next, PointerUpdate::Keep)?;
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: format!(
                    "cumulative stabilization uptime active ({healthy_ms}ms < {window_ms}ms)"
                ),
            });
        }
        next.pending_commit = PendingCommitWindow::Idle;
        next.consecutive_crashes = 0;
        next.last_result = Some(format!("committed:{}", next.active.version));
        self.commit_transition(next, PointerUpdate::Keep)
    }

    /// Manually roll back to the previous known-good slot (if permitted by security floor).
    pub fn rollback_to_previous(&mut self, reason: &str) -> Result<SlotSnapshot, UpdaterError> {
        if self.journal.authority != UpdateAuthority::SelfManaged {
            return Err(UpdaterError::AuthorityDisallowed {
                authority: self.journal.authority.as_str().to_owned(),
                action: "rollback".into(),
            });
        }
        self.revert_to_previous_inner(reason, false)
    }

    /// Pin updates to a specific version (`Some`) or clear the pin (`None`).
    pub fn set_pin(&mut self, version: Option<String>) -> Result<(), UpdaterError> {
        let mut next = self.journal.clone();
        if let Some(ref v) = version {
            let trimmed = v.trim();
            if trimmed.is_empty() || trimmed.len() > 96 {
                return Err(UpdaterError::PathUnsafe {
                    detail: format!("invalid pinned version `{v}`"),
                });
            }
            next.pinned_version = Some(trimmed.to_owned());
        } else {
            next.pinned_version = None;
        }
        self.commit_transition(next, PointerUpdate::Keep)
    }

    /// Pause automatic updates (`Some(reason)`) or resume them (`None`).
    pub fn set_pause(&mut self, reason: Option<String>) -> Result<(), UpdaterError> {
        let mut next = self.journal.clone();
        next.paused_reason = reason
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty());
        self.commit_transition(next, PointerUpdate::Keep)
    }

    /// Record last check timestamp and outcome in the signed journal.
    pub fn record_check_outcome(
        &mut self,
        checked_at_s: i64,
        result: &str,
    ) -> Result<(), UpdaterError> {
        let mut next = self.journal.clone();
        next.last_check_unix_s = Some(checked_at_s);
        next.last_result = Some(result.to_owned());
        self.commit_transition(next, PointerUpdate::Keep)
    }
}

fn stabilization_window_ms() -> u64 {
    u64::try_from(COMMIT_STABILIZATION_WINDOW_S)
        .unwrap_or(1_800)
        .saturating_mul(1_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_safe::private_test_base_dir;
    use crate::verify::DualRootVerifier;
    use grdr_compat::CompatMatrix;
    use grdr_crypto::SigningKeypair;
    use grdr_model::TrustedKeyInfo;
    use grdr_update::tuf_types::canonical_json;
    use grdr_update::{
        RootKeyRole, RootMetadata, SignerClass, SnapshotMetadata, SnapshotTargetRef,
        TargetDescriptor, TargetsMetadata, TimestampMetadata, TufRole, TufRootKind,
        sign_dsse_envelope, sign_metadata,
    };
    use jiff::Timestamp;

    fn verify_test_pack(
        authority_kind: TufRootKind,
        pack_kind: PackKind,
        channel: &str,
        version: &str,
        generation: u64,
        bytes: &[u8],
    ) -> VerifiedUpdateArtifact {
        let now = Timestamp::from_second(1_760_000_000).unwrap();
        let expires = Timestamp::from_second(1_790_000_000).unwrap();
        let k = SigningKeypair::generate().unwrap();
        let info = TrustedKeyInfo::general(k.key_id(), k.public_key_b64());
        let role = RootKeyRole {
            key_ids: vec![k.key_id().into()],
            threshold: 1,
        };
        let roles = BTreeMap::from([
            (TufRole::Root, role.clone()),
            (TufRole::Timestamp, role.clone()),
            (TufRole::Snapshot, role.clone()),
            (TufRole::Targets, role.clone()),
            (TufRole::Binaries, role.clone()),
            (TufRole::Content, role.clone()),
            (TufRole::ContentDetection, role.clone()),
            (TufRole::Rollout, role),
        ]);
        let root = sign_metadata(
            RootMetadata {
                root_kind: TufRootKind::Project,
                version: 1,
                expires,
                keys: BTreeMap::from([(info.key_id.clone(), info)]),
                roles,
                consistent_snapshot: None,
            },
            &[&k],
        )
        .unwrap();
        let target_path = if pack_kind == PackKind::Binary {
            "bin/grdrd"
        } else {
            "packs/det.json"
        };
        let target_role = if pack_kind == PackKind::Binary {
            TufRole::Binaries
        } else {
            TufRole::Targets
        };
        let desc = TargetDescriptor {
            role: target_role,
            pack_kind,
            signer_class: if pack_kind == PackKind::Binary {
                SignerClass::ProjectBinaries
            } else {
                SignerClass::ProjectContent
            },
            version: version.into(),
            generation,
            sha256: canonical_sha256(bytes),
            length: u64::try_from(bytes.len()).unwrap_or(0),
        };
        let empty_t = sign_metadata(
            TargetsMetadata {
                role: TufRole::Targets,
                version: 1,
                expires,
                targets: if target_role == TufRole::Targets {
                    BTreeMap::from([(target_path.into(), desc.clone())])
                } else {
                    BTreeMap::new()
                },
            },
            &[&k],
        )
        .unwrap();
        let bin_t = sign_metadata(
            TargetsMetadata {
                role: TufRole::Binaries,
                version: 1,
                expires,
                targets: if target_role == TufRole::Binaries {
                    BTreeMap::from([(target_path.into(), desc)])
                } else {
                    BTreeMap::new()
                },
            },
            &[&k],
        )
        .unwrap();
        let empty_c = canonical_json(&empty_t.signed).unwrap();
        let bin_c = canonical_json(&bin_t.signed).unwrap();
        let snap = sign_metadata(
            SnapshotMetadata {
                version: 1,
                expires,
                meta: BTreeMap::from([
                    (
                        TufRole::Targets,
                        SnapshotTargetRef {
                            version: 1,
                            sha256: canonical_sha256(&empty_c),
                            length: u64::try_from(empty_c.len()).unwrap_or(0),
                        },
                    ),
                    (
                        TufRole::Binaries,
                        SnapshotTargetRef {
                            version: 1,
                            sha256: canonical_sha256(&bin_c),
                            length: u64::try_from(bin_c.len()).unwrap_or(0),
                        },
                    ),
                ]),
                published_unix_s: Some(now.as_second()),
            },
            &[&k],
        )
        .unwrap();
        let snap_c = canonical_json(&snap.signed).unwrap();
        let ts = sign_metadata(
            TimestampMetadata {
                version: 1,
                expires,
                snapshot: SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&snap_c),
                    length: u64::try_from(snap_c.len()).unwrap_or(0),
                },
            },
            &[&k],
        )
        .unwrap();
        let payload_type = if pack_kind == PackKind::Binary {
            "application/vnd.grdr.binary-manifest+json"
        } else {
            "application/vnd.grdr.pack-manifest+json"
        };
        let dsse = sign_dsse_envelope(
            payload_type,
            serde_json::to_vec(&serde_json::json!({
                "target_path": target_path,
                "sha256": canonical_sha256(bytes),
                "length": bytes.len(),
            }))
            .unwrap()
            .as_slice(),
            &[&k],
        )
        .unwrap();
        let mut verifier = DualRootVerifier::with_timestamp(root, None, now).unwrap();
        let matrix = CompatMatrix::default_v1();
        verifier
            .verify_bundle(
                &crate::verify::StagedUpdateBundle {
                    root_kind: authority_kind,
                    pack_kind,
                    channel,
                    target_path,
                    component_name: "grdr-daemon",
                    artifact_bytes: bytes,
                    timestamp: &ts,
                    snapshot: &snap,
                    targets: &empty_t,
                    binaries_targets: Some(&bin_t),
                    freshness: None,
                    dsse_envelope: &dsse,
                    compat_matrix: &matrix,
                },
                now,
            )
            .unwrap()
    }

    #[test]
    fn commit_window_and_crash_rollback_survive_host_reboot_with_lower_monotonic_clock() {
        let dir = private_test_base_dir().join(format!(
            "grdr-reboot-slot-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let signer = SigningKeypair::generate().unwrap();
        let mut mgr = SlotActivationManager::init_new(
            dir.clone(),
            UpdateAuthority::SelfManaged,
            signer,
            "1.0.0",
            1,
            b"bin-v1",
        )
        .unwrap();

        let v2 = verify_test_pack(
            TufRootKind::Project,
            PackKind::Binary,
            "binary",
            "1.1.0",
            2,
            b"bin-v2",
        );
        let now_s = 1_760_000_000i64;
        mgr.activate_verified_binary(&v2, Some(1), now_s, "boot-a", 5_000_000)
            .unwrap();
        // Accumulate 10m in boot-a before host reboot.
        assert!(
            mgr.confirm_stable_commit(now_s.saturating_add(600), "boot-a", 5_600_000)
                .is_err()
        );
        // Simulate host reboot: new boot_id and monotonic clock reset below 5_000_000ms.
        assert!(
            mgr.record_startup_crash(
                "boot-b-crash-1",
                now_s.saturating_add(700),
                "boot-b",
                10_000
            )
            .unwrap()
            .is_none()
        );
        // Remaining 20m healthy uptime in boot-b (1_210_000ms < 5_000_000ms) completes 30m window.
        mgr.confirm_stable_commit(now_s.saturating_add(1_900), "boot-b", 1_210_000)
            .unwrap();
        assert!(matches!(
            mgr.journal().pending_commit,
            PendingCommitWindow::Idle
        ));

        let v3 = verify_test_pack(
            TufRootKind::Project,
            PackKind::Binary,
            "binary",
            "1.2.0",
            3,
            b"bin-v3",
        );
        mgr.activate_verified_binary(
            &v3,
            Some(1),
            now_s.saturating_add(2_000),
            "boot-b",
            1_300_000,
        )
        .unwrap();
        assert!(
            mgr.record_startup_crash("c1", now_s.saturating_add(2_010), "boot-b", 1_310_000)
                .unwrap()
                .is_none()
        );
        assert!(
            mgr.record_startup_crash("c2", now_s.saturating_add(2_020), "boot-c", 5_000)
                .unwrap()
                .is_none()
        );
        let rolled = mgr
            .record_startup_crash("c3", now_s.saturating_add(2_030), "boot-c", 15_000)
            .unwrap()
            .expect("3rd crash across reboot must roll back");
        assert_eq!(rolled.version, "1.1.0");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_authority_allows_content_packs_and_refuses_binaries_and_pin_pause_persist() {
        let dir = private_test_base_dir()
            .join(format!("grdr-image-slot-{}", uuid::Uuid::now_v7().simple()));
        let signer = SigningKeypair::generate().unwrap();
        let mut mgr = SlotActivationManager::init_new(
            dir.clone(),
            UpdateAuthority::Image,
            signer.clone(),
            "1.0.0",
            1,
            b"bin-v1",
        )
        .unwrap();

        let bin = verify_test_pack(
            TufRootKind::Project,
            PackKind::Binary,
            "binary",
            "1.1.0",
            2,
            b"bin-v2",
        );
        assert!(matches!(
            mgr.activate_verified_binary(&bin, None, 1_760_000_000, "boot-1", 1_000),
            Err(UpdaterError::AuthorityDisallowed { .. })
        ));
        let det = verify_test_pack(
            TufRootKind::Project,
            PackKind::Detection,
            "detection",
            "1.2.0",
            5,
            br#"{"rules":[]}"#,
        );
        let rec = mgr.activate_verified_pack(&det).unwrap();
        assert_eq!(rec.active_generation, 5);

        let self_dir = private_test_base_dir()
            .join(format!("grdr-pin-slot-{}", uuid::Uuid::now_v7().simple()));
        let mut self_mgr = SlotActivationManager::init_new(
            self_dir.clone(),
            UpdateAuthority::SelfManaged,
            signer.clone(),
            "1.0.0",
            1,
            b"bin-v1",
        )
        .unwrap();
        self_mgr.set_pin(Some("1.0.5".into())).unwrap();
        self_mgr.set_pause(Some("maintenance".into())).unwrap();
        drop(self_mgr);
        let mut reopened = SlotActivationManager::open_existing(
            self_dir.clone(),
            UpdateAuthority::SelfManaged,
            signer,
        )
        .unwrap();
        assert!(matches!(
            reopened.activate_verified_binary(&bin, None, 1_760_000_000, "boot-1", 1_000),
            Err(UpdaterError::UpdatePaused { .. })
        ));
        reopened.set_pause(None).unwrap();
        assert!(matches!(
            reopened.activate_verified_binary(&bin, None, 1_760_000_000, "boot-1", 1_000),
            Err(UpdaterError::VersionPinned { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&self_dir);
    }

    struct ToggleFailStore {
        kp: SigningKeypair,
        fail_sign: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl grdr_os_keystore::device_keystore::DeviceKeyStore for ToggleFailStore {
        fn backend_kind(&self) -> grdr_os_keystore::device_keystore::DeviceKeyBackendKind {
            grdr_os_keystore::device_keystore::DeviceKeyBackendKind::WindowsCngTpm
        }

        fn custody_tier(&self) -> grdr_os_keystore::device_keystore::KeyCustodyTier {
            grdr_os_keystore::device_keystore::KeyCustodyTier::HardwareTpm
        }

        fn export_policy(&self) -> grdr_os_keystore::device_keystore::KeyExportPolicy {
            grdr_os_keystore::device_keystore::KeyExportPolicy::NonExportableHardware
        }

        fn probe_availability(
            &self,
        ) -> Result<(), grdr_os_keystore::device_keystore::DeviceKeyError> {
            Ok(())
        }

        fn load_or_create_key(
            &self,
            _label: &str,
            _scope: grdr_crypto::KeyFileScope,
        ) -> Result<
            grdr_os_keystore::device_keystore::DeviceKeyDescriptor,
            grdr_os_keystore::device_keystore::DeviceKeyError,
        > {
            self.load_existing_key(_label, _scope)?.ok_or_else(|| {
                grdr_os_keystore::device_keystore::DeviceKeyError::StoreFailed {
                    detail: "missing".into(),
                }
            })
        }

        fn load_existing_key(
            &self,
            _label: &str,
            _scope: grdr_crypto::KeyFileScope,
        ) -> Result<
            Option<grdr_os_keystore::device_keystore::DeviceKeyDescriptor>,
            grdr_os_keystore::device_keystore::DeviceKeyError,
        > {
            use base64::Engine as _;
            let pk = self.kp.public_key_bytes();
            Ok(Some(
                grdr_os_keystore::device_keystore::DeviceKeyDescriptor {
                    key_id: grdr_os_keystore::device_keystore::compute_device_key_id(&pk),
                    custody_tier: self.custody_tier(),
                    backend: self.backend_kind(),
                    algorithm: grdr_os_keystore::device_keystore::DeviceKeyAlgorithm::Ed25519,
                    key_protection: "hardware".into(),
                    public_key_b64: base64::engine::general_purpose::STANDARD.encode(pk),
                },
            ))
        }

        fn sign(
            &self,
            _label: &str,
            _scope: grdr_crypto::KeyFileScope,
            domain: &str,
            message: &[u8],
        ) -> Result<Vec<u8>, grdr_os_keystore::device_keystore::DeviceKeyError> {
            if self.fail_sign.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(
                    grdr_os_keystore::device_keystore::DeviceKeyError::Unavailable {
                        backend: self.backend_kind(),
                        detail: "TPM busy".into(),
                    },
                );
            }
            let payload =
                grdr_os_keystore::device_keystore::domain_separated_device_message(domain, message);
            Ok(self.kp.sign_ed25519_raw(&payload).to_vec())
        }

        fn verify(
            &self,
            public_key: &[u8],
            algorithm: grdr_os_keystore::device_keystore::DeviceKeyAlgorithm,
            domain: &str,
            message: &[u8],
            signature: &[u8],
        ) -> Result<bool, grdr_os_keystore::device_keystore::DeviceKeyError> {
            grdr_os_keystore::device_keystore::verify_device_signature(
                public_key, algorithm, domain, message, signature,
            )
        }
    }

    #[test]
    fn failing_signer_leaves_pack_files_journal_file_and_memory_unchanged() {
        use grdr_os_keystore::device_keystore::DeviceKeyStore as _;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = private_test_base_dir()
            .join(format!("grdr-fail-sign-{}", uuid::Uuid::now_v7().simple()));
        let fail_sign = Arc::new(AtomicBool::new(false));
        let store = Arc::new(ToggleFailStore {
            kp: SigningKeypair::from_seed([11u8; 32]),
            fail_sign: Arc::clone(&fail_sign),
        });
        let desc = store
            .load_existing_key("test-label", grdr_crypto::KeyFileScope::User)
            .unwrap()
            .unwrap();
        let signer = JournalSigner::in_store(
            store,
            "test-label".into(),
            grdr_crypto::KeyFileScope::User,
            desc,
        )
        .unwrap();
        let mut mgr = SlotActivationManager::init_new(
            dir.clone(),
            UpdateAuthority::SelfManaged,
            signer,
            "1.0.0",
            1,
            b"bin-v1",
        )
        .unwrap();
        let bin_v2 = verify_test_pack(
            TufRootKind::Project,
            PackKind::Binary,
            "binary",
            "1.1.0",
            2,
            b"bin-v2",
        );
        mgr.activate_verified_binary(&bin_v2, Some(1), 1_760_000_000, "boot-a", 1_000)
            .unwrap();
        let det_v1 = verify_test_pack(
            TufRootKind::Project,
            PackKind::Detection,
            "detection",
            "1.0.0",
            1,
            br#"{"v":1}"#,
        );
        mgr.activate_verified_pack(&det_v1).unwrap();
        let det_v2 = verify_test_pack(
            TufRootKind::Project,
            PackKind::Detection,
            "detection",
            "1.1.0",
            2,
            br#"{"v":2}"#,
        );

        let pack_file = dir.join("pack_detection.json");
        let lkg_file = dir.join("pack_detection.lkg.json");
        let journal_file = dir.join(SLOT_JOURNAL_FILE);
        let pack_before = std::fs::read(&pack_file).unwrap();
        let journal_before_bytes = std::fs::read(&journal_file).unwrap();
        let journal_before = mgr.journal().clone();

        fail_sign.store(true, Ordering::SeqCst);
        assert_eq!(
            mgr.activate_verified_pack(&det_v2).err().map(|e| e.code()),
            Some("GRDR-UPDATER-0021")
        );
        assert_eq!(
            mgr.record_startup_crash("c1", 1_760_000_010, "boot-a", 2_000)
                .err()
                .map(|e| e.code()),
            Some("GRDR-UPDATER-0021")
        );
        assert_eq!(
            mgr.confirm_stable_commit(1_760_002_000, "boot-a", 2_000_000)
                .err()
                .map(|e| e.code()),
            Some("GRDR-UPDATER-0021")
        );
        assert_eq!(
            mgr.set_pin(Some("1.1.0".into())).err().map(|e| e.code()),
            Some("GRDR-UPDATER-0021")
        );
        assert_eq!(
            mgr.set_pause(Some("maint".into())).err().map(|e| e.code()),
            Some("GRDR-UPDATER-0021")
        );
        assert_eq!(
            mgr.record_check_outcome(1_760_000_100, "ok")
                .err()
                .map(|e| e.code()),
            Some("GRDR-UPDATER-0021")
        );

        assert_eq!(std::fs::read(&pack_file).unwrap(), pack_before);
        assert!(
            !lkg_file.exists(),
            "LKG pack must not be written on sign failure"
        );
        assert_eq!(std::fs::read(&journal_file).unwrap(), journal_before_bytes);
        assert_eq!(mgr.journal(), &journal_before);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
