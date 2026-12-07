// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Inherited-channel daemon worker state machine for `grdr-updater` (`docs/design/11`, `docs/design/24`).
//! Coordinates signed A/B slot state, `security_floor` enforcement, P7 pack purity,
//! persistent pinned `DualRootVerifier`, and `<= 2s` atomic handover markers.

use std::path::PathBuf;

use grdr_model::InstallProfile;
use grdr_os_clock::{Clock, SystemClock};
use grdr_os_keystore::device_keystore::KeyCustodyTier;
use grdr_update::{
    DsseEnvelope, FreshnessStatement, PackKind, RootMetadata, SignedMetadata, SnapshotMetadata,
    TargetsMetadata, TimestampMetadata, TufRootKind, UpdateSlot,
};
use grdr_wire::messages::{UpdaterCommandFrame, UpdaterEventFrame};
use serde::Deserialize;

use crate::cohort_fips::{worker_fips_self_test, worker_verify_handshake};
use crate::compat_config::resolve_worker_compat_matrix;
use crate::confine::confine_path_under_root;
use crate::error::UpdaterError;
use crate::fs_safe::ensure_safe_dir;
use crate::handover::{DEFAULT_HANDOVER_WINDOW_MS, HandoverCoordinator, boot_mono_ms};
use crate::journal_key::{JournalKeyCreation, JournalKeyStoreProbe, load_journal_signer};
use crate::journal_signer::JournalSigner;
use crate::p7_delta::enforce_p7_json_purity;
use crate::signed_state::{SLOT_JOURNAL_FILE, present_journals, slot_binary_exists};
use crate::slots::{SlotActivationManager, UpdateAuthority};
use crate::state_lock::StateLock;
use crate::tuf_journal::TUF_JOURNAL_FILE;
use crate::verify::{DualRootVerifier, StagedUpdateBundle, WorkerVerifierOpen};

pub use crate::worker_ipc::{run_stdio_daemon_worker, run_stdio_daemon_worker_with_config};

const INITIAL_SLOT_A_IMAGE: &[u8] = b"grdr-initial-slot-a";

/// Startup configuration provisioned by `grdr-daemon` or CLI for an `UpdaterWorkerState`.
#[derive(Clone, Debug)]
pub struct UpdaterWorkerConfig {
    pub authority: UpdateAuthority,
    pub install_profile: InstallProfile,
    pub project_root: Option<SignedMetadata<RootMetadata>>,
    pub deployment_root: Option<SignedMetadata<RootMetadata>>,
    pub deployment_id: Option<String>,
    /// What the host's hardware store for the journal key answered.
    pub journal_key_store: JournalKeyStoreProbe,
}

enum WorkerVerifierState {
    Unpinned,
    Active(Box<DualRootVerifier>),
    ExpiredProjectRecovery {
        deployment_root: Option<SignedMetadata<RootMetadata>>,
        deployment_id: Option<String>,
    },
}

/// Stateful worker managing verified slot transitions, handover markers, and persistent TUF roots.
pub struct UpdaterWorkerState {
    _state_lock: StateLock,
    state_root: PathBuf,
    journal_signer: JournalSigner,
    slots: SlotActivationManager,
    handover: HandoverCoordinator,
    verifier: WorkerVerifierState,
}

impl Default for UpdaterWorkerConfig {
    fn default() -> Self {
        Self {
            authority: UpdateAuthority::SelfManaged,
            install_profile: InstallProfile::User,
            project_root: None,
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
        }
    }
}

const fn default_handover_ms() -> u64 {
    DEFAULT_HANDOVER_WINDOW_MS
}

impl UpdaterWorkerState {
    /// Open worker with default `SelfManaged` authority and unpinned initial roots.
    pub fn open(state_root: PathBuf) -> Result<Self, UpdaterError> {
        let clock = SystemClock::new();
        Self::open_with_config(state_root, UpdaterWorkerConfig::default(), &clock)
    }

    /// Open worker with pinned initial TUF roots and strict anti-reset journal loading.
    pub fn open_with_config(
        state_root: PathBuf,
        config: UpdaterWorkerConfig,
        clock: &dyn Clock,
    ) -> Result<Self, UpdaterError> {
        ensure_safe_dir(&state_root)?;
        let state_lock = StateLock::acquire(&state_root)?;
        let signer = load_journal_signer(
            config.install_profile,
            &state_root,
            JournalKeyCreation::FirstStart,
            &config.journal_key_store,
        )?;
        let custody = signer.custody_tier();
        tracing::info!(
            custody_tier = custody.as_str(),
            key_protection = custody.status_protection_label(),
            "journal key custody"
        );
        let journals = present_journals(&state_root)?;
        let has_journal = |file: &str| journals.iter().any(|journal| journal.file == file);
        let slots = if has_journal(SLOT_JOURNAL_FILE) {
            SlotActivationManager::open_existing(
                state_root.clone(),
                config.authority,
                signer.clone(),
            )?
        } else if !journals.is_empty() {
            return Err(UpdaterError::JournalUntrusted {
                detail: format!(
                    "{SLOT_JOURNAL_FILE} is missing while other signed updater journals exist; refusing to start over"
                ),
            });
        } else if slot_binary_exists(&state_root)? {
            return Err(UpdaterError::SlotTransitionInvalid {
                detail: format!("slot binary exists without signed {SLOT_JOURNAL_FILE}"),
            });
        } else {
            SlotActivationManager::init_new(
                state_root.clone(),
                config.authority,
                signer.clone(),
                "0.1.0",
                1,
                INITIAL_SLOT_A_IMAGE,
            )?
        };
        let tuf_journal_exists = has_journal(TUF_JOURNAL_FILE);
        let verifier = if config.project_root.is_some() || tuf_journal_exists {
            match DualRootVerifier::open_or_await_recovery(
                &state_root,
                &signer,
                config.project_root,
                config.deployment_root,
                config.deployment_id.as_deref(),
                clock,
            )? {
                WorkerVerifierOpen::Active(v) => WorkerVerifierState::Active(v),
                WorkerVerifierOpen::ExpiredProjectRoot {
                    deployment_root,
                    deployment_id,
                } => WorkerVerifierState::ExpiredProjectRecovery {
                    deployment_root,
                    deployment_id,
                },
            }
        } else {
            WorkerVerifierState::Unpinned
        };
        let handover = HandoverCoordinator::new(&state_root);
        Ok(Self {
            _state_lock: state_lock,
            state_root,
            journal_signer: signer,
            slots,
            handover,
            verifier,
        })
    }

    fn trusted_project_root(&self) -> Option<&SignedMetadata<RootMetadata>> {
        match &self.verifier {
            WorkerVerifierState::Active(v) => v.project_root_signed(),
            WorkerVerifierState::Unpinned | WorkerVerifierState::ExpiredProjectRecovery { .. } => {
                None
            }
        }
    }

    /// How the journal key that seals this worker's state is held.
    #[must_use]
    pub fn journal_key_custody(&self) -> KeyCustodyTier {
        self.journal_signer.custody_tier()
    }

    #[must_use]
    pub const fn security_floor(&self) -> u64 {
        self.slots.security_floor()
    }

    /// Dispatch one `UpdaterCommandFrame` without failing open or rewriting pinned trust roots from payload.
    pub fn handle_command(
        &mut self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> UpdaterEventFrame {
        let res = match cmd.action.as_str() {
            "query_slots" => self.query_slots_event(&cmd.command_id, clock),
            "prepare_handover" => self.handle_prepare_handover(cmd, clock),
            "confirm_commit" => self.handle_confirm_commit(cmd, clock),
            "record_crash" => self.handle_record_crash(cmd, clock),
            "rotate_root" => self.handle_rotate_root(cmd, clock),
            "verify_and_activate" => self.handle_verify_and_activate(cmd, clock),
            "verify_pack_p7" => self.handle_verify_p7(cmd),
            "fips_self_test" => {
                let a = self.slots.active_slot();
                worker_fips_self_test(
                    cmd,
                    slot_label(a.slot),
                    &a.version,
                    self.slots.security_floor(),
                    clock,
                )
            }
            "verify_handshake" => {
                let a = self.slots.active_slot();
                worker_verify_handshake(
                    cmd,
                    &self.state_root,
                    self.trusted_project_root(),
                    slot_label(a.slot),
                    &a.version,
                    self.slots.security_floor(),
                    clock,
                )
            }
            other => Err(UpdaterError::SlotTransitionInvalid {
                detail: format!("unsupported updater action `{other}`"),
            }),
        };

        let mut event = match res {
            Ok(ev) => ev,
            Err(err) => self.error_event(&cmd.command_id, &err),
        };
        self.journal_key_custody()
            .as_str()
            .clone_into(&mut event.journal_key_custody);
        event
    }

    fn query_slots_event(
        &self,
        command_id: &str,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let active = self.slots.active_slot();
        let handover_active = self.handover.peek_active(clock)?.is_some();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: command_id.to_string(),
            active_slot: slot_label(active.slot).to_string(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active,
            ok: true,
            error_code: String::new(),
            detail: format!("generation:{}", active.generation),
        })
    }

    fn handle_prepare_handover(
        &self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let dir: HandoverDirective =
            serde_json::from_slice(&cmd.payload).map_err(|e| UpdaterError::HandoverInvalid {
                detail: format!("invalid handover directive JSON: {e}"),
            })?;
        let expires_mono_ms = dir.prepare(&self.state_root, &self.slots, &self.handover, clock)?;
        let active = self.slots.active_slot();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_string(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: true,
            ok: true,
            error_code: String::new(),
            detail: format!("expires_mono_ms:{expires_mono_ms}"),
        })
    }

    fn handle_confirm_commit(
        &mut self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let now_s = clock
            .now_wall()
            .map_err(|e| UpdaterError::ClockFailed {
                detail: e.to_string(),
            })?
            .as_second();
        let now_mono_ms = boot_mono_ms(clock)?;
        self.slots.confirm_stable_commit(now_s, now_mono_ms)?;
        let active = self.slots.active_slot();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_string(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: "committed".to_string(),
        })
    }

    fn handle_record_crash(
        &mut self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let now_s = clock
            .now_wall()
            .map_err(|e| UpdaterError::ClockFailed {
                detail: e.to_string(),
            })?
            .as_second();
        let now_mono_ms = boot_mono_ms(clock)?;
        let rolled_to =
            self.slots
                .record_startup_crash("daemon-crash-report", now_s, now_mono_ms)?;
        let active = self.slots.active_slot();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_string(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: match rolled_to {
                Some(prev) => format!("rolled-back-to:{}", slot_label(prev.slot)),
                None => "crash-recorded".to_string(),
            },
        })
    }

    fn error_event(&self, command_id: &str, err: &UpdaterError) -> UpdaterEventFrame {
        let active = self.slots.active_slot();
        let _ = &self.state_root;
        UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: command_id.to_string(),
            active_slot: slot_label(active.slot).to_string(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: false,
            error_code: err.code().to_string(),
            detail: err.to_string(),
        }
    }
}

const fn slot_label(slot: UpdateSlot) -> &'static str {
    match slot {
        UpdateSlot::SlotA => "slot_a",
        UpdateSlot::SlotB => "slot_b",
    }
}

#[path = "worker_directives.rs"]
mod directives;
#[path = "worker_verification.rs"]
mod verification;
use directives::{
    HandoverDirective, RotateRootDirective, RotateRootPlan, SignedBinaryStatement,
    VerifyAndActivateDirective,
};
