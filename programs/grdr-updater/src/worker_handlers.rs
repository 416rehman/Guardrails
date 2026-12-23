// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Command handlers delegated by [`crate::worker::UpdaterWorkerState`].

use grdr_model::update::UpdateAttemptOutcome;
use grdr_os_clock::Clock;
use grdr_update::{TufRootKind, UpdateSlot};
use grdr_wire::messages::{UpdaterCommandFrame, UpdaterEventFrame};
use grdr_wire::update_ipc::UpdateStatusSnapshot;

use crate::error::UpdaterError;
use crate::handover::boot_mono_ms;
use crate::slot_journal::{PendingCommitWindow, UpdateAuthority};
use crate::verify::DualRootVerifier;
use crate::worker::{UpdaterWorkerState, WorkerVerifierState};
use crate::worker_directives::{
    HandoverDirective, PauseDirective, PinDirective, RollbackDirective, RotateRootDirective,
    RotateRootPlan,
};

impl UpdaterWorkerState {
    pub(crate) fn query_slots_event(
        &self,
        command_id: &str,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let active = self.slots.active_slot();
        let journal = self.slots.journal();
        let handover_active = self.handover.peek_active(clock)?.is_some();
        let (pending_commit, pending_boot_id, accumulated_healthy_ms) =
            match &journal.pending_commit {
                PendingCommitWindow::Idle => (false, None, 0),
                PendingCommitWindow::Pending {
                    boot_id,
                    accumulated_healthy_ms,
                    ..
                } => (true, Some(boot_id.clone()), *accumulated_healthy_ms),
            };
        let (deployment_root_present, project_root_present) = match &self.verifier {
            WorkerVerifierState::Unpinned => (false, false),
            WorkerVerifierState::Active(_) => (true, true),
            WorkerVerifierState::ExpiredProjectRecovery {
                deployment_root, ..
            } => (deployment_root.is_some(), false),
        };
        let slot_bin = self.slots.slot_binary_path(active.slot);
        let active_binary_path = (active.entry_rel_path.is_some()
            || crate::fs_safe::path_exists_nofollow(&slot_bin).unwrap_or(false))
        .then(|| slot_bin.display().to_string());
        let snap = UpdateStatusSnapshot {
            installed_version: active.version.clone(),
            authority: journal.authority,
            active_slot: Some(slot_label(active.slot).to_owned()),
            active_version: Some(active.version.clone()),
            active_generation: active.generation,
            active_sha256: Some(active.sha256.clone()),
            active_binary_path,
            previous_slot: journal
                .previous
                .as_ref()
                .map(|p| slot_label(p.slot).to_owned()),
            previous_version: journal.previous.as_ref().map(|p| p.version.clone()),
            channel: self.channel.clone(),
            pinned_version: journal.pinned_version.clone(),
            paused: journal.paused_reason.is_some(),
            pause_reason: journal.paused_reason.clone(),
            pending_commit,
            pending_boot_id,
            accumulated_healthy_ms,
            startup_failures: journal.consecutive_crashes,
            last_check_at: journal.last_check_unix_s.map(|s| s.to_string()),
            last_result: journal.last_result.clone(),
            available_version: None,
            project_root_present,
            deployment_root_present,
            missing_root_reason: (!project_root_present)
                .then(|| "project-root.json missing or expired".to_owned()),
            slot_state: Some(format!("{:?}", journal.slot_state)),
            last_report: self.last_report.clone(),
        };
        let detail = serde_json::to_string(&snap).unwrap_or_else(|_| "slots".into());
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: command_id.to_owned(),
            active_slot: slot_label(active.slot).to_owned(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active,
            ok: true,
            error_code: String::new(),
            detail,
        })
    }

    pub(crate) fn handle_last_report(
        &self,
        cmd: &UpdaterCommandFrame,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let active = self.slots.active_slot();
        let detail = serde_json::to_string(&self.last_report).map_err(|e| UpdaterError::Io {
            detail: format!("serialize update report: {e}"),
        })?;
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_owned(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail,
        })
    }

    pub(crate) fn handle_prepare_handover(
        &self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        if self.slots.journal().authority == UpdateAuthority::Image {
            return Err(UpdaterError::AuthorityDisallowed {
                authority: self.slots.journal().authority.as_str().to_owned(),
                action: "prepare_handover".into(),
            });
        }
        let directive: HandoverDirective =
            serde_json::from_slice(&cmd.payload).map_err(|e| UpdaterError::HandoverInvalid {
                detail: format!("invalid prepare_handover JSON: {e}"),
            })?;
        let expires_mono_ms =
            directive.prepare(&self.state_root, &self.slots, &self.handover, clock)?;
        let active = self.slots.active_slot();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_owned(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: true,
            ok: true,
            error_code: String::new(),
            detail: format!("handover-expires-mono-ms:{expires_mono_ms}"),
        })
    }

    pub(crate) fn handle_consume_handover(
        &self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let marker = self.handover.validate_and_consume(clock)?;
        let active = self.slots.active_slot();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_owned(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: format!("handover-consumed:{}", slot_label(marker.target_slot)),
        })
    }

    pub(crate) fn handle_confirm_commit(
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
        let boot_id = clock.boot_id().map_err(|e| UpdaterError::ClockFailed {
            detail: e.to_string(),
        })?;
        self.slots
            .confirm_stable_commit(now_s, &boot_id, now_mono_ms)?;
        let active = self.slots.active_slot();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_owned(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: "committed".to_owned(),
        })
    }

    pub(crate) fn handle_record_crash(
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
        let boot_id = clock.boot_id().map_err(|e| UpdaterError::ClockFailed {
            detail: e.to_string(),
        })?;
        let rolled_to =
            self.slots
                .record_startup_crash("daemon-crash-report", now_s, &boot_id, now_mono_ms)?;
        if let Some(prev) = &rolled_to {
            self.record_report(
                UpdateAttemptOutcome::RolledBack,
                &prev.version,
                slot_label(prev.slot),
                "",
                "automatic 3-crash rollback".into(),
                clock,
            );
        }
        let active = self.slots.active_slot();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_owned(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: match rolled_to {
                Some(prev) => format!("rolled-back-to:{}", slot_label(prev.slot)),
                None => "crash-recorded".to_owned(),
            },
        })
    }

    pub(crate) fn handle_rollback(
        &mut self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let dir: RollbackDirective = if cmd.payload.is_empty() {
            RollbackDirective { reason: None }
        } else {
            serde_json::from_slice(&cmd.payload).map_err(|e| {
                UpdaterError::SlotTransitionInvalid {
                    detail: format!("invalid rollback JSON: {e}"),
                }
            })?
        };
        let reason = dir
            .reason
            .unwrap_or_else(|| "operator-requested rollback".to_owned());
        let rolled = self.slots.rollback_to_previous(&reason)?;
        self.record_report(
            UpdateAttemptOutcome::RolledBack,
            &rolled.version,
            slot_label(rolled.slot),
            "",
            reason,
            clock,
        );
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(rolled.slot).to_owned(),
            active_version: rolled.version,
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: format!("rolled-back-to:{}", slot_label(rolled.slot)),
        })
    }

    pub(crate) fn handle_set_pin(
        &mut self,
        cmd: &UpdaterCommandFrame,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let dir: PinDirective = serde_json::from_slice(&cmd.payload).map_err(|e| {
            UpdaterError::SlotTransitionInvalid {
                detail: format!("invalid set_pin JSON: {e}"),
            }
        })?;
        self.slots.set_pin(dir.version)?;
        let active = self.slots.active_slot();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_owned(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: match &self.slots.journal().pinned_version {
                Some(v) => format!("pinned:{v}"),
                None => "pin-cleared".to_owned(),
            },
        })
    }

    pub(crate) fn handle_set_pause(
        &mut self,
        cmd: &UpdaterCommandFrame,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let dir: PauseDirective = if cmd.payload.is_empty() {
            PauseDirective { reason: None }
        } else {
            serde_json::from_slice(&cmd.payload).map_err(|e| {
                UpdaterError::SlotTransitionInvalid {
                    detail: format!("invalid set_pause JSON: {e}"),
                }
            })?
        };
        self.slots.set_pause(dir.reason)?;
        let active = self.slots.active_slot();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_owned(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: match &self.slots.journal().paused_reason {
                Some(r) => format!("paused:{r}"),
                None => "resumed".to_owned(),
            },
        })
    }

    pub(crate) fn handle_rotate_root(
        &mut self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let dir: RotateRootDirective =
            serde_json::from_slice(&cmd.payload).map_err(|e| UpdaterError::TufVerification {
                detail: format!("invalid rotate_root JSON: {e}"),
            })?;
        let now = clock.now_wall().map_err(|e| UpdaterError::ClockFailed {
            detail: e.to_string(),
        })?;
        let (root_kind, plan) = dir.into_plan()?;
        match &mut self.verifier {
            WorkerVerifierState::Unpinned => {
                return Err(UpdaterError::TufVerification {
                    detail: "refusing root rotation without pinned initial TUF roots".into(),
                });
            }
            WorkerVerifierState::Active(verifier) => match plan {
                RotateRootPlan::Single(next) => verifier.rotate_root(root_kind, next, now)?,
                RotateRootPlan::Chain(chain) => {
                    verifier.rotate_root_chain(root_kind, &chain, now)?;
                }
            },
            WorkerVerifierState::ExpiredProjectRecovery {
                deployment_root,
                deployment_id,
            } => {
                if root_kind != TufRootKind::Project {
                    return Err(UpdaterError::TufVerification {
                        detail:
                            "expired persisted project root requires TufRootKind::Project recovery"
                                .into(),
                    });
                }
                let chain = match plan {
                    RotateRootPlan::Single(next) => vec![next],
                    RotateRootPlan::Chain(chain) => chain,
                };
                let recovered = DualRootVerifier::recover_expired_project_root(
                    &self.state_root,
                    &self.journal_signer,
                    &chain,
                    deployment_root.clone(),
                    deployment_id.as_deref(),
                    clock,
                )?;
                self.verifier = WorkerVerifierState::Active(Box::new(recovered));
            }
        }
        let active = self.slots.active_slot();
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(active.slot).to_owned(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: "root-rotated".to_owned(),
        })
    }
}

pub(crate) const fn slot_label(slot: UpdateSlot) -> &'static str {
    match slot {
        UpdateSlot::SlotA => "slot_a",
        UpdateSlot::SlotB => "slot_b",
    }
}

pub(crate) fn unknown_action_slot_fallback(action: &str) -> UpdaterError {
    UpdaterError::SlotTransitionInvalid {
        detail: format!("unknown updater action '{action}'"),
    }
}
