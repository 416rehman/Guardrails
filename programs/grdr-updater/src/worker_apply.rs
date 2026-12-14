// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! TUF repository verification, payload staging/activation, and report handlers.

use grdr_model::update::{UpdateAttemptOutcome, UpdateReport};
use grdr_os_clock::Clock;
use grdr_update::PackKind;
use grdr_wire::messages::{UpdaterCommandFrame, UpdaterEventFrame};

use crate::compat_config::resolve_worker_compat_matrix;
use crate::error::UpdaterError;
use crate::handover::boot_mono_ms;
use crate::p7_delta::enforce_p7_json_purity;
use crate::pack_stage::{
    PreparedArtifact, prepare_binary_artifact, resolve_staged_payload_bytes,
    verify_staged_slot_executable,
};
use crate::slot_store::DEFAULT_SLOT_ENTRY_BINARY;
use crate::verify::StagedUpdateBundle;
use crate::worker::{UpdaterWorkerState, WorkerVerifierState};
use crate::worker_directives::{
    SignedBinaryStatement, VerifyAndActivateDirective, VerifyTufRepoDirective,
};
use crate::worker_handlers::slot_label;

impl UpdaterWorkerState {
    pub(crate) fn handle_verify_tuf_repo(
        &mut self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        let dir: VerifyTufRepoDirective =
            serde_json::from_slice(&cmd.payload).map_err(|e| UpdaterError::TufVerification {
                detail: format!("invalid verify_tuf_repo JSON: {e}"),
            })?;
        let now = clock.now_wall().map_err(|e| UpdaterError::ClockFailed {
            detail: e.to_string(),
        })?;
        let pinned = self.slots.journal().pinned_version.clone();
        let WorkerVerifierState::Active(verifier) = &mut self.verifier else {
            return Err(UpdaterError::TufVerification {
                detail: "refusing repository verification without pinned TUF roots".into(),
            });
        };
        let synced = verifier.sync_staged_repository(
            &dir.repo_dir,
            &dir.device_id,
            &dir.target_path,
            pinned.as_deref(),
            dir.consistent_snapshots,
            now,
        )?;
        self.slots.record_check_outcome(
            now.as_second(),
            &format!("verified:{}", synced.descriptor.version),
        )?;
        let active = self.slots.active_slot();
        let detail =
            serde_json::to_string(&synced.descriptor).unwrap_or_else(|_| "verified".into());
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

    pub(crate) fn handle_verify_and_activate(
        &mut self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        match &self.verifier {
            WorkerVerifierState::Unpinned => {
                return Err(UpdaterError::TufVerification {
                    detail: "refusing update verification without pinned TUF roots".into(),
                });
            }
            WorkerVerifierState::ExpiredProjectRecovery { .. } => {
                return Err(UpdaterError::TufVerification {
                    detail: "rotate_root recovery required before verify_and_activate (persisted project root expired)".into(),
                });
            }
            WorkerVerifierState::Active(_) => {}
        }
        let directive: VerifyAndActivateDirective =
            serde_json::from_slice(&cmd.payload).map_err(|e| UpdaterError::TufVerification {
                detail: format!("invalid verify_and_activate JSON: {e}"),
            })?;
        let pack_kind = directive.resolved_pack_kind();
        let root_kind = directive.resolved_root_kind();
        let active_pack_base = self
            .slots
            .slot_directory(self.slots.active_slot().slot)
            .map(|dir| dir.join("pack.grdrpack"))
            .filter(|p| p.exists());

        let (payload_bytes, _was_delta) = resolve_staged_payload_bytes(
            &self.state_root,
            directive.staged_pack_path.as_deref(),
            directive.delta_patch_path.as_deref(),
            active_pack_base.as_deref(),
            directive.artifact_bytes.as_deref(),
        )?;

        let now = clock.now_wall().map_err(|e| UpdaterError::ClockFailed {
            detail: e.to_string(),
        })?;
        let trusted_compat = resolve_worker_compat_matrix(
            Some(&self.state_root),
            self.trusted_project_root(),
            directive.compat_matrix_dsse.as_ref(),
            now,
        )?;
        let WorkerVerifierState::Active(verifier) = &mut self.verifier else {
            return Err(UpdaterError::TufVerification {
                detail: "refusing update verification without pinned TUF roots".into(),
            });
        };
        let verified = verifier.verify_bundle(
            &StagedUpdateBundle {
                root_kind,
                pack_kind,
                channel: &directive.channel,
                target_path: &directive.target_path,
                component_name: &directive.component_name,
                snapshot_published_unix_s: directive.snapshot_published_unix_s,
                artifact_bytes: &payload_bytes,
                timestamp: &directive.timestamp,
                snapshot: &directive.snapshot,
                targets: &directive.targets,
                binaries_targets: directive.binaries_targets.as_ref(),
                freshness: directive.freshness.as_ref(),
                dsse_envelope: &directive.dsse_envelope,
                compat_matrix: &trusted_compat,
            },
            now,
        )?;
        let decoded = directive.dsse_envelope.decode_payload().map_err(|e| {
            UpdaterError::TufVerification {
                detail: format!("failed to decode verified DSSE statement: {e}"),
            }
        })?;
        let signed_stmt: SignedBinaryStatement =
            serde_json::from_slice(&decoded).map_err(|e| UpdaterError::TufVerification {
                detail: format!("invalid verified DSSE statement JSON: {e}"),
            })?;

        if pack_kind != PackKind::Binary {
            let rec = self.slots.activate_verified_pack(&verified)?;
            let target_ver = rec.active_version.clone();
            let detail = format!(
                "pack-activated:{}:{}@{}",
                rec.channel, target_ver, rec.active_sha256
            );
            self.record_report(
                UpdateAttemptOutcome::Applied,
                &target_ver,
                &rec.channel,
                "",
                detail.clone(),
                clock,
            );
            let active = self.slots.active_slot();
            return Ok(UpdaterEventFrame {
                journal_key_custody: String::new(),
                command_id: cmd.command_id.clone(),
                active_slot: slot_label(active.slot).to_owned(),
                active_version: active.version.clone(),
                security_floor: self.slots.security_floor(),
                handover_active: false,
                ok: true,
                error_code: String::new(),
                detail,
            });
        }

        let prepared =
            prepare_binary_artifact(&payload_bytes, verified.version(), verified.generation())?;
        let now_mono_ms = boot_mono_ms(clock)?;
        let boot_id = clock.boot_id().map_err(|e| UpdaterError::ClockFailed {
            detail: e.to_string(),
        })?;
        let pgp_keyring = self.pgp_keyring.clone();
        let timeout_ms = self.self_test_timeout_ms;

        let activated = match prepared {
            PreparedArtifact::PackDirectory {
                files,
                entry_rel_path,
                binary_sig_rel_path,
                ..
            } => {
                let sig_rel = binary_sig_rel_path;
                let preflight = move |slot_dir: &std::path::Path, entry_bin: &std::path::Path| {
                    verify_staged_slot_executable(
                        slot_dir,
                        entry_bin,
                        sig_rel.as_deref(),
                        pgp_keyring.as_deref(),
                        timeout_ms,
                    )
                };
                self.slots.activate_verified_slot_directory(
                    &verified,
                    &files,
                    &entry_rel_path,
                    Some(&preflight),
                    signed_stmt.security_floor,
                    now.as_second(),
                    &boot_id,
                    now_mono_ms,
                )?
            }
            PreparedArtifact::SingleBinary {
                files,
                entry_rel_path,
            } => {
                let preflight = move |slot_dir: &std::path::Path, entry_bin: &std::path::Path| {
                    verify_staged_slot_executable(
                        slot_dir,
                        entry_bin,
                        None,
                        pgp_keyring.as_deref(),
                        timeout_ms,
                    )
                };
                self.slots.activate_verified_slot_directory(
                    &verified,
                    &files,
                    &entry_rel_path,
                    Some(&preflight),
                    signed_stmt.security_floor,
                    now.as_second(),
                    &boot_id,
                    now_mono_ms,
                )?
            }
        };

        let _ = DEFAULT_SLOT_ENTRY_BINARY;
        let slot_name = slot_label(activated.slot).to_owned();
        let detail = format!("activated:{slot_name}:{}", activated.sha256);
        self.record_report(
            UpdateAttemptOutcome::Applied,
            &activated.version,
            &slot_name,
            "",
            detail.clone(),
            clock,
        );
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_name,
            active_version: activated.version,
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail,
        })
    }

    pub(crate) fn handle_verify_p7(
        &self,
        cmd: &UpdaterCommandFrame,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        enforce_p7_json_purity("policy_core", &cmd.payload)?;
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
            detail: "p7-pure".to_owned(),
        })
    }

    pub(crate) fn record_report(
        &mut self,
        outcome: UpdateAttemptOutcome,
        target_version: &str,
        slot_or_channel: &str,
        reason_code: &str,
        reason: String,
        clock: &dyn Clock,
    ) {
        let now = clock.now_wall().unwrap_or(jiff::Timestamp::UNIX_EPOCH);
        let active = self.slots.active_slot();
        self.last_report = Some(UpdateReport {
            device_id: self.device_id.clone(),
            report_id: format!("upd-{}", now.as_millisecond()),
            channel: self.channel.clone(),
            outcome,
            from_version: active.version.clone(),
            target_version: target_version.to_owned(),
            active_slot: slot_or_channel.to_owned(),
            authority: self.slots.journal().authority,
            reason_code: reason_code.to_owned(),
            reason,
            reported_at: now,
        });
    }

    pub(crate) fn record_error_report(
        &mut self,
        action: &str,
        err: &UpdaterError,
        clock: &dyn Clock,
    ) {
        if !matches!(
            action,
            "verify_and_activate" | "rollback" | "verify_tuf_repo"
        ) {
            return;
        }
        let outcome = match err {
            UpdaterError::AuthorityDisallowed { .. }
            | UpdaterError::UpdatePaused { .. }
            | UpdaterError::VersionPinned { .. } => UpdateAttemptOutcome::Refused,
            _ => UpdateAttemptOutcome::Failed,
        };
        let active = self.slots.active_slot().clone();
        self.record_report(
            outcome,
            &active.version,
            slot_label(active.slot),
            err.code(),
            err.to_string(),
            clock,
        );
    }

    #[must_use]
    pub fn last_report(&self) -> Option<&UpdateReport> {
        self.last_report.as_ref()
    }
}
