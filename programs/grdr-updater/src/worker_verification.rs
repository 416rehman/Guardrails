// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! TUF root rotation, bundle verification, and P7 gate handlers for the updater worker.

use super::*;

impl UpdaterWorkerState {
    pub(super) fn handle_rotate_root(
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
                    detail: "refusing root rotation without pinned initial TUF roots".to_string(),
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
                                .to_string(),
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
            active_slot: slot_label(active.slot).to_string(),
            active_version: active.version.clone(),
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: "root-rotated".to_string(),
        })
    }

    pub(super) fn handle_verify_and_activate(
        &mut self,
        cmd: &UpdaterCommandFrame,
        clock: &dyn Clock,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        match &self.verifier {
            WorkerVerifierState::Active(_) => {}
            WorkerVerifierState::Unpinned => {
                return Err(UpdaterError::TufVerification {
                    detail: "refusing update verification without pinned TUF roots".to_string(),
                });
            }
            WorkerVerifierState::ExpiredProjectRecovery { .. } => {
                return Err(UpdaterError::TufVerification {
                    detail: "persisted project root expired; rotate_root recovery required"
                        .to_string(),
                });
            }
        }
        let directive: VerifyAndActivateDirective =
            serde_json::from_slice(&cmd.payload).map_err(|e| UpdaterError::TufVerification {
                detail: format!("invalid verify_and_activate JSON: {e}"),
            })?;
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
                detail: "refusing update verification without pinned TUF roots".to_string(),
            });
        };
        let verified = verifier.verify_bundle(
            &StagedUpdateBundle {
                root_kind: TufRootKind::Project,
                pack_kind: PackKind::Binary,
                channel: &directive.channel,
                target_path: &directive.target_path,
                component_name: &directive.component_name,
                snapshot_published_unix_s: directive.snapshot_published_unix_s,
                artifact_bytes: &directive.artifact_bytes,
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
                detail: format!("invalid DSSE SignedBinaryStatement JSON: {e}"),
            })?;
        let effective_floor = signed_stmt.security_floor.filter(|&f| f > 0);
        let now_mono_ms = boot_mono_ms(clock)?;
        let snap = self.slots.activate_verified_binary(
            &verified,
            effective_floor,
            now.as_second(),
            now_mono_ms,
        )?;
        Ok(UpdaterEventFrame {
            journal_key_custody: String::new(),
            command_id: cmd.command_id.clone(),
            active_slot: slot_label(snap.slot).to_string(),
            active_version: snap.version,
            security_floor: self.slots.security_floor(),
            handover_active: false,
            ok: true,
            error_code: String::new(),
            detail: format!("activated:{}", snap.sha256),
        })
    }

    pub(super) fn handle_verify_p7(
        &self,
        cmd: &UpdaterCommandFrame,
    ) -> Result<UpdaterEventFrame, UpdaterError> {
        enforce_p7_json_purity("policy_core", &cmd.payload)?;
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
            detail: "p7-pure".to_string(),
        })
    }
}
