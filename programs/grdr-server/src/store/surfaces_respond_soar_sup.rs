// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Server-side crash-safe SOAR orchestration (`docs/design/18`).

use grdr_core::detect::response::KillSwitchScope;
use grdr_model::error::{CODE_CONFLICT, CODE_POLICY_STEP_UP};
use grdr_model::{CodedError, Device};

use crate::store::AppState;
use crate::store::surfaces_respond_playbooks::{
    ExecutionPrincipal, PlaybookAdvanceCtx, PlaybookMode, PlaybookPromotionProof,
    PlaybookRunJournal, PlaybookRunState, SoarPlaybookSpec, StepAdvanceOutcome,
    advance_next_pending_step, apply_blast_radius_drop, compute_soar_fleet_share_bp,
    initialize_or_validate_journal, verify_and_build_promotion_proof,
};

pub struct PromotePlaybookRequest<'a> {
    pub org_id: &'a str,
    pub spec: &'a SoarPlaybookSpec,
    pub author_id: &'a str,
    pub approver_id: &'a str,
    pub now_sec: i64,
}

pub struct RunPlaybookRequest {
    pub org_id: String,
    pub spec: SoarPlaybookSpec,
    pub principal: ExecutionPrincipal,
    pub scope: KillSwitchScope,
    pub pause_after_step_idx: Option<usize>,
    pub approve_manual_step_idx: Option<usize>,
    pub resume_run_id: Option<String>,
    pub now_sec: i64,
}

impl AppState {
    pub async fn respond_promote_playbook_to_live(
        &self,
        req: PromotePlaybookRequest<'_>,
    ) -> Result<PlaybookPromotionProof, CodedError> {
        let mut guard = self.inner.write().await;
        let digest = req.spec.digest_sha256()?;
        let key = format!("{digest}:{}", req.org_id);
        let sim_started = guard
            .respond
            .playbook_simulate_started
            .get(&key)
            .copied()
            .ok_or_else(|| {
                CodedError::new(
                    CODE_POLICY_STEP_UP,
                    "SOAR playbook must first run in Simulate mode before Live promotion",
                    "Execute playbook in Simulate mode and wait 7 days.",
                )
            })?;
        let proof = verify_and_build_promotion_proof(
            req.org_id,
            req.spec,
            req.author_id,
            req.approver_id,
            sim_started,
            req.now_sec,
        )?;
        guard.respond.playbook_promotions.insert(key, proof.clone());
        self.persist_store(&mut guard)?;
        Ok(proof)
    }

    pub async fn respond_run_playbook(
        &self,
        req: RunPlaybookRequest,
    ) -> Result<PlaybookRunJournal, CodedError> {
        let mut guard = self.inner.write().await;
        let spec_digest = req.spec.digest_sha256()?;
        let promo_key = format!("{spec_digest}:{}", req.org_id);
        let promotion_proof = guard.respond.playbook_promotions.get(&promo_key).cloned();
        let org_devices: Vec<Device> = guard
            .devices
            .iter()
            .filter(|d| {
                guard
                    .respond
                    .device_orgs
                    .get(&d.id)
                    .is_some_and(|o| o == &req.org_id)
            })
            .cloned()
            .collect();
        let fleet_share_bp = compute_soar_fleet_share_bp(&org_devices, &req.scope);
        let existing = match req.resume_run_id.as_deref() {
            Some(rid) => Some(
                guard
                    .respond
                    .playbook_runs
                    .iter()
                    .find(|r| r.run_id == rid)
                    .cloned()
                    .ok_or_else(|| {
                        CodedError::new(
                            CODE_CONFLICT,
                            "playbook run_id missing",
                            "Start run first.",
                        )
                    })?,
            ),
            None => None,
        };
        let ctx = PlaybookAdvanceCtx {
            org_id: &req.org_id,
            spec: &req.spec,
            principal: req.principal,
            scope: &req.scope,
            fleet_share_bp,
            approve_manual_step_idx: req.approve_manual_step_idx,
            promotion_proof: promotion_proof.as_ref(),
        };
        let mut journal = initialize_or_validate_journal(&ctx, existing.as_ref())?;
        if req.spec.mode == PlaybookMode::Simulate {
            if !guard
                .respond
                .playbook_simulate_started
                .contains_key(&promo_key)
                && guard.respond.playbook_simulate_started.len() >= 1_000
                && let Some(old_k) = guard
                    .respond
                    .playbook_simulate_started
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| k.clone())
            {
                guard.respond.playbook_simulate_started.remove(&old_k);
            }
            guard
                .respond
                .playbook_simulate_started
                .entry(promo_key)
                .or_insert(req.now_sec);
        }
        upsert_playbook_run(&mut guard.respond.playbook_runs, &journal)?;
        self.persist_store(&mut guard)?;

        if apply_blast_radius_drop(&mut journal, &ctx, &mut guard.findings) {
            upsert_playbook_run(&mut guard.respond.playbook_runs, &journal)?;
            self.persist_store(&mut guard)?;
            return Ok(journal);
        }

        loop {
            match advance_next_pending_step(&mut journal, &ctx)? {
                StepAdvanceOutcome::Executed(step_idx) => {
                    upsert_playbook_run(&mut guard.respond.playbook_runs, &journal)?;
                    self.persist_store(&mut guard)?;
                    if req.pause_after_step_idx == Some(step_idx) {
                        return Ok(journal);
                    }
                }
                StepAdvanceOutcome::PausedForManual | StepAdvanceOutcome::Finished => {
                    upsert_playbook_run(&mut guard.respond.playbook_runs, &journal)?;
                    self.persist_store(&mut guard)?;
                    return Ok(journal);
                }
            }
        }
    }
}

fn upsert_playbook_run(
    runs: &mut Vec<PlaybookRunJournal>,
    journal: &PlaybookRunJournal,
) -> Result<(), CodedError> {
    if let Some(slot) = runs.iter_mut().find(|r| r.run_id == journal.run_id) {
        *slot = journal.clone();
        return Ok(());
    }
    if runs.len() >= 1_000 {
        if let Some(pos) = runs.iter().position(|r| {
            matches!(
                r.state,
                PlaybookRunState::Completed
                    | PlaybookRunState::Simulated
                    | PlaybookRunState::DroppedToSimulateAndCompensated
            )
        }) {
            runs.remove(pos);
        } else {
            return Err(CodedError::new(
                CODE_CONFLICT,
                "active playbook run capacity reached",
                "Finish or cancel paused/running playbooks before starting more.",
            ));
        }
    }
    runs.push(journal.clone());
    Ok(())
}
