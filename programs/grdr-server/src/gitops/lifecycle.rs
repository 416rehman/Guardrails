// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_model::PolicyAuditSource;
use grdr_model::error::CODE_POLICY_DENIED;
use grdr_proto::common::ErrorClass;

use crate::auth::AuthContext;
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::store::AppState;

use super::audit::PolicyApplyAudit;
use super::binding::{apply_packs_to_store, failed_precondition};
use super::operations::{agent_propose_only_err, gitops_locked_err};
use super::store::{GitopsStore, NS_CANDIDATES, tenant_key};
use super::types::{
    ApproveChangeRequest, DenyChangeRequest, PolicyChangeRecord, PolicyChangeState, ProposerKind,
};

const ETAG_MISMATCH_REASON: &str = "ETAG_MISMATCH";

/// What the caller already established before asking for the rollout, and the version of the
/// change it established it on. `commit_rollout` re-checks both under the store lock.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RolloutIntent {
    Apply { seen_version: u64 },
    Approve { seen_version: u64 },
    Resume { seen_version: u64 },
}

impl RolloutIntent {
    fn seen_version(self) -> u64 {
        match self {
            Self::Apply { seen_version }
            | Self::Approve { seen_version }
            | Self::Resume { seen_version } => seen_version,
        }
    }
}

pub(crate) fn changed_underfoot() -> ApiError {
    crate::store::kv::etag_mismatch(
        "The PolicyChange changed while this request was in progress; read it again and retry.",
    )
}

fn step_up_error(message: &str, fix: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: CODE_POLICY_DENIED.into(),
        reason: "STEP_UP_REQUIRED".into(),
        class: ErrorClass::Permission,
        message: message.into(),
        fix: fix.into(),
        metadata: BTreeMap::new(),
    })
}

fn needs_step_up(rec: &PolicyChangeRecord) -> bool {
    rec.proposer_kind == ProposerKind::AgentSession
        || rec
            .diff
            .as_ref()
            .is_some_and(|d| d.is_widening || d.promotes_enforcement)
}

/// The checks each entry point made before the lock, made again on the record read under it.
fn revalidate_for_rollout(
    rec: &PolicyChangeRecord,
    auth: &AuthContext,
    intent: RolloutIntent,
) -> Result<(), ApiError> {
    let refuse = |message: &str| Err(failed_precondition("INVALID_CHANGE_STATE", message));
    match intent {
        RolloutIntent::Apply { .. } => {
            let is_agent = rec.proposer_kind == ProposerKind::AgentSession
                || GitopsStore::is_agent_lineage(auth);
            if rec.state != PolicyChangeState::Checked || rec.requires_human_approval || is_agent {
                return refuse(
                    "Only a checked change that needs no human approval can be applied.",
                );
            }
        }
        RolloutIntent::Approve { .. } => {
            if !matches!(
                rec.state,
                PolicyChangeState::Checked | PolicyChangeState::AwaitingApproval
            ) {
                return refuse("Only checked or awaiting-approval PolicyChanges can be approved.");
            }
            if rec.proposer_id == auth.principal_id {
                return refuse("A proposer cannot approve their own change.");
            }
            if needs_step_up(rec) && !auth.confirmation.is_step_up() {
                return Err(step_up_error(
                    "Widening, enforcing, or AgentSession PolicyChange approval requires step-up authentication.",
                    "Authenticate with step-up confirmation and retry.",
                ));
            }
        }
        RolloutIntent::Resume { .. } => {
            if rec.state != PolicyChangeState::Halted {
                return refuse("Only halted PolicyChanges can be resumed.");
            }
            if needs_step_up(rec) && !auth.confirmation.is_step_up() {
                return Err(step_up_error(
                    "Resuming widening or enforcing PolicyChanges requires step-up auth.",
                    "Authenticate with step-up confirmation and retry.",
                ));
            }
        }
    }
    Ok(())
}

impl GitopsStore {
    pub async fn approve_change(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        change_id: &str,
        req: ApproveChangeRequest,
    ) -> Result<PolicyChangeRecord, ApiError> {
        if Self::is_agent_lineage(auth) {
            return Err(agent_propose_only_err(
                "AgentSession identities cannot approve PolicyChanges.",
                "Require a human operator approval via Console or CLI.",
            ));
        }
        if !auth.allows_scope("policy:approve") {
            return Err(ApiError::new(ApiErrorInner {
                code: ConnectCode::PermissionDenied,
                grdr_code: CODE_POLICY_DENIED.into(),
                reason: "MISSING_APPROVE_SCOPE".into(),
                class: ErrorClass::Permission,
                message: "Approving a PolicyChange requires `policy:approve` scope.".into(),
                fix: "Authenticate with a principal carrying `policy:approve`.".into(),
                metadata: BTreeMap::new(),
            }));
        }
        self.ensure_unlocked().await?;
        let rec = self.get_change(auth, change_id).await?;
        if rec.proposer_id == auth.principal_id {
            return Err(ApiError::new(ApiErrorInner {
                code: ConnectCode::PermissionDenied,
                grdr_code: CODE_POLICY_DENIED.into(),
                reason: "PROPOSER_SELF_APPROVAL_FORBIDDEN".into(),
                class: ErrorClass::Permission,
                message: "PolicyChange proposer cannot self-approve their own change.".into(),
                fix: "Request approval from a distinct second reviewer.".into(),
                metadata: BTreeMap::new(),
            }));
        }
        if rec.state != PolicyChangeState::AwaitingApproval
            && rec.state != PolicyChangeState::Checked
        {
            return Err(failed_precondition(
                "INVALID_CHANGE_STATE",
                "Only checked or awaiting-approval PolicyChanges can be approved.",
            ));
        }
        if needs_step_up(&rec) && !auth.confirmation.is_step_up() {
            return Err(step_up_error(
                "Widening, enforcing, or AgentSession PolicyChange approval requires step-up authentication.",
                "Authenticate with step-up confirmation and retry.",
            ));
        }
        let note = (!req.note.trim().is_empty()).then_some(req.note.trim());
        self.commit_rollout(
            app_state,
            auth,
            change_id,
            note,
            RolloutIntent::Approve {
                seen_version: rec.version,
            },
        )
        .await
    }

    pub async fn deny_change(
        &self,
        auth: &AuthContext,
        change_id: &str,
        req: DenyChangeRequest,
    ) -> Result<PolicyChangeRecord, ApiError> {
        if Self::is_agent_lineage(auth) {
            return Err(failed_precondition(
                "AGENT_SESSION_PROPOSE_ONLY",
                "AgentSession cannot deny PolicyChanges.",
            ));
        }
        let _gate = self.kv.lock().await;
        let loaded = self.load_change(auth, change_id)?;
        let loaded_version = loaded.version;
        let mut slot = loaded.value;
        if matches!(
            slot.state,
            PolicyChangeState::Applied | PolicyChangeState::Denied | PolicyChangeState::Superseded
        ) {
            return Err(failed_precondition(
                "INVALID_CHANGE_STATE",
                "Terminal PolicyChange cannot be denied.",
            ));
        }
        slot.state = PolicyChangeState::Denied;
        slot.denied_by = Some(auth.principal_id.clone());
        slot.denied_reason = Some(req.reason);
        self.save_change(&mut slot, loaded_version)?;
        Ok(slot)
    }

    pub async fn cancel_change(
        &self,
        auth: &AuthContext,
        change_id: &str,
    ) -> Result<PolicyChangeRecord, ApiError> {
        if Self::is_agent_lineage(auth) {
            return Err(failed_precondition(
                "AGENT_SESSION_PROPOSE_ONLY",
                "AgentSession cannot cancel PolicyChanges.",
            ));
        }
        let _gate = self.kv.lock().await;
        let loaded = self.load_change(auth, change_id)?;
        let loaded_version = loaded.version;
        let mut slot = loaded.value;
        if matches!(
            slot.state,
            PolicyChangeState::Applied
                | PolicyChangeState::Denied
                | PolicyChangeState::Superseded
                | PolicyChangeState::Failed
        ) {
            return Err(failed_precondition(
                "INVALID_CHANGE_STATE",
                "Terminal or failed PolicyChange cannot be cancelled.",
            ));
        }
        slot.state = match slot.state {
            PolicyChangeState::RollingOut => PolicyChangeState::Halted,
            _ => PolicyChangeState::Superseded,
        };
        self.save_change(&mut slot, loaded_version)?;
        Ok(slot)
    }

    pub async fn resume_change(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        change_id: &str,
    ) -> Result<PolicyChangeRecord, ApiError> {
        if Self::is_agent_lineage(auth) {
            return Err(agent_propose_only_err(
                "AgentSession cannot resume PolicyChanges.",
                "Require a human operator.",
            ));
        }
        self.ensure_unlocked().await?;
        let rec = self.get_change(auth, change_id).await?;
        if rec.state != PolicyChangeState::Halted {
            return Err(failed_precondition(
                "CHANGE_NOT_HALTED",
                "Only halted PolicyChanges can be resumed.",
            ));
        }
        if needs_step_up(&rec) && !auth.confirmation.is_step_up() {
            return Err(step_up_error(
                "Resuming widening or enforcing PolicyChanges requires step-up auth.",
                "Authenticate with step-up confirmation and retry.",
            ));
        }
        self.commit_rollout(
            app_state,
            auth,
            change_id,
            None,
            RolloutIntent::Resume {
                seen_version: rec.version,
            },
        )
        .await
    }

    /// Writes the checked candidate packs. When the live packs no longer hash to the value the
    /// check saw, nothing is written: the change returns to `Draft` and must be checked again.
    pub(crate) async fn commit_rollout(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        change_id: &str,
        note: Option<&str>,
        intent: RolloutIntent,
    ) -> Result<PolicyChangeRecord, ApiError> {
        let _gate = self.kv.lock().await;
        if let Some(binding) = self.active_binding()? {
            return Err(gitops_locked_err(&binding));
        }
        let loaded = self.load_change(auth, change_id)?;
        let loaded_version = loaded.version;
        if loaded_version != intent.seen_version() {
            return Err(changed_underfoot());
        }
        let mut rec = loaded.value;
        revalidate_for_rollout(&rec, auth, intent)?;
        let candidate_packs = self.load_candidates(auth, change_id)?.ok_or_else(|| {
            failed_precondition(
                "CHECK_REQUIRED",
                "PolicyChange must be checked before applying.",
            )
        })?;
        let diff = rec.diff.clone().ok_or_else(|| {
            failed_precondition(
                "CHECK_REQUIRED",
                "PolicyChange must be checked before applying.",
            )
        })?;
        let narrowing = !diff.is_widening && !diff.promotes_enforcement;
        let audit_summary = match note {
            Some(text) => format!("Applied PolicyChange {change_id}: {text}"),
            None => format!("Applied PolicyChange {change_id}"),
        };
        let source = match rec.proposer_kind {
            ProposerKind::Gitops => PolicyAuditSource::Git,
            ProposerKind::Terraform => PolicyAuditSource::Terraform,
            ProposerKind::AgentSession => PolicyAuditSource::Mcp,
            ProposerKind::Human => PolicyAuditSource::Api,
        };
        let approver = match intent {
            RolloutIntent::Apply { .. } => None,
            RolloutIntent::Approve { .. } => Some(auth.principal_id.as_str()),
            RolloutIntent::Resume { .. } => rec.approved_by.as_deref(),
        };
        if auth.principal_id.trim().is_empty() {
            return Err(crate::store::policy_ops::policy_subject_required().into());
        }
        if let Err(err) = apply_packs_to_store(
            app_state,
            candidate_packs,
            Some(&diff.effective_hash_before),
            PolicyApplyAudit {
                actor: &rec.proposer_id,
                approver,
                source,
                source_ref: Some(rec.source_ref.as_str()).filter(|source| !source.is_empty()),
                change_id,
                summary: &audit_summary,
            },
            None,
        )
        .await
        {
            if err.reason() == ETAG_MISMATCH_REASON {
                rec.state = PolicyChangeState::Draft;
                rec.diff = None;
                self.kv
                    .delete(NS_CANDIDATES, &tenant_key(&auth.tenant_id, change_id))?;
                self.save_change(&mut rec, loaded_version)?;
            }
            return Err(err);
        }
        rec.rollout_ring = Some(1);
        rec.approved_by = Some(auth.principal_id.clone());
        rec.state = if narrowing {
            PolicyChangeState::RollingOut
        } else {
            PolicyChangeState::Applied
        };
        self.save_change(&mut rec, loaded_version)?;
        Ok(rec)
    }
}
