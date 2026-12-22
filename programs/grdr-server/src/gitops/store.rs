// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use grdr_model::PolicyPack;
use grdr_schema::limits::LimitsConfig;
use jiff::Timestamp;
use tokio::sync::{Mutex, OwnedMutexGuard};
use uuid::Uuid;

use crate::access::{RoleSource, Target};
use crate::auth::{AuthContext, PrincipalKind};
use crate::connect_error::ApiError;
use crate::store::AppState;
use crate::store::kv::{DurableKv, Expect, Versioned};

use super::binding::{failed_precondition, invalid_arg, not_found_change};
use super::diff::{compute_effective_hash, compute_policy_diff};
use super::lifecycle::{RolloutIntent, changed_underfoot};
use super::operations::{agent_propose_only_err, gitops_locked_err};
use super::simulate::run_four_bucket_simulation;
use super::types::{
    CreatePolicyChangeRequest, GitopsBinding, GitopsSourceKind, PolicyChangeRecord,
    PolicyChangeState, ProposerKind,
};

pub(crate) const NS_CHANGES: &str = "gitops.changes";
pub(crate) const NS_CANDIDATES: &str = "gitops.candidates";
pub(crate) const NS_BINDING: &str = grdr_ports::operator_namespaces::GITOPS_BINDING;
pub(crate) const NS_OPERATIONS: &str = grdr_ports::operator_namespaces::GITOPS_OPERATIONS;
pub(crate) const BINDING_KEY: &str = "global";

/// Applying a change that needs no approval writes policy directly.
pub(crate) const ROLLOUT_PERMISSION: &str = crate::access::perm::POLICY_DRAFT_WRITE;
const PROPOSE_PERMISSION: &str = crate::access::perm::POLICY_CHANGE_PROPOSE;

/// Held for the whole of a policy-pack or GitOps-binding write. Every such write, from either
/// plane, takes it first, so the lock check and the write it guards can never interleave.
pub type PolicyWriteGuard = OwnedMutexGuard<()>;

/// PolicyChanges, the GitOps binding, edit-anyway operations and cancelled LROs, all kept in the
/// durable store. The binding is one global record because the policy packs it guards are global.
#[derive(Clone)]
pub struct GitopsStore {
    pub(crate) kv: DurableKv,
    pub(crate) op_kv: DurableKv,
    pub(crate) limits: Arc<LimitsConfig>,
    policy_gate: Arc<Mutex<()>>,
}

pub(crate) fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{tenant_id}/{id}")
}

pub(crate) fn tenant_prefix(tenant_id: &str) -> String {
    format!("{tenant_id}/")
}

impl GitopsStore {
    pub fn new(state: &AppState) -> Self {
        Self::from_parts(
            state.kv.clone(),
            state.operator_plane.kv.clone(),
            Arc::clone(&state.limits),
            Arc::clone(&state.policy_gate),
        )
    }

    /// A store over one storage without a full `AppState`, keeping the tenant and operator
    /// realms apart the same way `AppState` does.
    #[cfg(test)]
    pub(crate) fn over_storage(
        storage: Option<Arc<crate::store::EmbeddedStorage>>,
        limits: Arc<LimitsConfig>,
    ) -> Result<Self, grdr_model::CodedError> {
        Ok(Self::from_parts(
            DurableKv::new(storage.clone())?,
            DurableKv::operator_in_memory()?,
            limits,
            Arc::default(),
        ))
    }

    fn from_parts(
        kv: DurableKv,
        op_kv: DurableKv,
        limits: Arc<LimitsConfig>,
        policy_gate: Arc<Mutex<()>>,
    ) -> Self {
        Self {
            kv,
            op_kv,
            limits,
            policy_gate,
        }
    }

    /// Takes the gate every policy-pack and binding write holds; always taken before a KV gate.
    pub(crate) async fn lock_policy_writes(&self) -> PolicyWriteGuard {
        Arc::clone(&self.policy_gate).lock_owned().await
    }

    pub fn is_agent_lineage(auth: &AuthContext) -> bool {
        auth.kind == PrincipalKind::AgentSession
            || auth.principal_id.starts_with("agent:")
            || auth.principal_id.starts_with("session:")
    }

    pub(crate) fn load_binding(&self) -> Result<Option<Versioned<GitopsBinding>>, ApiError> {
        Ok(self.op_kv.get(NS_BINDING, BINDING_KEY)?)
    }

    pub(crate) fn active_binding(&self) -> Result<Option<GitopsBinding>, ApiError> {
        Ok(self
            .load_binding()?
            .map(|b| b.value)
            .filter(|b| b.source != GitopsSourceKind::None))
    }

    /// Checks a direct console policy write is allowed and returns the gate the caller holds
    /// until the write is done, so a GitOps lock cannot land between the check and the write.
    pub async fn require_unlocked_for_direct_write(
        &self,
        auth: &AuthContext,
    ) -> Result<PolicyWriteGuard, ApiError> {
        if Self::is_agent_lineage(auth) {
            return Err(agent_propose_only_err(
                "AgentSession identities may only propose changes; direct writes are blocked.",
                "Use propose_policy_change / POST /v1/policy-changes and await human approval.",
            ));
        }
        let guard = self.lock_policy_writes().await;
        self.ensure_unlocked().await?;
        Ok(guard)
    }

    pub(crate) async fn ensure_unlocked(&self) -> Result<(), ApiError> {
        match self.active_binding()? {
            Some(binding) => Err(gitops_locked_err(&binding)),
            None => Ok(()),
        }
    }

    pub async fn list_changes(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<PolicyChangeRecord>, ApiError> {
        let rows = self
            .kv
            .list::<PolicyChangeRecord>(NS_CHANGES, &tenant_prefix(&auth.tenant_id))?;
        Ok(rows.into_iter().map(|(_, v)| with_version(v)).collect())
    }

    pub async fn get_change(
        &self,
        auth: &AuthContext,
        change_id: &str,
    ) -> Result<PolicyChangeRecord, ApiError> {
        self.load_change(auth, change_id).map(with_version)
    }

    pub(crate) fn load_change(
        &self,
        auth: &AuthContext,
        change_id: &str,
    ) -> Result<Versioned<PolicyChangeRecord>, ApiError> {
        self.kv
            .get(NS_CHANGES, &tenant_key(&auth.tenant_id, change_id))?
            .ok_or_else(|| not_found_change(change_id))
    }

    pub(crate) fn save_change(
        &self,
        record: &mut PolicyChangeRecord,
        loaded_version: u64,
    ) -> Result<(), ApiError> {
        record.updated_at = Timestamp::now().to_string();
        let version = self.kv.put(
            NS_CHANGES,
            &tenant_key(&record.tenant_id, &record.id),
            Expect::Version(loaded_version),
            record,
        )?;
        record.version = version;
        Ok(())
    }

    pub async fn create_change(
        &self,
        auth: &AuthContext,
        req: CreatePolicyChangeRequest,
        force_agent_lineage: bool,
    ) -> Result<PolicyChangeRecord, ApiError> {
        if req.title.trim().is_empty() {
            return Err(invalid_arg(
                "MISSING_TITLE",
                "PolicyChange title is required.",
            ));
        }
        if req.operations.is_empty() {
            return Err(invalid_arg(
                "EMPTY_POLICY_CHANGE",
                "PolicyChange requires at least one operation.",
            ));
        }
        let proposer_kind = if force_agent_lineage || Self::is_agent_lineage(auth) {
            ProposerKind::AgentSession
        } else {
            req.proposer_kind.unwrap_or(ProposerKind::Human)
        };
        let now = Timestamp::now().to_string();
        let id = format!("chg_{}", Uuid::now_v7().simple());
        let mut record = PolicyChangeRecord {
            id: id.clone(),
            version: 0,
            tenant_id: auth.tenant_id.clone(),
            title: req.title,
            description: req.description,
            state: PolicyChangeState::Draft,
            proposer_id: auth.principal_id.clone(),
            proposer_kind,
            proposer_sponsor: auth.sponsor.clone(),
            source_ref: req.source_ref,
            operations: req.operations,
            diff: None,
            check_errors: Vec::new(),
            replay_summary: None,
            simulation_job_id: None,
            rollout_ring: None,
            requires_human_approval: proposer_kind == ProposerKind::AgentSession,
            approved_by: None,
            denied_by: None,
            denied_reason: None,
            created_at: now.clone(),
            updated_at: now,
        };
        let _gate = self.kv.lock().await;
        self.reserve_change_slot(&auth.tenant_id)?;
        let version = self.kv.put(
            NS_CHANGES,
            &tenant_key(&auth.tenant_id, &id),
            Expect::Absent,
            &record,
        )?;
        record.version = version;
        Ok(record)
    }

    fn reserve_change_slot(&self, tenant_id: &str) -> Result<(), ApiError> {
        let cap = self.limits.server.rest.policy_changes_per_tenant;
        let rows = self
            .kv
            .list::<PolicyChangeRecord>(NS_CHANGES, &tenant_prefix(tenant_id))?;
        if rows.len() < cap {
            return Ok(());
        }
        let evictable = rows
            .iter()
            .filter(|(_, v)| {
                matches!(
                    v.value.state,
                    PolicyChangeState::Applied
                        | PolicyChangeState::Denied
                        | PolicyChangeState::Superseded
                )
            })
            .min_by(|a, b| a.1.value.created_at.cmp(&b.1.value.created_at));
        let Some((key, _)) = evictable else {
            return Err(failed_precondition(
                "POLICY_CHANGE_LIMIT_EXCEEDED",
                "PolicyChange store capacity reached.",
            ));
        };
        self.kv.delete(NS_CHANGES, key)?;
        self.kv.delete(NS_CANDIDATES, key)?;
        Ok(())
    }

    pub async fn check_change(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        change_id: &str,
    ) -> Result<PolicyChangeRecord, ApiError> {
        let current_packs = app_state
            .inner
            .read()
            .await
            .packs_for(&auth.tenant_id)
            .to_vec();
        let _gate = self.kv.lock().await;
        let loaded = self.load_change(auth, change_id)?;
        let loaded_version = loaded.version;
        let mut rec = loaded.value;
        authorize_change_proposer(&self.kv, &rec, auth)?;
        if matches!(
            rec.state,
            PolicyChangeState::Applied
                | PolicyChangeState::Denied
                | PolicyChangeState::Superseded
                | PolicyChangeState::Failed
        ) {
            return Err(failed_precondition(
                "INVALID_CHANGE_STATE",
                "Terminal PolicyChange cannot be re-checked.",
            ));
        }
        let (diff, candidate_packs, check_errors) =
            compute_policy_diff(&current_packs, &rec.operations)?;
        rec.requires_human_approval = rec.proposer_kind == ProposerKind::AgentSession
            || diff.is_widening
            || diff.promotes_enforcement;
        rec.diff = Some(diff);
        rec.check_errors = check_errors.clone();
        rec.state = if check_errors.is_empty() {
            PolicyChangeState::Checked
        } else {
            PolicyChangeState::Failed
        };
        let key = tenant_key(&auth.tenant_id, change_id);
        if check_errors.is_empty() {
            self.kv
                .put(NS_CANDIDATES, &key, Expect::Any, &candidate_packs)?;
        } else {
            self.kv.delete(NS_CANDIDATES, &key)?;
        }
        rec.version = loaded_version;
        self.save_change(&mut rec, loaded_version)?;
        Ok(rec)
    }

    pub(crate) fn load_candidates(
        &self,
        auth: &AuthContext,
        change_id: &str,
    ) -> Result<Option<Vec<PolicyPack>>, ApiError> {
        Ok(self
            .kv
            .get::<Vec<PolicyPack>>(NS_CANDIDATES, &tenant_key(&auth.tenant_id, change_id))?
            .map(|v| v.value))
    }

    pub async fn simulate_change(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        change_id: &str,
    ) -> Result<PolicyChangeRecord, ApiError> {
        let checked = self.check_change(app_state, auth, change_id).await?;
        if checked.state == PolicyChangeState::Failed {
            return Ok(checked);
        }
        let diff = checked.diff.clone().ok_or_else(|| {
            invalid_arg(
                "CHECK_MISSING_DIFF",
                "PolicyChange diff missing after check.",
            )
        })?;
        let candidate_packs = self.load_candidates(auth, change_id)?.unwrap_or_default();
        let local = app_state.outbox_mode() != crate::store::OutboxMode::Shared;
        let attempts: Vec<_> = {
            let guard = app_state.inner.read().await;
            guard
                .attempts
                .iter()
                .filter(|attempt| {
                    crate::store::org_owns_record(
                        &guard,
                        &auth.tenant_id,
                        app_state.org_id().as_str(),
                        &attempt.session_id,
                        &attempt.device_id,
                        local,
                    )
                })
                .cloned()
                .collect()
        };
        let summary = run_four_bucket_simulation(
            &attempts,
            &candidate_packs,
            &diff,
            self.limits.server.rest.replay_default_days,
        );
        let job_id = self.record_simulation_job(&checked.tenant_id, change_id, &summary)?;

        let _gate = self.kv.lock().await;
        let loaded = self.load_change(auth, change_id)?;
        let loaded_version = loaded.version;
        let mut rec = loaded.value;
        rec.replay_summary = Some(summary);
        rec.simulation_job_id = job_id;
        self.save_change(&mut rec, loaded_version)?;
        Ok(rec)
    }

    pub async fn apply_change(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        change_id: &str,
    ) -> Result<PolicyChangeRecord, ApiError> {
        let rec = self.get_change(auth, change_id).await?;
        authorize_change_proposer(&self.kv, &rec, auth)?;
        if rec.state == PolicyChangeState::Applied {
            return Ok(rec);
        }
        if matches!(
            rec.state,
            PolicyChangeState::Denied | PolicyChangeState::Superseded | PolicyChangeState::Failed
        ) {
            return Err(failed_precondition(
                "CHANGE_NOT_APPLICABLE",
                "Failed, denied, or superseded PolicyChanges cannot be applied.",
            ));
        }
        self.ensure_unlocked().await?;
        if rec.diff.is_none() {
            self.check_change(app_state, auth, change_id).await?;
        }
        let current = self.get_change(auth, change_id).await?;
        if current.state == PolicyChangeState::Failed {
            return Err(failed_precondition(
                "CHANGE_CHECK_FAILED",
                "PolicyChange validation errors must be resolved before apply.",
            ));
        }

        let is_agent =
            current.proposer_kind == ProposerKind::AgentSession || Self::is_agent_lineage(auth);
        if current.requires_human_approval || is_agent {
            let _gate = self.kv.lock().await;
            let loaded = self.load_change(auth, change_id)?;
            let loaded_version = loaded.version;
            if loaded_version != current.version {
                return Err(changed_underfoot());
            }
            let mut slot = loaded.value;
            authorize_change_proposer(&self.kv, &slot, auth)?;
            slot.requires_human_approval = true;
            slot.state = PolicyChangeState::AwaitingApproval;
            self.save_change(&mut slot, loaded_version)?;
            return Ok(slot);
        }
        crate::access::require(&self.kv, auth, ROLLOUT_PERMISSION)?;

        self.commit_rollout(
            app_state,
            auth,
            change_id,
            None,
            RolloutIntent::Apply {
                seen_version: current.version,
            },
        )
        .await
    }

    pub(crate) async fn current_effective_hash(app_state: &AppState) -> Result<String, ApiError> {
        compute_effective_hash(&app_state.inner.read().await.packs)
    }
}

/// Refuses contributor mutations on policy changes they did not propose unless they hold policy
/// write permission.
pub(crate) fn authorize_change_proposer(
    roles: &dyn RoleSource,
    rec: &PolicyChangeRecord,
    auth: &AuthContext,
) -> Result<(), ApiError> {
    let target = Target::PolicyChange {
        id: &rec.id,
        author: &rec.proposer_id,
        author_sponsor: rec.proposer_sponsor.as_deref(),
    };
    match crate::access::require_on(roles, auth, PROPOSE_PERMISSION, target) {
        Ok(()) => Ok(()),
        Err(propose_err) => match crate::access::require(roles, auth, ROLLOUT_PERMISSION) {
            Ok(()) => Ok(()),
            Err(write_err) if write_err.reason() != "PERMISSION_DENIED" => Err(write_err),
            Err(_) => Err(propose_err),
        },
    }
}

pub(crate) fn with_version(v: Versioned<PolicyChangeRecord>) -> PolicyChangeRecord {
    let mut rec = v.value;
    rec.version = v.version;
    rec
}
