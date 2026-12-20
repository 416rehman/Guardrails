// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Setting, releasing and listing containment records of one organisation (design/18, D-30).

use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_model::eval::add_seconds;
use grdr_model::{
    AuditEntry, CodedError, ContainmentAction, ContainmentOrigin, ContainmentRecord,
    ContainmentState, KillScope, ReleaseContainmentInput, SetContainmentInput,
};
use grdr_proto::common::CollectionKind;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;

use super::AppState;
use super::StoreData;
use super::surfaces_exports::{OutboxMode, org_owns_device, owns_unassigned};

const SECONDS_PER_MINUTE: i64 = 60;

impl AppState {
    /// The organisation's records, newest first, after moving any that reached their expiry time
    /// to `expired`.
    pub(crate) async fn list_containments_for(&self, org_id: &str) -> Vec<ContainmentRecord> {
        if let Err(err) = self.sweep_containments(Timestamp::now()).await {
            tracing::warn!(code = %err.code, message = %err.message, "Could not sweep containment records");
        }
        self.inner.read().await.containments_for(org_id).to_vec()
    }

    pub(crate) async fn set_containment_as(
        &self,
        auth: &AuthContext,
        input: SetContainmentInput,
    ) -> Result<ContainmentRecord, CodedError> {
        let now = Timestamp::now();
        let org_id = auth.tenant_id.as_str();
        let local = self.outbox_mode() != OutboxMode::Shared;
        let expires_at = freeze_expiry(&input, now)?;
        let mut guard = self.inner.write().await;
        let target_id = owned_target(&guard, org_id, &input, local)?;
        let record = new_record(&input, target_id, auth, now, expires_at);
        let records = guard
            .containments_by_org
            .entry(org_id.to_owned())
            .or_default();
        if record.action == ContainmentAction::Freeze
            && records.iter().any(|held| {
                held.scope == record.scope
                    && held.target_id == record.target_id
                    && held.action == ContainmentAction::Kill
                    && held.is_enforcing(now)
            })
        {
            return Err(CodedError::new(
                CODE_CONFLICT,
                "Cannot replace an active kill with a freeze.",
                "Release the active kill record before setting a freeze.",
            ));
        }
        let replaced = records
            .iter_mut()
            .find(|held| {
                held.scope == record.scope
                    && held.target_id == record.target_id
                    && held.is_enforcing(now)
            })
            .map(|held| {
                held.state = ContainmentState::Released {
                    released_at: now,
                    released_by: record.actor.clone(),
                };
                held.id.clone()
            });
        records.insert(0, record.clone());
        let replacing = replaced
            .map(|old| format!(", replacing {old}"))
            .unwrap_or_default();
        let summary = format!(
            "{} {} `{}` as {}{replacing}: {}",
            action_verb(record.action),
            record.scope.as_str(),
            record.target_id,
            record.id,
            input.reason
        );
        self.commit_containment_change(&mut guard, auth, "containment.set", &record, summary)?;
        drop(guard);
        self.announce_containment(org_id, &record);
        Ok(record)
    }

    pub(crate) async fn release_containment_as(
        &self,
        auth: &AuthContext,
        input: ReleaseContainmentInput,
    ) -> Result<ContainmentRecord, ApiError> {
        let now = Timestamp::now();
        let org_id = auth.tenant_id.as_str();
        let mut guard = self.inner.write().await;
        let scope = guard
            .containments_by_org
            .get(org_id)
            .and_then(|records| {
                records
                    .iter()
                    .find(|record| record.id == input.id && record.state.is_open())
                    .map(|record| record.scope)
            })
            .ok_or_else(|| {
                ApiError::from(CodedError::new(
                    CODE_NOT_FOUND,
                    format!(
                        "No active containment record `{}` in this organisation.",
                        input.id
                    ),
                    "List the containment records and release one that is pending or in force.",
                ))
            })?;
        crate::access::require_kill_scope(self, auth, scope)?;
        let released = guard
            .containments_by_org
            .get_mut(org_id)
            .and_then(|records| {
                records
                    .iter_mut()
                    .find(|record| record.id == input.id && record.state.is_open())
            })
            .map(|record| {
                record.state = ContainmentState::Released {
                    released_at: now,
                    released_by: auth.principal_id.clone(),
                };
                record.clone()
            })
            .ok_or_else(|| {
                ApiError::from(CodedError::new(
                    CODE_NOT_FOUND,
                    format!(
                        "No active containment record `{}` in this organisation.",
                        input.id
                    ),
                    "List the containment records and release one that is pending or in force.",
                ))
            })?;
        let summary = format!(
            "Released {} `{}` ({}): {}",
            released.scope.as_str(),
            released.target_id,
            released.id,
            input.reason
        );
        self.commit_containment_change(
            &mut guard,
            auth,
            "containment.released",
            &released,
            summary,
        )?;
        drop(guard);
        self.announce_containment(org_id, &released);
        Ok(released)
    }

    fn commit_containment_change(
        &self,
        guard: &mut StoreData,
        auth: &AuthContext,
        kind: &str,
        record: &ContainmentRecord,
        summary: String,
    ) -> Result<(), CodedError> {
        guard.audit.insert(
            0,
            AuditEntry {
                policy_change: None,
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: Timestamp::now(),
                kind: kind.into(),
                actor: auth.principal_id.clone(),
                summary: auth.with_confirm_note(summary),
                target: record.id.clone(),
                org_id: Some(auth.tenant_id.clone()),
            },
        );
        self.persist_store(guard)?;
        auth.mark_confirm_audit_recorded();
        self.bump_revision(CollectionKind::Containments);
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }

    pub(super) fn announce_containment(&self, org_id: &str, record: &ContainmentRecord) {
        self.emit_live(
            org_id,
            crate::access::perm::FINDING_READ,
            "containment.updated",
            format!(
                "{} on {} `{}` is {}",
                action_label(record.action),
                record.scope.as_str(),
                record.target_id,
                record.state.as_str()
            ),
            None,
        );
    }
}

fn freeze_expiry(
    input: &SetContainmentInput,
    now: Timestamp,
) -> Result<Option<Timestamp>, CodedError> {
    match input.action {
        ContainmentAction::Kill => Ok(None),
        ContainmentAction::Freeze => input
            .duration_minutes
            .filter(|minutes| *minutes > 0)
            .map(|minutes| add_seconds(now, minutes.saturating_mul(SECONDS_PER_MINUTE)))
            .map(Some)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_INVALID_INPUT,
                    "A freeze needs a duration in minutes.",
                    "Set duration_minutes above zero, or kill the target.",
                )
            }),
    }
}

fn owned_target(
    guard: &StoreData,
    org_id: &str,
    input: &SetContainmentInput,
    local: bool,
) -> Result<String, CodedError> {
    let target = input.target_id.trim();
    if target == "*" && input.scope != KillScope::Organisation {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            "Wildcard target `*` is only valid for organisation scope.",
            "Specify a concrete device or session id, or use organisation scope.",
        ));
    }
    let owned = match input.scope {
        KillScope::Organisation => target == "*" || target == org_id,
        KillScope::Device => org_owns_device(guard, org_id, target, local),
        KillScope::Session => guard
            .respond
            .session_orgs
            .get(target)
            .map_or_else(|| owns_unassigned(org_id, local), |owner| owner == org_id),
    };
    if target.is_empty() || !owned {
        return Err(CodedError::new(
            CODE_NOT_FOUND,
            format!("Containment target `{target}` not found in this organisation."),
            "Select a session, device or the organisation your account owns.",
        ));
    }
    Ok(match input.scope {
        KillScope::Organisation => org_id.to_owned(),
        KillScope::Device | KillScope::Session => target.to_owned(),
    })
}

fn new_record(
    input: &SetContainmentInput,
    target_id: String,
    auth: &AuthContext,
    now: Timestamp,
    expires_at: Option<Timestamp>,
) -> ContainmentRecord {
    let id = format!("cnt_{}", Uuid::now_v7().simple());
    let target = (input.scope, target_id);
    let mut record = match expires_at {
        Some(expires_at) => ContainmentRecord::freeze(
            id,
            ContainmentOrigin::Server,
            target,
            input.reason.clone(),
            now,
            expires_at,
        ),
        None => ContainmentRecord::kill(
            id,
            ContainmentOrigin::Server,
            target,
            input.reason.clone(),
            now,
        ),
    };
    record.actor.clone_from(&auth.principal_id);
    record
}

const fn action_verb(action: ContainmentAction) -> &'static str {
    match action {
        ContainmentAction::Freeze => "Froze",
        ContainmentAction::Kill => "Killed",
    }
}

const fn action_label(action: ContainmentAction) -> &'static str {
    match action {
        ContainmentAction::Freeze => "Freeze",
        ContainmentAction::Kill => "Kill",
    }
}
