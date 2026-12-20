// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Staged apply of an operator configuration revision (`20-O-4`, `D-70`). A revision takes effect
//! as `applying`, every target that gates the apply then reports its health, and the revision is
//! `applied` only when all of them are healthy. Otherwise the previous revision is restored and
//! the failing target and its reason go to the operator audit ledger.

use std::collections::BTreeMap;
use std::future::Future;
use std::time::{Duration, Instant};

use jiff::{SignedDuration, Timestamp};

use grdr_model::CodedError;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_STORE_IO};
use grdr_proto::api::operator::{ConfigRevisionEntry, OperatorRuntimeConfig};
use grdr_proto::common::{ErrorClass, RevisionMeta};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};

use super::AppState;
use super::operator_realm::seed::{
    ApplyHealth, OPERATOR_TARGETS, TargetProbe, TargetSpec, unchecked_target,
};
use super::operator_realm::{
    OperatorAuditSpec, OperatorPrecondition, RealmSource, SERVER_ACTOR, operator_state_revision,
};
use super::surfaces_operator_helpers::{
    config_to_proto, is_revision_widening, revision_to_proto, validate_operator_text_len,
};
use super::surfaces_operator_ops::record_probe;
use super::surfaces_types::{ConfigRevLifecycle, OperatorGovernanceState, OperatorRevisionRecord};

pub(crate) const CODE_CONFIG_ROLLED_BACK: &str = "GRDR-OPERATOR-0004";
const KIND_APPLYING: &str = "operator.config.applying";
const KIND_APPLIED: &str = "operator.config.applied";
const KIND_AUTO_ROLLED_BACK: &str = "operator.config.auto_rolled_back";

/// What one gating target reported after a revision took effect.
struct TargetReport {
    spec: &'static TargetSpec,
    health: Result<String, String>,
    elapsed_ms: u32,
}

/// The first gating target that was not healthy.
struct FailedTarget {
    name: &'static str,
    reason: String,
}

/// A revision that took effect, and the revision it replaced.
struct Applying {
    revision_id: String,
    previous_id: String,
}

impl TargetReport {
    fn failure(&self) -> Option<FailedTarget> {
        self.health.as_ref().err().map(|reason| FailedTarget {
            name: self.spec.name,
            reason: reason.clone(),
        })
    }
}

impl AppState {
    pub async fn apply_config_revision(
        &self,
        revision_id: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry, RevisionMeta), ApiError> {
        let target_id = revision_id.trim();
        if target_id.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Revision identifier is required.",
                "Select a validated staged revision.",
            )
            .into());
        }
        let applying = self.begin_apply(target_id, auth, if_match).await?;
        auth.mark_confirm_audit_recorded();
        let state = self.clone();
        let auth = auth.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        // Run probing and settlement on a server-owned task so client disconnects do not strand `applying`.
        drop(tokio::spawn(async move {
            let reports = state.probe_gating_targets().await;
            let failed = reports.iter().find_map(TargetReport::failure);
            let outcome = state
                .settle_apply(&applying, &reports, failed.as_ref(), &auth)
                .await;
            let _ = tx.send(outcome);
        }));
        rx.await.map_err(|_| {
            ApiError::from(CodedError::new(
                CODE_STORE_IO,
                "Configuration apply task ended before settling.",
                "Reload revisions; expired applies roll back automatically.",
            ))
        })?
    }

    /// Puts the revision in force as `applying` and keeps the revision it replaces to fall back to.
    async fn begin_apply(
        &self,
        target_id: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<Applying, ApiError> {
        let timeout_s =
            i64::try_from(self.limits.server.operator.settings_apply_timeout_s).unwrap_or(i64::MAX);
        let deadline_at = Timestamp::now()
            .checked_add(SignedDuration::from_secs(timeout_s))
            .map_err(|_| {
                CodedError::new(
                    CODE_INVALID_INPUT,
                    "settings_apply_timeout_s overflows the timestamp range.",
                    "Lower server.operator.settings_apply_timeout_s in contracts/limits.toml.",
                )
            })?
            .to_string();
        let precondition = Some(OperatorPrecondition {
            tenant_id: &auth.tenant_id,
            if_match,
        });
        let mutated = self
            .mutate_governance_with_ceiling(precondition, |op| {
                let idx = op
                    .revisions
                    .iter()
                    .position(|r| r.revision_id == target_id)
                    .ok_or_else(|| {
                        CodedError::new(
                            CODE_NOT_FOUND,
                            format!("Revision `{target_id}` was not found."),
                            "Stage a revision first.",
                        )
                    })?;
                refuse_while_applying(op)?;
                let awaiting = op.revisions.get(idx).is_some_and(|r| {
                    matches!(
                        r.state,
                        ConfigRevLifecycle::Validated | ConfigRevLifecycle::Draft
                    )
                });
                if !awaiting {
                    return Err(CodedError::new(
                        CODE_INVALID_INPUT,
                        format!("Revision `{target_id}` is not awaiting staged apply."),
                        "Stage a new draft or select a validated revision.",
                    )
                    .into());
                }
                let widening = op
                    .revisions
                    .get(idx)
                    .is_some_and(|r| is_revision_widening(&op.current, &r.config));
                if widening {
                    crate::step_up::require_step_up(auth)?;
                }
                let previous_id = op
                    .revisions
                    .iter()
                    .find(|r| r.state == ConfigRevLifecycle::Applied)
                    .map(|r| r.revision_id.clone())
                    .ok_or_else(no_applied_revision)?;
                for rev in &mut op.revisions {
                    if rev.state == ConfigRevLifecycle::Applied {
                        rev.state = ConfigRevLifecycle::Superseded;
                    }
                }
                let Some(slot) = op.revisions.get_mut(idx) else {
                    return Err(revision_missing().into());
                };
                slot.state = ConfigRevLifecycle::Applying;
                slot.previous_revision_id = Some(previous_id.clone());
                slot.apply_deadline_at = Some(deadline_at.clone());
                op.current = slot.config.clone();
                let spec = OperatorAuditSpec {
                    actor: auth.principal_id.clone(),
                    kind: KIND_APPLYING.to_owned(),
                    summary: auth.with_confirm_note(format!(
                        "Applying operator configuration revision {target_id}"
                    )),
                    target: target_id.to_owned(),
                };
                Ok(((slot.revision_id.clone(), previous_id), spec))
            })
            .await?;
        let (revision_id, previous_id) = mutated.outcome;
        Ok(Applying {
            revision_id,
            previous_id,
        })
    }

    /// Asks every gating target for its health, all within `settings_apply_timeout_s`.
    async fn probe_gating_targets(&self) -> Vec<TargetReport> {
        let timeout = Duration::from_secs(self.limits.server.operator.settings_apply_timeout_s);
        let gating = OPERATOR_TARGETS
            .iter()
            .filter(|spec| spec.apply_health == ApplyHealth::Gating);
        gather_reports(gating, timeout, |probe| self.probe_target(probe)).await
    }

    /// Ends `applying`: the revision becomes `applied`, or the previous revision is restored and
    /// the call fails naming the target.
    async fn settle_apply(
        &self,
        applying: &Applying,
        reports: &[TargetReport],
        failed: Option<&FailedTarget>,
        auth: &AuthContext,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry, RevisionMeta), ApiError> {
        let now = Timestamp::now();
        let max_chars = self.limits.server.operator.max_operator_note_chars;
        let revision_id = applying.revision_id.as_str();
        let mutated = self
            .mutate_governance_with_ceiling(None, |op| {
                for report in reports {
                    if !op.targets.iter().any(|t| t.id == report.spec.id) {
                        op.targets.push(unchecked_target(report.spec));
                    }
                    if let Some(slot) = op.targets.iter_mut().find(|t| t.id == report.spec.id) {
                        record_probe(slot, &report.health, report.elapsed_ms, now);
                    }
                }
                let idx = op
                    .revisions
                    .iter()
                    .position(|r| {
                        r.revision_id == revision_id && r.state == ConfigRevLifecycle::Applying
                    })
                    .ok_or_else(apply_interrupted)?;
                let Some(failed) = failed else {
                    let Some(slot) = op.revisions.get_mut(idx) else {
                        return Err(revision_missing().into());
                    };
                    slot.state = ConfigRevLifecycle::Applied;
                    slot.applied_at = Some(now.to_string());
                    slot.previous_revision_id = None;
                    slot.apply_deadline_at = None;
                    let spec = OperatorAuditSpec {
                        actor: auth.principal_id.clone(),
                        kind: KIND_APPLIED.to_owned(),
                        summary: auth.with_confirm_note(format!(
                            "Applied operator configuration revision {revision_id}"
                        )),
                        target: revision_id.to_owned(),
                    };
                    return Ok((slot.clone(), spec));
                };
                let cause = format!("{} failed its health check: {}", failed.name, failed.reason);
                restore_previous(op, idx, &applying.previous_id, &cause, max_chars)
            })
            .await?;
        if let Some(failed) = failed {
            return Err(rolled_back(revision_id, &applying.previous_id, failed));
        }
        Ok((
            config_to_proto(&mutated.outcome.config),
            revision_to_proto(&mutated.outcome),
            operator_state_revision(&auth.tenant_id, mutated.version),
        ))
    }

    /// Ends an apply the server stopped in the middle of, as a rollback to the revision it
    /// replaced, so a restart never leaves a revision `applying` and nothing applied.
    pub(crate) async fn recover_interrupted_apply(&self) {
        self.rollback_applying(
            None,
            "the server stopped before the health checks finished",
            "an interrupted configuration apply was rolled back at start",
        )
        .await;
    }

    /// Rolls back an `applying` revision whose persisted deadline has passed (or cannot be parsed).
    pub(crate) async fn reap_expired_apply(&self) {
        self.rollback_applying(
            Some(Timestamp::now()),
            "the health checks did not finish within the apply timeout",
            "an expired configuration apply was rolled back",
        )
        .await;
    }

    async fn rollback_applying(
        &self,
        only_expired_at: Option<Timestamp>,
        cause: &str,
        log_message: &str,
    ) {
        let max_chars = self.limits.server.operator.max_operator_note_chars;
        let recovered = self
            .mutate_governance_with_ceiling(None, |op| {
                let idx = op
                    .revisions
                    .iter()
                    .position(|r| r.state == ConfigRevLifecycle::Applying)
                    .ok_or_else(apply_interrupted)?;
                let Some(applying) = op.revisions.get(idx) else {
                    return Err(revision_missing().into());
                };
                if let Some(now) = only_expired_at
                    && parse_timestamp(applying.apply_deadline_at.as_deref())
                        .is_some_and(|deadline| deadline > now)
                {
                    return Err(apply_interrupted().into());
                }
                let previous_idx = find_previous_revision_index(&op.revisions, applying)
                    .ok_or_else(no_applied_revision)?;
                let Some(previous_id) = op
                    .revisions
                    .get(previous_idx)
                    .map(|r| r.revision_id.clone())
                else {
                    return Err(no_applied_revision().into());
                };
                restore_previous(op, idx, &previous_id, cause, max_chars)
            })
            .await;
        match recovered {
            Ok(done) => tracing::warn!(
                revision = %done.outcome.revision_id,
                "{log_message}"
            ),
            Err(_) if self.operator_realm.source() != &RealmSource::SharedStore => {}
            Err(err) => tracing::debug!(
                reason = %err.reason(),
                "no configuration apply needed recovery"
            ),
        }
    }

    pub async fn rollback_config_revision(
        &self,
        target_revision_id: Option<&str>,
        reason: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<(OperatorRuntimeConfig, ConfigRevisionEntry, RevisionMeta), ApiError> {
        let now = Timestamp::now();
        let reason_clean = validate_operator_text_len(
            &sanitize_inert_text(reason.trim()),
            self.limits.server.operator.max_operator_note_chars,
            "reason",
        )?;
        if reason_clean.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Rollback reason is required for operator audit trail.",
                "Provide a concise reason before rolling back.",
            )
            .into());
        }

        let explicit_target = target_revision_id.map(str::trim).filter(|s| !s.is_empty());
        let precondition = Some(OperatorPrecondition {
            tenant_id: &auth.tenant_id,
            if_match,
        });
        let mutated = self
            .mutate_governance_with_ceiling(precondition, |op| {
                refuse_while_applying(op)?;
                let restore_idx = if let Some(tid) = explicit_target {
                    let idx = op
                        .revisions
                        .iter()
                        .position(|r| r.revision_id == tid)
                        .ok_or_else(|| {
                            CodedError::new(
                                CODE_NOT_FOUND,
                                format!("Revision `{tid}` was not found."),
                                "Select a superseded or rolled-back configuration revision.",
                            )
                        })?;
                    let state = op.revisions.get(idx).map(|r| r.state);
                    if !matches!(
                        state,
                        Some(ConfigRevLifecycle::Superseded | ConfigRevLifecycle::RolledBack)
                    ) {
                        return Err(CodedError::new(
                            CODE_INVALID_INPUT,
                            format!("Revision `{tid}` cannot be used as a rollback target."),
                            "Select a superseded or previously rolled-back revision.",
                        )
                        .into());
                    }
                    idx
                } else {
                    op.revisions
                        .iter()
                        .position(|r| r.state == ConfigRevLifecycle::Superseded)
                        .ok_or_else(|| {
                            CodedError::new(
                                CODE_NOT_FOUND,
                                "No superseded prior configuration revision available to restore.",
                                "Apply a second revision before testing rollback.",
                            )
                        })?
                };

                let widening = op
                    .revisions
                    .get(restore_idx)
                    .is_some_and(|r| is_revision_widening(&op.current, &r.config));
                if widening {
                    crate::step_up::require_step_up(auth)?;
                }

                for rev in &mut op.revisions {
                    if rev.state == ConfigRevLifecycle::Applied {
                        rev.state = ConfigRevLifecycle::RolledBack;
                    }
                }
                let Some(slot) = op.revisions.get_mut(restore_idx) else {
                    return Err(CodedError::new(
                        CODE_NOT_FOUND,
                        "Target revision missing.",
                        "Reload.",
                    )
                    .into());
                };
                slot.state = ConfigRevLifecycle::Applied;
                slot.applied_at = Some(now.to_string());
                op.current = slot.config.clone();
                let spec = OperatorAuditSpec {
                    actor: auth.principal_id.clone(),
                    kind: "operator.config.rolled_back".to_owned(),
                    summary: auth.with_confirm_note(format!(
                        "Rolled back operator config to {}: {reason_clean}",
                        slot.revision_id
                    )),
                    target: slot.revision_id.clone(),
                };
                Ok((slot.clone(), spec))
            })
            .await?;

        auth.mark_confirm_audit_recorded();
        Ok((
            config_to_proto(&mutated.outcome.config),
            revision_to_proto(&mutated.outcome),
            operator_state_revision(&auth.tenant_id, mutated.version),
        ))
    }
}

/// Periodically rolls back `applying` revisions whose persisted deadline has passed.
pub(crate) async fn run_expired_apply_reaper(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(
        state.limits.server.operator.settings_apply_timeout_s.max(1),
    ));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        state.reap_expired_apply().await;
    }
}

pub(super) fn parse_timestamp(raw: Option<&str>) -> Option<Timestamp> {
    raw.and_then(|value| value.parse::<Timestamp>().ok())
}

pub(super) fn find_previous_revision_index(
    revisions: &[OperatorRevisionRecord],
    applying: &OperatorRevisionRecord,
) -> Option<usize> {
    applying
        .previous_revision_id
        .as_deref()
        .and_then(|prev| revisions.iter().position(|r| r.revision_id == prev))
        .or_else(|| {
            revisions
                .iter()
                .enumerate()
                .filter(|(_, r)| r.state == ConfigRevLifecycle::Superseded)
                .max_by_key(|(_, r)| parse_timestamp(r.applied_at.as_deref()))
                .map(|(idx, _)| idx)
        })
}

/// Probes each target in turn. A target that has not answered when `timeout` is spent has failed.
async fn gather_reports<F, Fut>(
    specs: impl Iterator<Item = &'static TargetSpec>,
    timeout: Duration,
    probe: F,
) -> Vec<TargetReport>
where
    F: Fn(TargetProbe) -> Fut,
    Fut: Future<Output = Result<String, String>>,
{
    let Some(deadline) = tokio::time::Instant::now().checked_add(timeout) else {
        return specs
            .map(|spec| TargetReport {
                spec,
                health: Err("Apply timeout overflows the clock range".to_owned()),
                elapsed_ms: 1,
            })
            .collect();
    };
    let mut reports = Vec::new();
    for spec in specs {
        let started = Instant::now();
        let health = tokio::time::timeout_at(deadline, probe(spec.probe))
            .await
            .unwrap_or_else(|_| {
                Err(format!(
                    "No report within the {} second apply timeout",
                    timeout.as_secs()
                ))
            });
        reports.push(TargetReport {
            spec,
            health,
            elapsed_ms: u32::try_from(started.elapsed().as_millis().max(1)).unwrap_or(u32::MAX),
        });
    }
    reports
}

/// One revision changes the running configuration at a time.
fn refuse_while_applying(op: &OperatorGovernanceState) -> Result<(), CodedError> {
    match op
        .revisions
        .iter()
        .find(|r| r.state == ConfigRevLifecycle::Applying)
    {
        None => Ok(()),
        Some(running) => Err(CodedError::new(
            CODE_CONFLICT,
            format!("Revision `{}` is still being applied.", running.revision_id),
            "Wait for it to be applied or rolled back, then try again.",
        )),
    }
}

/// Puts `previous_id` back in force and marks the revision at `idx` rolled back, for the audit
/// ledger to record with `cause`.
fn restore_previous(
    op: &mut OperatorGovernanceState,
    idx: usize,
    previous_id: &str,
    cause: &str,
    max_chars: usize,
) -> Result<(OperatorRevisionRecord, OperatorAuditSpec), ApiError> {
    let previous = op
        .revisions
        .iter_mut()
        .find(|r| r.revision_id == previous_id)
        .ok_or_else(revision_missing)?;
    previous.state = ConfigRevLifecycle::Applied;
    let restored = previous.config.clone();
    op.current = restored;
    let slot = op.revisions.get_mut(idx).ok_or_else(revision_missing)?;
    slot.state = ConfigRevLifecycle::RolledBack;
    slot.previous_revision_id = None;
    slot.apply_deadline_at = None;
    let spec = OperatorAuditSpec {
        actor: SERVER_ACTOR.to_owned(),
        kind: KIND_AUTO_ROLLED_BACK.to_owned(),
        summary: clip(
            &format!(
                "Rolled back operator configuration revision {} to {previous_id}: {cause}",
                slot.revision_id
            ),
            max_chars,
        ),
        target: slot.revision_id.clone(),
    };
    Ok((slot.clone(), spec))
}

fn clip(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn revision_missing() -> CodedError {
    CodedError::new(CODE_NOT_FOUND, "Revision missing.", "Reload.")
}

fn no_applied_revision() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "No applied configuration revision to fall back to.",
        "Restart the server to seed it, or restore operator_kv from a backup.",
    )
}

fn apply_interrupted() -> CodedError {
    CodedError::new(
        CODE_CONFLICT,
        "The revision is no longer applying.",
        "Reload the revisions and apply again if it is still needed.",
    )
}

fn rolled_back(revision_id: &str, previous_id: &str, failed: &FailedTarget) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_CONFIG_ROLLED_BACK.to_owned(),
        reason: "CONFIG_ROLLED_BACK".to_owned(),
        class: ErrorClass::Conflict,
        message: format!(
            "Revision `{revision_id}` was rolled back: {} failed its health check ({}).",
            failed.name, failed.reason
        ),
        fix: format!(
            "Revision `{previous_id}` is back in force. Fix the target, then apply the revision again."
        ),
        metadata: BTreeMap::new(),
    })
}

#[cfg(test)]
#[path = "surfaces_operator_rollout_tests.rs"]
mod tests;
