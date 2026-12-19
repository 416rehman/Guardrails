// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Settles joins and keeps the enrolment record in step with the server. The organisation,
//! readers, locked rules and admission in the record come only from the server's signed check-in
//! reply: a join becomes `Pending` or `Joined` when that reply says so, an approval turns a
//! pending machine into a joined one, and a release returns the machine to standalone.

use grdr_model::enrolment::{CaptureLevel, DeviceAdmission, DeviceLifecycleState};
use grdr_model::enrolment_join::JoinProgress;
use grdr_model::{ContainmentOrigin, DeviceEnrolment, Grant};
use grdr_wire::limits::embedded_limits;

use crate::enrol_files::{current_record, remove_enrolment_key, rollback_join, write_record};
use crate::enrol_join::{CODE_JOIN_REFUSED, CODE_JOIN_TIMEOUT, CODE_STATE, TIMEOUT_REASON, as_i64};
use crate::p8_scrub::scrub_p8_text;
use crate::runtime_loops::check_in_now;
use crate::state::{DaemonState, now_wall};
use crate::types::ServerEnrolment;
use crate::uplink::CheckinIntent;
use crate::uplink_transport::clear_enrolment_auth;

enum Step {
    Idle,
    Terms,
    Expired { attempt: u64 },
    CheckIn { attempt: u64 },
}

enum Next {
    Write(Box<DeviceLifecycleState>),
    Rollback,
    Nothing,
}

/// Moves a running join forward and writes new server terms into the record. Called from the
/// service loop.
pub(crate) fn drive(state: &DaemonState) {
    let now_ms = now_wall().as_millisecond();
    match next_step(state, now_ms) {
        Step::Idle => {}
        Step::Terms => report(apply_server_terms(state)),
        Step::Expired { attempt } => {
            fail_join(state, attempt, CODE_JOIN_TIMEOUT, TIMEOUT_REASON, false);
        }
        Step::CheckIn { attempt } => {
            match check_in_now(format!("join-checkin-{now_ms}"), state, CheckinIntent::Join) {
                Ok(()) => report(apply_server_terms(state)),
                Err(failure) if failure.refusal_final => fail_join(
                    state,
                    attempt,
                    CODE_JOIN_REFUSED,
                    &format!("{}: {}", failure.code, failure.reason),
                    false,
                ),
                Err(_) => {}
            }
        }
    }
}

fn report(result: Result<Option<DeviceLifecycleState>, String>) {
    if let Err(err) = result {
        tracing::warn!(error = %err, "the server's enrolment terms could not be recorded");
    }
}

fn next_step(state: &DaemonState, now_ms: i64) -> Step {
    let Some(interval) = embedded_limits()
        .ok()
        .map(|l| as_i64(l.enrolment_join_checkin_interval_ms))
    else {
        return Step::Idle;
    };
    let Ok(mut guard) = state.inner.lock() else {
        return Step::Idle;
    };
    if matches!(guard.server_enrolment, ServerEnrolment::Unapplied(_)) {
        return Step::Terms;
    }
    let Some(attempt) = guard.join.as_mut() else {
        return Step::Idle;
    };
    let JoinProgress::Joining { attempt: id, .. } = attempt.progress else {
        return Step::Idle;
    };
    if now_ms >= attempt.deadline_ms {
        Step::Expired { attempt: id }
    } else if now_ms >= attempt.next_checkin_ms {
        attempt.next_checkin_ms = now_ms.saturating_add(interval);
        Step::CheckIn { attempt: id }
    } else {
        Step::Idle
    }
}

/// Writes the terms of the latest verified reply into the record, once. Returns the record it
/// wrote, or `None` when there was nothing new to write.
pub(crate) fn apply_server_terms(
    state: &DaemonState,
) -> Result<Option<DeviceLifecycleState>, String> {
    let (terms, data_dir, history) = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_owned())?;
        let ServerEnrolment::Unapplied(terms) = &guard.server_enrolment else {
            return Ok(None);
        };
        (
            terms.clone(),
            guard.data_dir.clone(),
            usize::try_from(guard.last_recorder_head_seq).unwrap_or(usize::MAX),
        )
    };
    let current = current_record(state)?;
    let is_standalone_or_none = matches!(
        current,
        None | Some(DeviceLifecycleState::Standalone { .. })
    );
    let joining = match &current {
        Some(DeviceLifecycleState::Enrolling { started_at, .. }) => Some(*started_at),
        _ => None,
    };
    let next = match current.map(|record| next_record(record, &terms, history)) {
        Some(Next::Write(record)) => *record,
        Some(Next::Rollback) => {
            if let Some(attempt) = joining_attempt(state) {
                fail_join(
                    state,
                    attempt,
                    CODE_JOIN_REFUSED,
                    "the server released this machine before it finished joining",
                    false,
                );
            } else if let Some(started_at) = joining {
                rollback_join(state, started_at)?;
                if let Err(err) = remove_enrolment_key(&data_dir) {
                    tracing::warn!(error = %err, "the used enrolment key could not be removed");
                }
                clear_pending_join(state);
                clear_enrolment_auth(state);
            }
            let now_record = current_record(state)?;
            if matches!(
                now_record,
                Some(DeviceLifecycleState::Enrolling { started_at, .. })
                    if Some(started_at) == joining
            ) {
                return Err("rolling back the released join failed".to_owned());
            }
            if matches!(now_record, Some(DeviceLifecycleState::Enrolled { .. })) {
                return apply_server_terms(state);
            }
            if has_non_local_policy_for_standalone(state) {
                shed_org_policy_for_standalone(state)?;
            }
            mark_applied(state, &terms);
            return Ok(None);
        }
        None | Some(Next::Nothing) => {
            if is_standalone_or_none && has_non_local_policy_for_standalone(state) {
                shed_org_policy_for_standalone(state)?;
            }
            mark_applied(state, &terms);
            return Ok(None);
        }
    };
    let became_standalone = matches!(next, DeviceLifecycleState::Standalone { .. });
    let order = became_standalone.then(|| state.bundle_order());
    if let Some(ref order) = order {
        shed_org_policy_locally(state, order)?;
    }
    if let Err(err) = write_record(state, &next) {
        if let Some(ref order) = order
            && let Err(push_err) = state.push_bundle_in_order(order)
        {
            tracing::warn!(error = %push_err, "the standalone bundle could not be pushed to the engine");
        }
        if joining.is_some()
            && let Some(attempt) = joining_attempt(state)
        {
            fail_join(state, attempt, CODE_STATE, &err, true);
        }
        return Err(err);
    }
    if let Err(err) = remove_enrolment_key(&data_dir) {
        tracing::warn!(error = %err, "the used enrolment key could not be removed");
    }
    mark_applied(state, &terms);
    advance_join(state, terms.admission);
    clear_enrolment_auth(state);
    if let Some(ref order) = order {
        state.push_bundle_in_order(order)?;
    }
    Ok(Some(next))
}

pub(crate) fn has_non_local_policy_for_standalone(state: &DaemonState) -> bool {
    let Ok(guard) = state.inner.lock() else {
        return true;
    };
    let local_key_id = guard.signing_key.key_id();
    let essentials = grdr_model::eval::essentials_pack();
    let has_non_local_pack = guard
        .packs
        .iter()
        .any(|pack| !is_local_pack(pack, local_key_id));
    let has_non_local_grant = guard
        .grants
        .iter()
        .any(|grant| !is_local_grant(&guard.local_grant_owners, grant));
    let has_org_containment = guard
        .containments
        .iter()
        .any(|record| record.origin == ContainmentOrigin::Server);
    let has_non_local_floor_rule = guard.floor.doc.rules.iter().any(|rule| {
        !essentials.rules.iter().any(|e| e.id == rule.rule_id)
            && !guard
                .packs
                .iter()
                .filter(|pack| is_local_pack(pack, local_key_id))
                .any(|pack| pack.rules.iter().any(|r| r.id == rule.rule_id))
    });
    has_non_local_pack
        || has_non_local_grant
        || has_org_containment
        || has_non_local_floor_rule
        || guard.fleet != crate::state::FleetEnrollment::Unenrolled
        || !matches!(guard.uplink, crate::state::UplinkState::LocalOnly)
}

/// Sheds organisation policy in memory and persists the standalone snapshot while holding
/// `order`, before `enrolment-state.json` or the running engine is updated.
pub(crate) fn shed_org_policy_locally(
    state: &DaemonState,
    _order: &crate::engine_bundle::BundleOrder<'_>,
) -> Result<(), String> {
    let now = crate::receipt_audit::now_wall_checked()?;
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| "daemon state lock poisoned".to_owned())?;
    if guard.lifecycle.is_recovery() {
        retain_local_policy_for_standalone(&mut guard, now);
        guard.fleet = crate::state::FleetEnrollment::Unenrolled;
        guard.uplink = crate::state::UplinkState::LocalOnly;
        return Ok(());
    }
    let backup = crate::state::RuleStateBackup::capture(&guard);
    retain_local_policy_for_standalone(&mut guard, now);
    if let Err(err) = state.prepare_engine_bundle_from_data(&mut guard) {
        backup.restore(&mut guard);
        return Err(err);
    }
    guard.fleet = crate::state::FleetEnrollment::Unenrolled;
    guard.uplink = crate::state::UplinkState::LocalOnly;
    Ok(())
}

/// Drops organisation packs, grants, kill switches, and compiled org floor rules when returning
/// to standalone, keeping locally signed packs and local approvals, then recompiles and pushes
/// the standalone bundle to the engine.
pub(crate) fn shed_org_policy_for_standalone(state: &DaemonState) -> Result<(), String> {
    let order = state.bundle_order();
    shed_org_policy_locally(state, &order)?;
    state.push_bundle_in_order(&order)
}

fn is_local_pack(pack: &grdr_model::PolicyPack, local_key_id: &str) -> bool {
    pack.key_id.as_deref() == Some(local_key_id)
}

fn is_local_grant(
    local_grant_owners: &std::collections::HashMap<String, crate::state::CallerPrincipal>,
    grant: &Grant,
) -> bool {
    local_grant_owners.contains_key(&grant.grant_id)
        || grant.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX)
}

fn retain_local_policy_for_standalone(guard: &mut crate::state::DaemonData, now: jiff::Timestamp) {
    let local_key_id = guard.signing_key.key_id().to_owned();
    if guard
        .packs
        .iter()
        .any(|pack| !is_local_pack(pack, &local_key_id))
    {
        let previous_packs = std::mem::take(&mut guard.packs);
        guard.packs = previous_packs
            .iter()
            .filter(|pack| is_local_pack(pack, &local_key_id))
            .cloned()
            .collect();
        crate::approval_mutations::invalidate_approvals_for_rule_changes(
            guard,
            &previous_packs,
            now,
        );
    }
    let local_grant_owners = &guard.local_grant_owners;
    guard
        .grants
        .retain(|grant| is_local_grant(local_grant_owners, grant));
    if guard
        .containments
        .iter()
        .any(|record| record.origin == ContainmentOrigin::Server)
    {
        crate::approval_ops::invalidate_kill_switch_approvals(guard);
        guard
            .containments
            .retain(|record| record.origin == ContainmentOrigin::Local);
    }
    guard.prior_floor_rules.clear();
}

fn next_record(record: DeviceLifecycleState, terms: &DeviceEnrolment, history: usize) -> Next {
    match (record, terms.admission) {
        (DeviceLifecycleState::Standalone { .. }, _) => Next::Nothing,
        (DeviceLifecycleState::Enrolling { .. }, DeviceAdmission::Released) => Next::Rollback,
        (
            DeviceLifecycleState::Enrolled {
                profile,
                local_org_alias,
                ..
            },
            DeviceAdmission::Released,
        ) => Next::Write(Box::new(DeviceLifecycleState::Standalone {
            profile,
            capture_level: CaptureLevel::Metadata,
            local_org_id: local_org_alias,
            history_preserved_entries: history,
            updated_at: now_wall(),
        })),
        (
            DeviceLifecycleState::Enrolling {
                server_url,
                profile,
                capture_level,
                local_org_alias,
                backfill_audit,
                history_preserved_entries,
                project_root_fingerprint,
                deployment_root_fingerprint,
                fleet_trust,
                ..
            },
            admission,
        ) => Next::Write(Box::new(DeviceLifecycleState::Enrolled {
            server_url,
            profile,
            capture_level,
            local_org_alias,
            server_org_id: terms.org_id.clone(),
            readers: terms.readers.clone(),
            locked_rules: terms.locked_rules.clone(),
            admission,
            backfill_audit,
            history_preserved_entries,
            joined_at: now_wall(),
            project_root_fingerprint,
            deployment_root_fingerprint,
            fleet_trust,
        })),
        (
            DeviceLifecycleState::Enrolled {
                server_url,
                profile,
                capture_level,
                local_org_alias,
                server_org_id,
                readers,
                locked_rules,
                admission,
                backfill_audit,
                history_preserved_entries,
                joined_at,
                project_root_fingerprint,
                deployment_root_fingerprint,
                fleet_trust,
            },
            new_admission,
        ) => {
            if server_org_id == terms.org_id
                && readers == terms.readers
                && locked_rules == terms.locked_rules
                && admission == new_admission
            {
                return Next::Nothing;
            }
            Next::Write(Box::new(DeviceLifecycleState::Enrolled {
                server_url,
                profile,
                capture_level,
                local_org_alias,
                server_org_id: terms.org_id.clone(),
                readers: terms.readers.clone(),
                locked_rules: terms.locked_rules.clone(),
                admission: new_admission,
                backfill_audit,
                history_preserved_entries,
                joined_at,
                project_root_fingerprint,
                deployment_root_fingerprint,
                fleet_trust,
            }))
        }
    }
}

fn clear_pending_join(state: &DaemonState) {
    if let Ok(mut guard) = state.inner.lock()
        && matches!(
            guard.join.as_ref().map(|attempt| &attempt.progress),
            Some(JoinProgress::Pending { .. })
        )
    {
        guard.join = None;
    }
}

fn mark_applied(state: &DaemonState, terms: &DeviceEnrolment) {
    if let Ok(mut guard) = state.inner.lock()
        && matches!(&guard.server_enrolment, ServerEnrolment::Unapplied(held) if held == terms)
    {
        guard.server_enrolment = ServerEnrolment::Applied(terms.clone());
    }
}

fn joining_attempt(state: &DaemonState) -> Option<u64> {
    let guard = state.inner.lock().ok()?;
    match guard.join.as_ref()?.progress {
        JoinProgress::Joining { attempt, .. } => Some(attempt),
        _ => None,
    }
}

/// A join the server answered becomes `Pending` until an administrator approves the machine, and
/// `Joined` once the server admits it.
fn advance_join(state: &DaemonState, admission: DeviceAdmission) {
    let Ok(mut guard) = state.inner.lock() else {
        return;
    };
    if admission == DeviceAdmission::Released {
        if guard.join.as_ref().is_some_and(|attempt| {
            matches!(
                attempt.progress,
                JoinProgress::Pending { .. } | JoinProgress::Joined { .. }
            )
        }) {
            guard.join = None;
        }
        return;
    }
    let Some(attempt) = guard.join.as_mut() else {
        return;
    };
    let next = match (&attempt.progress, admission) {
        (
            JoinProgress::Joining {
                attempt,
                server_url,
            },
            DeviceAdmission::Pending,
        ) => JoinProgress::Pending {
            attempt: *attempt,
            server_url: server_url.clone(),
        },
        (
            JoinProgress::Joining {
                attempt,
                server_url,
            }
            | JoinProgress::Pending {
                attempt,
                server_url,
            },
            DeviceAdmission::Admitted,
        ) => JoinProgress::Joined {
            attempt: *attempt,
            server_url: server_url.clone(),
        },
        _ => return,
    };
    attempt.progress = next;
}

/// Ends join `attempt` as failed: the record goes back to the one the join replaced and the
/// enrolment key is removed. `server_admitted` says the server enrolled the machine first; the
/// server keeps that credential, so the next join waits for an administrator's release.
pub(crate) fn fail_join(
    state: &DaemonState,
    attempt: u64,
    code: &str,
    reason: &str,
    server_admitted: bool,
) {
    let Some((data_dir, started_at)) = state.inner.lock().ok().and_then(|guard| {
        let join = guard.join.as_ref()?;
        matches!(join.progress, JoinProgress::Joining { attempt: id, .. } if id == attempt)
            .then(|| (guard.data_dir.clone(), join.started_at))
    }) else {
        return;
    };
    let rollback_res = rollback_join(state, started_at);
    let remove_res = remove_enrolment_key(&data_dir);
    if let Err(err) = rollback_res.as_ref().and(remove_res.as_ref()) {
        tracing::warn!(error = %err, "restoring the record after a failed join failed");
    }
    if rollback_res.is_ok()
        && !matches!(
            current_record(state),
            Ok(Some(
                DeviceLifecycleState::Enrolled { .. } | DeviceLifecycleState::Enrolling { .. }
            ))
        )
        && has_non_local_policy_for_standalone(state)
        && let Err(err) = shed_org_policy_for_standalone(state)
    {
        tracing::warn!(error = %err, "shedding org policy after failed join failed");
    }
    if let Ok(mut guard) = state.inner.lock()
        && let Some(join) = guard.join.as_mut()
        && let JoinProgress::Joining {
            attempt: id,
            server_url,
        } = join.progress.clone()
        && id == attempt
    {
        join.progress = JoinProgress::Failed {
            attempt: id,
            server_url,
            code: code.to_owned(),
            reason: scrub_p8_text(reason),
            server_admitted,
        };
    }
    clear_enrolment_auth(state);
}
