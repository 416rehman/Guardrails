// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Settles joins and keeps the enrolment record in step with the server. The organisation,
//! readers, locked rules and admission in the record come only from the server's signed check-in
//! reply: a join becomes `Pending` or `Joined` when that reply says so, an approval turns a
//! pending machine into a joined one, and a release returns the machine to standalone.

use grdr_model::DeviceEnrolment;
use grdr_model::enrolment::{CaptureLevel, DeviceAdmission, DeviceLifecycleState};
use grdr_model::enrolment_join::JoinProgress;
use grdr_wire::limits::embedded_limits;

use crate::enrol_files::{current_record, remove_enrolment_key, rollback_join, write_record};
use crate::enrol_join::{CODE_JOIN_REFUSED, CODE_JOIN_TIMEOUT, CODE_STATE, TIMEOUT_REASON, as_i64};
use crate::p8_scrub::scrub_p8_text;
use crate::runtime_loops::check_in_now;
use crate::state::{DaemonState, now_wall};
use crate::types::ServerEnrolment;
use crate::uplink::CheckinIntent;

enum Step {
    Idle,
    Terms,
    Expired { attempt: u64 },
    CheckIn { attempt: u64 },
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
            match check_in_now(
                format!("join-checkin-{now_ms}"),
                state,
                CheckinIntent::Routine,
            ) {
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
    let (terms, state_dir, data_dir, dir_trust, history) = {
        let guard = state
            .inner
            .lock()
            .map_err(|_| "daemon state lock poisoned".to_owned())?;
        let ServerEnrolment::Unapplied(terms) = &guard.server_enrolment else {
            return Ok(None);
        };
        (
            terms.clone(),
            guard.state_dir.clone(),
            guard.data_dir.clone(),
            guard.dir_trust,
            usize::try_from(guard.last_recorder_head_seq).unwrap_or(usize::MAX),
        )
    };
    let current = current_record(&state_dir);
    let joining = match &current {
        Some(DeviceLifecycleState::Enrolling { started_at, .. }) => Some(*started_at),
        _ => None,
    };
    let next = match current.map(|record| next_record(record, &terms, history)) {
        Some(Next::Write(record)) => *record,
        Some(Next::Rollback) => {
            let attempt = joining_attempt(state);
            if let Some(attempt) = attempt {
                fail_join(
                    state,
                    attempt,
                    CODE_JOIN_REFUSED,
                    "the server released this machine before it finished joining",
                    false,
                );
            }
            mark_applied(state, &terms);
            return Ok(None);
        }
        None | Some(Next::Nothing) => {
            mark_applied(state, &terms);
            return Ok(None);
        }
    };
    if let Err(err) = write_record(&state_dir, dir_trust, &next) {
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
    Ok(Some(next))
}

enum Next {
    Write(Box<DeviceLifecycleState>),
    Rollback,
    Nothing,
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
    let Some((state_dir, data_dir, dir_trust, started_at)) =
        state.inner.lock().ok().and_then(|guard| {
            let join = guard.join.as_ref()?;
            matches!(join.progress, JoinProgress::Joining { attempt: id, .. } if id == attempt)
                .then(|| {
                    (
                        guard.state_dir.clone(),
                        guard.data_dir.clone(),
                        guard.dir_trust,
                        join.started_at,
                    )
                })
        })
    else {
        return;
    };
    if let Err(err) = rollback_join(&state_dir, dir_trust, started_at)
        .and_then(|()| remove_enrolment_key(&data_dir))
    {
        tracing::warn!(error = %err, "restoring the record after a failed join failed");
    }
    let Ok(mut guard) = state.inner.lock() else {
        return;
    };
    if let Some(join) = guard.join.as_mut()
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
}
