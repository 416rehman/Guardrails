// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The service runs `grdr join` and `grdr leave`. A join writes a joining record, which keeps the
//! record it replaces and the join's deadline, and the one-time enrolment key, then checks in
//! until the server's signed reply settles it (`enrol_settle`). A leave sends a last signed
//! check-in that asks the server to release the machine and returns to standalone once the
//! server's signed reply says it did. A forced leave returns to standalone even when the server
//! cannot be reached, or when the record on disk can no longer be verified.

use grdr_model::KeyPurpose;
use grdr_model::enrolment::{CaptureLevel, DeviceLifecycleState, LOCAL_ORG_ID};
use grdr_model::enrolment_join::{
    JoinAccepted, JoinProgress, JoinRequest, LeaveRequest, is_well_formed_enrolment_key,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{LocalRequestFrame, LocalResponseFrame};
use jiff::{SignedDuration, Timestamp};

use crate::dir_guard::DirTrust;
use crate::enrol_files::{
    current_record, remove_enrolment_key, rollback_join, write_enrolment_key, write_record,
};
use crate::enrol_settle::{apply_server_terms, fail_join};
use crate::enrol_shed::{
    has_non_local_policy_for_standalone, shed_org_policy_for_standalone, shed_org_policy_locally,
};
use crate::enrolment_record::CODE_ENROLMENT;
use crate::local_dispatch::{local_err, local_err_for_message, local_ok};
use crate::p8_scrub::scrub_p8_text;
use crate::runtime_loops::check_in_now;
use crate::state::{DaemonState, UplinkState, now_wall};
use crate::types::ServerEnrolment;
use crate::uplink::CheckinIntent;
use crate::uplink_transport::{EnrolmentAuth, bump_enrolment_auth_epoch, clear_enrolment_auth};

pub(crate) const CODE_JOIN_REFUSED: &str = "GRDR-ENROL-0006";
pub(crate) const CODE_JOIN_TIMEOUT: &str = "GRDR-ENROL-0007";
pub(crate) const CODE_LEAVE_REFUSED: &str = "GRDR-ENROL-0008";
pub(crate) const CODE_JOIN_CONFLICT: &str = "GRDR-ENROL-0009";
pub(crate) const CODE_STATE: &str = "GRDR-DAEM-0002";
pub(crate) const TIMEOUT_REASON: &str = "the server did not admit this machine in time; check \
    the server address, the network path and that the enrolment key is still active";

/// The join the service is running or last ran.
#[derive(Debug, Clone)]
pub(crate) struct JoinAttempt {
    pub(crate) progress: JoinProgress,
    /// When the join started; it names the joining record this attempt wrote.
    pub(crate) started_at: Timestamp,
    pub(crate) deadline_ms: i64,
    pub(crate) next_checkin_ms: i64,
}

/// What a join reserved under the state lock, so the disk work runs without it.
struct Reservation {
    attempt: u64,
    prior: Option<JoinAttempt>,
    data_dir: std::path::PathBuf,
    dir_trust: DirTrust,
    profile: grdr_model::InstallProfile,
    history_preserved_entries: usize,
}

type Refusal = (&'static str, String);

pub(crate) fn handle_join(req: &LocalRequestFrame, state: &DaemonState) -> LocalResponseFrame {
    let Ok(join) = serde_json::from_slice::<JoinRequest>(&req.payload) else {
        return local_err(req, CODE_ENROLMENT, "the join request is not valid");
    };
    match start_join(state, &join) {
        Ok(attempt) => match serde_json::to_vec(&JoinAccepted { attempt }) {
            Ok(payload) => local_ok(req, "joining", payload, Some(state.health_summary())),
            Err(err) => local_err(req, CODE_STATE, &err.to_string()),
        },
        Err((code, reason)) => local_err(req, code, &scrub_p8_text(&reason)),
    }
}

pub(crate) fn handle_leave(req: &LocalRequestFrame, state: &DaemonState) -> LocalResponseFrame {
    let request = if req.payload.is_empty() {
        LeaveRequest::default()
    } else {
        match serde_json::from_slice::<LeaveRequest>(&req.payload) {
            Ok(request) => request,
            Err(_) => return local_err(req, CODE_ENROLMENT, "the leave request is not valid"),
        }
    };
    match leave(state, request)
        .and_then(|record| serde_json::to_vec(&record).map_err(|e| (CODE_STATE, e.to_string())))
    {
        Ok(payload) => local_ok(req, "standalone", payload, Some(state.health_summary())),
        Err((code, reason)) => local_err_for_message(req, code, &scrub_p8_text(&reason)),
    }
}

/// Picks up a join a restart interrupted: one still inside its deadline resumes, one past it is
/// rolled back. Outside a join no enrolment key is kept.
pub(crate) fn resume_at_boot(state: &DaemonState) {
    let Some((data_dir, _)) = dirs(state) else {
        return;
    };
    let now = now_wall();
    let record = current_record(state).unwrap_or_else(|refusal| {
        tracing::warn!(%refusal, "the enrolment record is not followed");
        None
    });
    let Some(DeviceLifecycleState::Enrolling {
        server_url,
        started_at,
        deadline,
        ..
    }) = record
    else {
        if let Err(err) = remove_enrolment_key(&data_dir) {
            tracing::warn!(error = %err, "a leftover enrolment key could not be removed");
        }
        clear_enrolment_auth(state);
        return;
    };
    if let Ok(mut guard) = state.inner.lock() {
        guard.join = Some(JoinAttempt {
            progress: JoinProgress::Joining {
                attempt: 1,
                server_url,
            },
            started_at,
            deadline_ms: deadline.as_millisecond(),
            next_checkin_ms: now.as_millisecond(),
        });
    }
    if now >= deadline {
        fail_join(state, 1, CODE_JOIN_TIMEOUT, TIMEOUT_REASON, false);
    }
}

fn start_join(state: &DaemonState, join: &JoinRequest) -> Result<u64, Refusal> {
    let invalid = |reason: &str| (CODE_ENROLMENT, reason.to_owned());
    let limits = embedded_limits().map_err(|e| (CODE_STATE, e.to_string()))?;
    let token = join.enrol_token.trim();
    if !is_well_formed_enrolment_key(
        token,
        limits.enrolment_key_min_chars,
        limits.enrolment_key_max_chars,
    ) {
        return Err(invalid("the enrolment key is empty or malformed"));
    }
    let Some(deployment_id) = join.fleet_trust.deployment_id.clone() else {
        return Err(invalid("the server did not name its deployment"));
    };
    if !join
        .fleet_trust
        .pinned_keys
        .iter()
        .any(|key| key.allows(KeyPurpose::CheckinReply))
    {
        return Err(invalid("the server did not hand over a fleet key to pin"));
    }
    if join
        .deployment_root_fingerprint
        .as_deref()
        .is_some_and(|fp| !grdr_wire::enrolment_file::is_root_fingerprint(fp))
    {
        return Err(invalid("the deployment root fingerprint is malformed"));
    }
    let now = now_wall();
    let timeout = SignedDuration::from_millis(as_i64(limits.enrolment_join_timeout_ms));
    let deadline = now
        .checked_add(timeout)
        .map_err(|e| (CODE_STATE, e.to_string()))?;
    let reservation = reserve(state, &join.server_url, now, deadline)?;
    let auth = EnrolmentAuth {
        server_url: Some(join.server_url.clone()),
        deployment_id: Some(deployment_id),
        enroll_token: Some(token.to_owned()),
    };
    let written = write_joining_record(state, &reservation, join, &auth, now, deadline);
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| (CODE_STATE, "daemon state lock poisoned".to_owned()))?;
    let ours = guard
        .join
        .as_ref()
        .is_some_and(|j| j.progress.attempt() == reservation.attempt);
    match written {
        Ok(()) => {
            guard.uplink = UplinkState::LocalOnly;
            drop(guard);
            bump_enrolment_auth_epoch(state);
            Ok(reservation.attempt)
        }
        Err(refusal) => {
            if ours {
                guard.join = reservation.prior;
            }
            Err(refusal)
        }
    }
}

/// Claims the one join slot. A second join while one runs is refused here, before any file is
/// touched.
fn reserve(
    state: &DaemonState,
    server_url: &str,
    now: Timestamp,
    deadline: Timestamp,
) -> Result<Reservation, Refusal> {
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| (CODE_STATE, "daemon state lock poisoned".to_owned()))?;
    if let Some(JoinProgress::Joining { server_url, .. }) = guard.join.as_ref().map(|j| &j.progress)
    {
        return Err((
            CODE_JOIN_CONFLICT,
            format!("a join to {server_url} is already in progress"),
        ));
    }
    let attempt = guard
        .join
        .as_ref()
        .map_or(0, |j| j.progress.attempt())
        .saturating_add(1);
    let now_ms = now.as_millisecond();
    let prior = guard.join.replace(JoinAttempt {
        progress: JoinProgress::Joining {
            attempt,
            server_url: server_url.to_owned(),
        },
        started_at: now,
        deadline_ms: deadline.as_millisecond(),
        next_checkin_ms: now_ms,
    });
    guard.server_enrolment = ServerEnrolment::Unknown;
    Ok(Reservation {
        attempt,
        prior,
        data_dir: guard.data_dir.clone(),
        dir_trust: guard.dir_trust,
        profile: guard.install_profile,
        history_preserved_entries: usize::try_from(guard.last_recorder_head_seq)
            .unwrap_or(usize::MAX),
    })
}

fn write_joining_record(
    state: &DaemonState,
    reservation: &Reservation,
    join: &JoinRequest,
    auth: &EnrolmentAuth,
    now: Timestamp,
    deadline: Timestamp,
) -> Result<(), Refusal> {
    let previous = match current_record(state).map_err(|refusal| (CODE_ENROLMENT, refusal))? {
        Some(DeviceLifecycleState::Enrolling { previous, .. }) => previous.map(|record| *record),
        other => other,
    };
    if let Some((server_url, _)) = previous
        .as_ref()
        .and_then(DeviceLifecycleState::server_link)
        && server_url != join.server_url
    {
        return Err((
            CODE_JOIN_CONFLICT,
            format!("this machine is joined to {server_url}; run `grdr leave` first"),
        ));
    }
    if let Some(existing_fp) = previous
        .as_ref()
        .and_then(crate::fleet_root::record_deployment_root_fp)
        && join.deployment_root_fingerprint.as_deref() != Some(existing_fp)
    {
        return Err((
            CODE_JOIN_CONFLICT,
            format!(
                "this machine pins deployment root {existing_fp}; run `grdr leave` before removing or changing it"
            ),
        ));
    }
    let record = DeviceLifecycleState::Enrolling {
        server_url: join.server_url.clone(),
        profile: reservation.profile,
        capture_level: CaptureLevel::Metadata,
        local_org_alias: previous
            .as_ref()
            .map_or(LOCAL_ORG_ID, DeviceLifecycleState::local_org)
            .to_owned(),
        backfill_audit: join.backfill_audit,
        history_preserved_entries: reservation.history_preserved_entries,
        started_at: now,
        deadline,
        project_root_fingerprint: join.project_root_fingerprint.clone(),
        deployment_root_fingerprint: join.deployment_root_fingerprint.clone(),
        previous: previous.map(Box::new),
        fleet_trust: Box::new(join.fleet_trust.clone()),
    };
    record
        .validate()
        .map_err(|e| (CODE_ENROLMENT, e.to_string()))?;
    write_enrolment_key(&reservation.data_dir, reservation.dir_trust, auth)
        .map_err(|e| (CODE_STATE, e))?;
    if let Err(err) = write_record(state, &record) {
        let _ = remove_enrolment_key(&reservation.data_dir);
        clear_enrolment_auth(state);
        return Err((CODE_STATE, err));
    }
    Ok(())
}

fn leave(state: &DaemonState, request: LeaveRequest) -> Result<DeviceLifecycleState, Refusal> {
    let (data_dir, _) =
        dirs(state).ok_or_else(|| (CODE_STATE, "daemon state lock poisoned".to_owned()))?;
    let record = match current_record(state) {
        Ok(record) => record,
        Err(_) if request.force => return leave_locally(state, &data_dir),
        Err(refusal) => {
            return Err((
                CODE_ENROLMENT,
                format!("{refusal}; `grdr leave --force` returns this machine to standalone"),
            ));
        }
    };
    match record {
        Some(DeviceLifecycleState::Enrolled { .. }) => {}
        Some(DeviceLifecycleState::Enrolling { started_at, .. }) => {
            cancel_join(state, started_at);
            let rollback_res = rollback_join(state, started_at);
            let remove_res = remove_enrolment_key(&data_dir);
            clear_enrolment_auth(state);
            if let Err(err) = rollback_res.and(remove_res) {
                if request.force {
                    return leave_locally(state, &data_dir);
                }
                return Err((CODE_STATE, err));
            }
            let current = current_record(state).map_err(|e| (CODE_STATE, e))?;
            if !matches!(current, Some(DeviceLifecycleState::Enrolled { .. })) {
                shed_lingering_org_policy(state)?;
            }
            return Ok(current.unwrap_or_else(|| standalone(state)));
        }
        Some(record @ DeviceLifecycleState::Standalone { .. }) => {
            shed_lingering_org_policy(state)?;
            clear_stale_join_state(state, &data_dir)?;
            return Ok(record);
        }
        None => {
            shed_lingering_org_policy(state)?;
            clear_stale_join_state(state, &data_dir)?;
            return Ok(standalone(state));
        }
    }
    let record = match release_by_server(state) {
        Ok(record) => Ok(record),
        Err(_) if request.force => leave_locally(state, &data_dir),
        Err((code, reason)) => Err((
            code,
            format!("{reason}; `grdr leave --force` leaves without the server"),
        )),
    }?;
    if let Ok(mut guard) = state.inner.lock() {
        guard.join = None;
        guard.server_enrolment = crate::types::ServerEnrolment::Unknown;
    }
    Ok(record)
}

/// Sends the last check-in, which asks the server to release the machine, and writes the release
/// its signed reply carries.
fn release_by_server(state: &DaemonState) -> Result<DeviceLifecycleState, Refusal> {
    check_in_now(
        format!("leave-checkin-{}", now_wall().as_millisecond()),
        state,
        CheckinIntent::Leave,
    )
    .map_err(|failure| {
        (
            CODE_LEAVE_REFUSED,
            format!(
                "the server could not record the leave, so this machine stays joined: {}",
                failure.reason
            ),
        )
    })?;
    apply_server_terms(state).map_err(|e| (CODE_STATE, e))?;
    match current_record(state) {
        Ok(Some(record @ DeviceLifecycleState::Standalone { .. })) => Ok(record),
        _ => Err((
            CODE_LEAVE_REFUSED,
            "the server has not released this machine".to_owned(),
        )),
    }
}

/// Returns the machine to standalone without the server's confirmation. The server lists the
/// machine until an administrator releases it.
fn leave_locally(
    state: &DaemonState,
    data_dir: &std::path::Path,
) -> Result<DeviceLifecycleState, Refusal> {
    let order = state.bundle_order();
    shed_org_policy_locally(state, &order).map_err(|e| (CODE_STATE, e))?;
    let record = standalone(state);
    let persist = (|| -> Result<(), Refusal> {
        write_record(state, &record).map_err(|e| (CODE_STATE, e))?;
        clear_stale_join_state(state, data_dir)
    })();
    let push = state
        .push_bundle_in_order(&order)
        .map_err(|e| (CODE_STATE, e));
    persist?;
    push?;
    tracing::warn!(
        code = CODE_LEAVE_REFUSED,
        "left without the server's confirmation; it lists this machine until an administrator releases it"
    );
    Ok(record)
}

fn shed_lingering_org_policy(state: &DaemonState) -> Result<(), Refusal> {
    if has_non_local_policy_for_standalone(state) {
        shed_org_policy_for_standalone(state).map_err(|e| (CODE_STATE, e))?;
    } else {
        let order = state.bundle_order();
        state
            .resend_pending_in_order(&order)
            .map_err(|e| (CODE_STATE, e))?;
    }
    Ok(())
}

fn clear_stale_join_state(state: &DaemonState, data_dir: &std::path::Path) -> Result<(), Refusal> {
    clear_enrolment_auth(state);
    remove_enrolment_key(data_dir).map_err(|e| (CODE_STATE, e))?;
    if let Ok(mut guard) = state.inner.lock() {
        guard.join = None;
        guard.server_enrolment = ServerEnrolment::Unknown;
    }
    Ok(())
}

fn cancel_join(state: &DaemonState, started_at: Timestamp) {
    let Ok(mut guard) = state.inner.lock() else {
        return;
    };
    if let Some(attempt) = guard.join.as_mut()
        && attempt.started_at == started_at
        && let JoinProgress::Joining {
            attempt: id,
            server_url,
        } = attempt.progress.clone()
    {
        attempt.progress = JoinProgress::Failed {
            attempt: id,
            server_url,
            code: CODE_LEAVE_REFUSED.to_owned(),
            reason: "the join was cancelled by `grdr leave`".to_owned(),
            server_admitted: false,
        };
    }
}

fn standalone(state: &DaemonState) -> DeviceLifecycleState {
    let (profile, history) = state
        .inner
        .lock()
        .map_or((grdr_model::InstallProfile::User, 0), |guard| {
            (guard.install_profile, guard.last_recorder_head_seq)
        });
    DeviceLifecycleState::Standalone {
        profile,
        capture_level: CaptureLevel::Metadata,
        local_org_id: LOCAL_ORG_ID.to_owned(),
        history_preserved_entries: usize::try_from(history).unwrap_or(usize::MAX),
        updated_at: now_wall(),
    }
}

/// The private data folder and who must own it.
pub(crate) fn dirs(state: &DaemonState) -> Option<(std::path::PathBuf, DirTrust)> {
    let guard = state.inner.lock().ok()?;
    Some((guard.data_dir.clone(), guard.dir_trust))
}

pub(crate) fn as_i64(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX)
}

#[cfg(test)]
#[path = "enrol_join_tests.rs"]
mod tests;
