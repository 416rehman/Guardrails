// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Turns an approved decision into the grant or command the daemon verifies.

use grdr_model::{ActionClass, ApprovalGrade, Grant, GrantScope};
use grdr_os_clock::{Clock, SystemClock};
use grdr_store_local::daemon_codecs::encode_grant_json;
use grdr_wire::messages::{LocalCommandKind, LocalResponseFrame};
use grdr_wire::peer_auth::Profile;
use jiff::SignedDuration;

use crate::assertion::{ApprovalStatement, StatementPurpose, StepUpNote};
use crate::error::ApproveError;
use crate::ipc::send_local_command;
use crate::os_presence::StepUpEvidence;

const ONE_HOUR_SECS: i64 = 3_600;

#[derive(Clone, Debug)]
pub struct ApprovalSpec {
    /// Identifier of the grant this approval creates.
    pub request_id: String,
    /// The daemon receipt that held the action; empty when the request did not start from one.
    pub receipt_id: String,
    /// Single-use challenge the daemon issued for this receipt; empty when none was issued.
    pub daemon_challenge: String,
    pub rule_id: String,
    pub session_id: String,
    pub action_class: ActionClass,
    pub target_pattern: String,
    pub scope: GrantScope,
    pub grade: ApprovalGrade,
    pub action_digest: String,
    pub summary: String,
}

pub fn resolve_device_id(daemon_reported: Option<&str>) -> Result<String, ApproveError> {
    match daemon_reported.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => Ok(id.to_owned()),
        None => Err(ApproveError::StepUpFailed(
            "device id missing from the daemon status".to_owned(),
        )),
    }
}

pub fn build_grant(device_id: String, spec: &ApprovalSpec) -> Result<Grant, ApproveError> {
    let target = spec.target_pattern.trim();
    if target.is_empty() || target == "*" || target == "**" {
        return Err(ApproveError::DeniedOrInvalid(
            "grant scope target cannot be empty or universal wildcard".to_owned(),
        ));
    }
    let now = SystemClock::new()
        .now_wall()
        .map_err(|e| ApproveError::DaemonIpc(format!("wall clock failed: {e}")))?;
    let (expires_at, remaining_uses) = match spec.scope {
        GrantScope::Once => {
            let ttl = grdr_wire::limits::embedded_limits()
                .map_err(|e| ApproveError::DaemonIpc(format!("limits unavailable: {e}")))?
                .once_grant_ttl_s;
            let expiry = now
                .checked_add(SignedDuration::from_secs(
                    i64::try_from(ttl).unwrap_or(i64::MAX),
                ))
                .map_err(|e| ApproveError::DaemonIpc(format!("expiry overflow: {e}")))?;
            (Some(expiry), Some(1))
        }
        GrantScope::Session => (None, None),
        GrantScope::OneHour => {
            let expiry = now
                .checked_add(SignedDuration::from_secs(ONE_HOUR_SECS))
                .map_err(|e| ApproveError::DaemonIpc(format!("expiry overflow: {e}")))?;
            (Some(expiry), None)
        }
    };
    Ok(Grant {
        grant_id: spec.request_id.clone(),
        rule_id: spec.rule_id.clone(),
        session_id: spec.session_id.clone(),
        device_id,
        action_class: spec.action_class,
        target_pattern: target.to_owned(),
        scope: spec.scope,
        grade: spec.grade,
        granted_at: now,
        expires_at,
        remaining_uses,
        note: String::new(),
        key_id: None,
        signature: None,
    })
}

pub fn command_statement(
    purpose: StatementPurpose,
    device_id: String,
    spec: &ApprovalSpec,
) -> Result<ApprovalStatement, ApproveError> {
    let now = SystemClock::new()
        .now_wall()
        .map_err(|e| ApproveError::DaemonIpc(format!("wall clock failed: {e}")))?;
    Ok(ApprovalStatement {
        purpose,
        device_id,
        request_id: spec.request_id.clone(),
        receipt_id: spec.receipt_id.clone(),
        daemon_challenge: spec.daemon_challenge.clone(),
        rule_id: spec.rule_id.clone(),
        session_id: spec.session_id.clone(),
        action_class: spec.action_class,
        target_pattern: spec.target_pattern.clone(),
        scope: spec.scope,
        grade: spec.grade,
        issued_at_unix_ms: u64::try_from(now.as_millisecond()).unwrap_or(0),
        action_digest: spec.action_digest.clone(),
        summary: spec.summary.clone(),
        expires_at: None,
        remaining_uses: None,
    })
}

pub fn prepare_statement(
    profile: Profile,
    endpoint_override: Option<&str>,
    statement: &ApprovalStatement,
) -> Result<ApprovalStatement, ApproveError> {
    let payload = serde_json::to_vec(statement)
        .map_err(|e| ApproveError::DaemonIpc(format!("encode approval request: {e}")))?;
    let reply = ensure_ok(send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::PrepareApproval,
        String::new(),
        payload,
        0,
    )?)?;
    let prepared: ApprovalStatement = serde_json::from_slice(&reply.payload)
        .map_err(|e| ApproveError::DaemonIpc(format!("decode approval challenge: {e}")))?;
    let mut expected = statement.clone();
    expected
        .daemon_challenge
        .clone_from(&prepared.daemon_challenge);
    if expected.receipt_id.is_empty() {
        expected.receipt_id.clone_from(&prepared.receipt_id);
    }
    if expected != prepared
        || expected.receipt_id.is_empty()
        || expected.daemon_challenge.is_empty()
    {
        return Err(ApproveError::StepUpFailed(
            "daemon returned a different approval request".to_owned(),
        ));
    }
    Ok(prepared)
}

#[must_use]
pub fn step_up_note(
    spec: &ApprovalSpec,
    statement: Option<&ApprovalStatement>,
    evidence: Option<&StepUpEvidence>,
) -> StepUpNote {
    StepUpNote {
        summary: spec.summary.clone(),
        action_digest: spec.action_digest.clone(),
        receipt_id: spec.receipt_id.clone(),
        daemon_challenge: spec.daemon_challenge.clone(),
        statement: statement.cloned(),
        proof: match evidence {
            Some(StepUpEvidence::Signed(proof)) => Some(proof.clone()),
            _ => None,
        },
    }
}

pub fn encode_note(note: &StepUpNote) -> Result<String, ApproveError> {
    serde_json::to_string(note)
        .map_err(|e| ApproveError::DaemonIpc(format!("encode step-up note: {e}")))
}

pub fn seal_grant(mut grant: Grant, note: &StepUpNote) -> Result<Grant, ApproveError> {
    if note.proof.is_none() {
        return Err(ApproveError::StepUpFailed(
            "The daemon requires a signed approval proof".to_owned(),
        ));
    }
    grant.note = encode_note(note)?;
    Ok(grant)
}

pub fn submit_grant(
    profile: Profile,
    endpoint_override: Option<&str>,
    grant: &Grant,
) -> Result<LocalResponseFrame, ApproveError> {
    let payload = encode_grant_json(grant)
        .map_err(|e| ApproveError::DaemonIpc(format!("encode grant: {e}")))?;
    ensure_ok(send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::IssueGrant,
        String::new(),
        payload,
        0,
    )?)
}

pub fn submit_note_command(
    profile: Profile,
    endpoint_override: Option<&str>,
    kind: LocalCommandKind,
    note: &StepUpNote,
) -> Result<LocalResponseFrame, ApproveError> {
    ensure_ok(send_local_command(
        profile,
        endpoint_override,
        kind,
        encode_note(note)?,
        Vec::new(),
        0,
    )?)
}

fn ensure_ok(resp: LocalResponseFrame) -> Result<LocalResponseFrame, ApproveError> {
    if resp.ok {
        return Ok(resp);
    }
    Err(ApproveError::DaemonIpc(format!(
        "{}: {}",
        resp.error_code, resp.message
    )))
}
