// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Turns an approved decision into the grant or command the daemon verifies.
//!
//! User profile: the person's own daemon key signs a G0 grant (the key shares the agent's uid, so
//! nothing stronger is claimed). Protected profile: the grant leaves unsigned and carries a
//! step-up proof the daemon checks against its enrolled approver keys.

use std::path::Path;

use grdr_crypto::SigningKeypair;
use grdr_model::{ActionClass, ApprovalGrade, Grant, GrantScope, SigningKeypairExt};
use grdr_os_clock::{Clock, SystemClock};
use grdr_store_local::daemon_codecs::encode_grant_json;
use grdr_wire::messages::{LocalCommandKind, LocalResponseFrame};
use grdr_wire::peer_auth::Profile;
use jiff::SignedDuration;

use crate::assertion::{ApprovalStatement, StatementPurpose, StepUpNote};
use crate::error::ApproveError;
use crate::ipc::{derive_device_id, load_user_daemon_keypair, send_local_command};
use crate::os_presence::StepUpEvidence;

const ONE_HOUR_SECS: i64 = 3_600;
const RESUME_ARGUMENT: &str = "off";

/// Who vouches for a grant: the person's own daemon key (User profile, G0), or nobody locally
/// because the daemon verifies the step-up proof itself (Protected profile).
pub enum GrantSigner {
    DaemonKey(Box<SigningKeypair>),
    ProofOnly,
}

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

pub fn resolve_device_id(
    profile: Profile,
    data_dir: &Path,
    daemon_reported: Option<&str>,
) -> Result<String, ApproveError> {
    if profile != Profile::Protected
        && let Some(keypair) = load_user_daemon_keypair(profile, data_dir)?
    {
        return Ok(derive_device_id(&keypair));
    }
    match daemon_reported.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => Ok(id.to_owned()),
        None => Err(ApproveError::StepUpFailed(
            "device id unknown: the daemon reported no receipt that names this device".to_owned(),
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
    })
}

/// The daemon-issued challenge for the receipt this approval answers.
///
/// The daemon has no challenge command yet (#296), so this fails closed: no proof is produced
/// without a challenge the daemon issued and will consume once.
pub fn request_daemon_challenge(
    _profile: Profile,
    _endpoint_override: Option<&str>,
    receipt_id: &str,
) -> Result<String, ApproveError> {
    if receipt_id.trim().is_empty() {
        return Err(ApproveError::StepUpFailed(
            "a signed approval must answer a daemon receipt; this request names none".to_owned(),
        ));
    }
    Err(ApproveError::Unavailable(
        "the daemon issues no approval challenge yet, so a signed approval cannot be bound to this request (see #296)"
            .to_owned(),
    ))
}

#[must_use]
pub fn step_up_note(
    spec: &ApprovalSpec,
    statement: Option<&ApprovalStatement>,
    evidence: &StepUpEvidence,
) -> StepUpNote {
    StepUpNote {
        summary: spec.summary.clone(),
        action_digest: spec.action_digest.clone(),
        receipt_id: spec.receipt_id.clone(),
        daemon_challenge: spec.daemon_challenge.clone(),
        statement: statement.cloned(),
        proof: match evidence {
            StepUpEvidence::Click { .. } => None,
            StepUpEvidence::Signed(proof) => Some(proof.clone()),
        },
    }
}

pub fn encode_note(note: &StepUpNote) -> Result<String, ApproveError> {
    serde_json::to_string(note)
        .map_err(|e| ApproveError::DaemonIpc(format!("encode step-up note: {e}")))
}

pub fn grant_signer(profile: Profile, data_dir: &Path) -> Result<GrantSigner, ApproveError> {
    if profile == Profile::Protected {
        return Ok(GrantSigner::ProofOnly);
    }
    load_user_daemon_keypair(profile, data_dir)?
        .map(|keypair| GrantSigner::DaemonKey(Box::new(keypair)))
        .ok_or_else(|| {
            ApproveError::StepUpFailed("signing key not found for User grant approval".to_owned())
        })
}

pub fn seal_grant(
    signer: &GrantSigner,
    mut grant: Grant,
    note: &StepUpNote,
) -> Result<Grant, ApproveError> {
    grant.note = encode_note(note)?;
    match signer {
        GrantSigner::ProofOnly => {
            if note.proof.is_none() {
                return Err(ApproveError::StepUpFailed(
                    "Protected profile needs a signed step-up proof; a click is not accepted"
                        .to_owned(),
                ));
            }
            Ok(grant)
        }
        GrantSigner::DaemonKey(keypair) => {
            if grant.grade != ApprovalGrade::G0 {
                return Err(ApproveError::StepUpFailed(
                    "User profile grants are G0 only: the signing key shares the agent's uid"
                        .to_owned(),
                ));
            }
            keypair
                .sign_grant(&mut grant)
                .map_err(|e| ApproveError::DaemonIpc(format!("sign grant: {e}")))?;
            Ok(grant)
        }
    }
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

/// Ends a freeze. The daemon clears the kill switch on the plain argument `off`; it cannot yet
/// read a signed note for it, so only the User profile may resume this way (#296).
pub fn submit_resume(
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Result<LocalResponseFrame, ApproveError> {
    if profile == Profile::Protected {
        return Err(ApproveError::Unavailable(
            "resuming a Protected device needs the daemon to verify an approval; it cannot yet (see #296)"
                .to_owned(),
        ));
    }
    ensure_ok(send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::SetKillSwitch,
        RESUME_ARGUMENT.to_owned(),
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
