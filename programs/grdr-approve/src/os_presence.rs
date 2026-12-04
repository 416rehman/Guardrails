// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use grdr_model::InstallProfile;

use crate::assertion::{ApprovalStatement, ApproverEnrolment, StepUpProof};
use crate::error::ApproveError;
use crate::grant_flow::is_valid_challenge_token;
use crate::prompt::RequiredGrade;

/// What the person's approval produced. `Click` is a G0 click and proves nothing the daemon can
/// check; `Signed` is a proof the daemon verifies against an enrolled approver key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepUpEvidence {
    Click { verified_at_unix_ms: u64 },
    Signed(StepUpProof),
}

pub struct EvidenceRequest<'a> {
    pub grade: RequiredGrade,
    pub install_profile: InstallProfile,
    pub statement: &'a ApprovalStatement,
    pub timeout_ms: u64,
}

/// The trusted Windows PowerShell; see `grdr_peer_os::trusted_windows_powershell`.
#[cfg(windows)]
pub fn windows_powershell_exe() -> Result<std::path::PathBuf, ApproveError> {
    grdr_peer_os::trusted_windows_powershell().map_err(|e| {
        ApproveError::StepUpFailed(format!("trusted Windows PowerShell unavailable: {e}"))
    })
}

#[cfg(unix)]
pub(crate) fn resolve_pinned_posix_binary(
    candidates: &[&str],
    label: &str,
) -> Result<std::path::PathBuf, ApproveError> {
    grdr_peer_os::fs_open::resolve_pinned_posix_binary(candidates).ok_or_else(|| {
        ApproveError::StepUpFailed(format!("pinned trusted {label} binary unavailable"))
    })
}

pub fn collect_evidence(request: &EvidenceRequest<'_>) -> Result<StepUpEvidence, ApproveError> {
    match request.grade {
        RequiredGrade::G0Click => {
            if request.install_profile == InstallProfile::Protected {
                return Err(ApproveError::StepUpFailed(
                    "Protected profile forbids click-only G0 authorization".to_owned(),
                ));
            }
            Ok(StepUpEvidence::Click {
                verified_at_unix_ms: current_unix_ms(),
            })
        }
        RequiredGrade::G1UserPresence => {
            require_daemon_binding(request.statement)?;
            platform_proof(request)
        }
        RequiredGrade::G2StepUp => Err(ApproveError::StepUpFailed(
            "local G2 needs a separate principal the daemon can verify; none is available on this device"
                .to_owned(),
        )),
        RequiredGrade::G3OutOfBand => Err(ApproveError::StepUpFailed(
            "G3 requires an out-of-band approval.".to_owned(),
        )),
    }
}

/// A proof the daemon can trust names a receipt the daemon holds and a challenge it issued.
fn require_daemon_binding(statement: &ApprovalStatement) -> Result<(), ApproveError> {
    if !is_valid_challenge_token(&statement.receipt_id)
        || !is_valid_challenge_token(&statement.daemon_challenge)
    {
        return Err(ApproveError::StepUpFailed(
            "no proof without a daemon challenge: the statement names no daemon receipt or challenge"
                .to_owned(),
        ));
    }
    crate::grant_flow::ensure_statement_not_expired(statement)
}

#[cfg(windows)]
pub fn enrol_platform_approver(timeout_ms: u64) -> Result<ApproverEnrolment, ApproveError> {
    crate::windows_hello::enrol(timeout_ms)
}

#[cfg(not(windows))]
pub fn enrol_platform_approver(_timeout_ms: u64) -> Result<ApproverEnrolment, ApproveError> {
    Err(ApproveError::StepUpFailed(
        "no platform authenticator that signs for the daemon is available on this OS".to_owned(),
    ))
}

fn current_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(windows)]
fn platform_proof(request: &EvidenceRequest<'_>) -> Result<StepUpEvidence, ApproveError> {
    let challenge = request
        .statement
        .challenge()
        .map_err(|err| ApproveError::StepUpFailed(err.to_string()))?;
    crate::windows_hello::sign(&challenge, request.timeout_ms).map(StepUpEvidence::Signed)
}

#[cfg(not(windows))]
fn platform_proof(_request: &EvidenceRequest<'_>) -> Result<StepUpEvidence, ApproveError> {
    Err(ApproveError::StepUpFailed(
        "no platform authenticator that signs for the daemon is available on this OS".to_owned(),
    ))
}
