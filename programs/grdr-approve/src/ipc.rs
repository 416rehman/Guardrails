// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::io::Read;
use std::path::Path;

use grdr_crypto::{SigningKeypair, sha256_hex};
use grdr_model::{
    ActionClass, ApprovalGrade, DecisionReceipt, Grant, GrantScope, InstallProfile,
    SigningKeypairExt,
};
use grdr_os_clock::{Clock, SystemClock};
use grdr_peer_os::fs_open::{OpenNofollowAccess, open_nofollow_file, verify_open_file_trust};
use grdr_store_local::daemon_codecs::{decode_receipt_list_json, encode_grant_json};
use grdr_wire::messages::{DaemonHealthSummary, LocalCommandKind, LocalResponseFrame};
use grdr_wire::peer_auth::Profile;
use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::ApproveError;
use crate::os_presence::{StepUpEvidence, VerificationMethod};

pub use crate::ipc_transport::{
    current_platform, default_data_dir, detect_active_profile, resolve_local_endpoint,
    send_local_command,
};

const MAX_KEY_FILE_BYTES: u64 = 4_096;
const MAX_STATE_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct DaemonContext {
    pub profile: Profile,
    pub install_profile: InstallProfile,
    pub managed_org: Option<String>,
    pub health: DaemonHealthSummary,
    pub receipts: Vec<DecisionReceipt>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantStepUpNote {
    pub summary: String,
    pub challenge_nonce: String,
    pub action_digest: String,
    pub grade: ApprovalGrade,
    pub method: VerificationMethod,
    pub verified_at_unix_ms: u64,
}

pub fn fetch_daemon_context(
    profile: Profile,
    endpoint_override: Option<&str>,
) -> Result<DaemonContext, ApproveError> {
    let status = send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::Status,
        String::new(),
        Vec::new(),
        1,
    )?;
    if !status.ok {
        return Err(ApproveError::DaemonIpc(format!(
            "{}: {}",
            status.error_code, status.message
        )));
    }
    let health = status.health.ok_or_else(|| {
        ApproveError::DaemonIpc("daemon status response omitted health summary".to_owned())
    })?;
    let install_profile = match profile {
        Profile::Protected => InstallProfile::Protected,
        Profile::User | Profile::Inherited => InstallProfile::User,
    };
    let managed_org = health
        .uplink_alive
        .then(|| "Managed organization".to_owned());
    let list_resp = send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::ListReceipts,
        String::new(),
        Vec::new(),
        256,
    )?;
    let receipts = if list_resp.ok && !list_resp.payload.is_empty() {
        decode_receipt_list_json(&list_resp.payload)
            .map_err(|e| ApproveError::DaemonIpc(format!("decode receipts: {e}")))?
    } else {
        Vec::new()
    };

    Ok(DaemonContext {
        profile,
        install_profile,
        managed_org,
        health,
        receipts,
    })
}

pub fn find_receipt_in_user_snapshot(
    profile: Profile,
    data_dir: &Path,
    wanted: &str,
) -> Result<Option<DecisionReceipt>, ApproveError> {
    if profile == Profile::Protected {
        return Ok(None);
    }
    let wal_path = data_dir.join("snapshot-store").join("receipts.wal.jsonl");
    if let Err(err) = std::fs::symlink_metadata(&wal_path) {
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(ApproveError::DaemonIpc(format!(
            "failed probing user receipt log: {err}"
        )));
    }
    let file = open_nofollow_file(&wal_path, OpenNofollowAccess::ReadOnly, 0o600)
        .map_err(|e| ApproveError::DaemonIpc(format!("failed opening user receipt log: {e}")))?;
    verify_open_file_trust(&file, false).map_err(|e| {
        ApproveError::DaemonIpc(format!("untrusted user receipt log ownership/mode: {e}"))
    })?;
    let mut raw = String::new();
    file.take(MAX_STATE_SNAPSHOT_BYTES as u64)
        .read_to_string(&mut raw)
        .map_err(|e| ApproveError::DaemonIpc(format!("failed reading user receipt log: {e}")))?;
    for line in raw.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rcpt) = serde_json::from_str::<DecisionReceipt>(trimmed)
            && (rcpt.receipt_id == wanted || rcpt.attempt_id == wanted)
        {
            return Ok(Some(rcpt));
        }
    }
    Ok(None)
}

pub fn load_existing_daemon_keypair(data_dir: &Path) -> Result<SigningKeypair, ApproveError> {
    match load_user_daemon_keypair(Profile::User, data_dir)? {
        Some(kp) => Ok(kp),
        None => Err(ApproveError::StepUpFailed(
            "signing key not found for User grant approval".to_owned(),
        )),
    }
}

pub fn load_user_daemon_keypair(
    profile: Profile,
    data_dir: &Path,
) -> Result<Option<SigningKeypair>, ApproveError> {
    if profile == Profile::Protected {
        return Err(ApproveError::StepUpFailed(
            "Protected profile prohibits unprivileged grdr-approve reading daemon signing key"
                .to_owned(),
        ));
    }
    let key_path = data_dir.join("daemon-signing.key");
    if let Err(err) = std::fs::symlink_metadata(&key_path) {
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(ApproveError::StepUpFailed(format!(
            "signing key inaccessible for grant approval ({err})"
        )));
    }
    let file = open_nofollow_file(&key_path, OpenNofollowAccess::ReadOnly, 0o600).map_err(|e| {
        ApproveError::StepUpFailed(format!("signing key inaccessible for grant approval ({e})"))
    })?;
    let meta = file.metadata().map_err(|e| {
        ApproveError::StepUpFailed(format!("failed reading signing key metadata ({e})"))
    })?;
    if !meta.is_file() || meta.len() > MAX_KEY_FILE_BYTES {
        return Err(ApproveError::StepUpFailed(
            "signing key invalid or exceeds maximum length".to_owned(),
        ));
    }
    verify_open_file_trust(&file, false).map_err(|e| {
        ApproveError::StepUpFailed(format!("untrusted signing key ownership/mode: {e}"))
    })?;
    let mut raw = Zeroizing::new(String::new());
    file.take(MAX_KEY_FILE_BYTES)
        .read_to_string(&mut raw)
        .map_err(|e| ApproveError::StepUpFailed(format!("cannot read signing key ({e})")))?;
    let kp = SigningKeypair::from_seed_b64(&raw)
        .map_err(|e| ApproveError::StepUpFailed(format!("invalid signing key: {e}")))?;
    Ok(Some(kp))
}

#[must_use]
pub fn derive_device_id(keypair: &SigningKeypair) -> String {
    let hex = sha256_hex(keypair.public_key_b64().as_bytes());
    let short = hex.get(..24).unwrap_or(&hex);
    format!("dev-{short}")
}

#[allow(clippy::too_many_arguments)]
pub fn build_and_sign_grant(
    keypair: &SigningKeypair,
    grant_id: String,
    rule_id: String,
    session_id: String,
    action_class: ActionClass,
    target_pattern: String,
    scope: GrantScope,
    grade: ApprovalGrade,
) -> Result<Grant, ApproveError> {
    let mut grant = construct_grant_record(
        grant_id,
        rule_id,
        session_id,
        derive_device_id(keypair),
        action_class,
        target_pattern,
        scope,
        grade,
        "approved on local OS prompt".to_owned(),
    )?;
    keypair
        .sign_grant(&mut grant)
        .map_err(|e| ApproveError::DaemonIpc(format!("sign grant: {e}")))?;
    Ok(grant)
}

#[allow(clippy::too_many_arguments)]
pub fn build_grant_with_evidence(
    profile: Profile,
    data_dir: &Path,
    grant_id: String,
    rule_id: String,
    session_id: String,
    action_class: ActionClass,
    target_pattern: String,
    scope: GrantScope,
    grade: ApprovalGrade,
    evidence: &StepUpEvidence,
) -> Result<Grant, ApproveError> {
    if profile == Profile::Protected && grade == ApprovalGrade::G0 {
        return Err(ApproveError::StepUpFailed(
            "Protected profile forbids issuing G0 grants".to_owned(),
        ));
    }
    if !evidence.verified
        || evidence.challenge_nonce.trim().is_empty()
        || evidence.action_digest.trim().is_empty()
    {
        return Err(ApproveError::StepUpFailed(
            "missing bound challenge_nonce or action_digest in step-up evidence".to_owned(),
        ));
    }
    let note_payload = GrantStepUpNote {
        summary: "approved on local OS prompt".to_owned(),
        challenge_nonce: evidence.challenge_nonce.clone(),
        action_digest: evidence.action_digest.clone(),
        grade,
        method: evidence.method,
        verified_at_unix_ms: evidence.verified_at_unix_ms,
    };
    let note = serde_json::to_string(&note_payload)
        .map_err(|e| ApproveError::DaemonIpc(format!("encode grant step-up note: {e}")))?;

    if profile != Profile::Protected
        && let Some(keypair) = load_user_daemon_keypair(profile, data_dir)?
    {
        let mut grant = construct_grant_record(
            grant_id,
            rule_id,
            session_id,
            derive_device_id(&keypair),
            action_class,
            target_pattern,
            scope,
            grade,
            note,
        )?;
        keypair
            .sign_grant(&mut grant)
            .map_err(|e| ApproveError::DaemonIpc(format!("sign grant: {e}")))?;
        return Ok(grant);
    }

    construct_grant_record(
        grant_id,
        rule_id,
        session_id,
        String::new(),
        action_class,
        target_pattern,
        scope,
        grade,
        note,
    )
}

#[allow(clippy::too_many_arguments)]
fn construct_grant_record(
    grant_id: String,
    rule_id: String,
    session_id: String,
    device_id: String,
    action_class: ActionClass,
    target_pattern: String,
    scope: GrantScope,
    grade: ApprovalGrade,
    note: String,
) -> Result<Grant, ApproveError> {
    let trimmed_target = target_pattern.trim();
    if trimmed_target.is_empty() || trimmed_target == "*" || trimmed_target == "**" {
        return Err(ApproveError::DeniedOrInvalid(
            "grant scope target cannot be empty or universal wildcard".to_owned(),
        ));
    }
    let now = SystemClock::new()
        .now_wall()
        .map_err(|e| ApproveError::DaemonIpc(format!("wall clock failed: {e}")))?;
    let (expires_at, remaining_uses) = match scope {
        GrantScope::Once => (None, Some(1)),
        GrantScope::Session => (None, None),
        GrantScope::OneHour => {
            let exp = now
                .checked_add(SignedDuration::from_secs(3_600))
                .map_err(|e| ApproveError::DaemonIpc(format!("expiry overflow: {e}")))?;
            (Some(exp), None)
        }
    };
    Ok(Grant {
        grant_id,
        rule_id,
        session_id,
        device_id,
        action_class,
        target_pattern: trimmed_target.to_owned(),
        scope,
        grade,
        granted_at: now,
        expires_at,
        remaining_uses,
        note,
        key_id: None,
        signature: None,
    })
}

pub fn submit_signed_grant(
    profile: Profile,
    endpoint_override: Option<&str>,
    grant: &Grant,
) -> Result<LocalResponseFrame, ApproveError> {
    let payload = encode_grant_json(grant)
        .map_err(|e| ApproveError::DaemonIpc(format!("encode grant: {e}")))?;
    let resp = send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::IssueGrant,
        String::new(),
        payload,
        0,
    )?;
    if !resp.ok {
        return Err(ApproveError::DaemonIpc(format!(
            "{}: {}",
            resp.error_code, resp.message
        )));
    }
    Ok(resp)
}

pub fn submit_kill_switch_activation(
    profile: Profile,
    endpoint_override: Option<&str>,
    grade: ApprovalGrade,
    evidence: &StepUpEvidence,
    reason: &str,
) -> Result<LocalResponseFrame, ApproveError> {
    let note_payload = GrantStepUpNote {
        summary: grdr_strings::sanitize_untrusted_text(reason),
        challenge_nonce: evidence.challenge_nonce.clone(),
        action_digest: evidence.action_digest.clone(),
        grade,
        method: evidence.method,
        verified_at_unix_ms: evidence.verified_at_unix_ms,
    };
    let arg = serde_json::to_string(&note_payload)
        .map_err(|e| ApproveError::DaemonIpc(format!("encode kill-switch note: {e}")))?;
    let resp = send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::SetKillSwitch,
        arg,
        Vec::new(),
        0,
    )?;
    if !resp.ok {
        return Err(ApproveError::DaemonIpc(format!(
            "{}: {}",
            resp.error_code, resp.message
        )));
    }
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
pub fn submit_widening_or_join_ipc(
    profile: Profile,
    endpoint_override: Option<&str>,
    data_dir: &Path,
    grant_id: String,
    rule_id: String,
    session_id: String,
    target_pattern: String,
    grade: ApprovalGrade,
    evidence: &StepUpEvidence,
    is_join: bool,
) -> Result<LocalResponseFrame, ApproveError> {
    if !is_join && matches!(rule_id.as_str(), "device.kill_switch" | "protection.pause") {
        return submit_kill_switch_activation(
            profile,
            endpoint_override,
            grade,
            evidence,
            "Paused via OS-verified approval prompt",
        );
    }
    if is_join {
        let note_payload = GrantStepUpNote {
            summary: format!(
                "join-team {}",
                grdr_strings::sanitize_untrusted_text(&target_pattern)
            ),
            challenge_nonce: evidence.challenge_nonce.clone(),
            action_digest: evidence.action_digest.clone(),
            grade,
            method: evidence.method,
            verified_at_unix_ms: evidence.verified_at_unix_ms,
        };
        let arg = serde_json::to_string(&note_payload)
            .map_err(|e| ApproveError::DaemonIpc(format!("encode join note: {e}")))?;
        let resp = send_local_command(
            profile,
            endpoint_override,
            LocalCommandKind::Reload,
            arg,
            Vec::new(),
            0,
        )?;
        if !resp.ok {
            return Err(ApproveError::DaemonIpc(format!(
                "{}: {}",
                resp.error_code, resp.message
            )));
        }
        return Ok(resp);
    }
    let grant = build_grant_with_evidence(
        profile,
        data_dir,
        grant_id,
        rule_id,
        session_id,
        ActionClass::ConfigChange,
        target_pattern,
        GrantScope::Once,
        grade,
        evidence,
    )?;
    submit_signed_grant(profile, endpoint_override, &grant)
}
