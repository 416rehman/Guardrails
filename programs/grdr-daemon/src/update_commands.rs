// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Signed fleet update `CommandEnvelope` verification and `UpdateReport` flushing (`D-22`, `D-48`).

use grdr_crypto::{sha256_hex, verify_bytes};
use grdr_model::{KeyPurpose, SignatureStatus, TrustedKeyInfo, UpdateAttemptOutcome, UpdateReport};
use grdr_proto::canonical::fleet::CommandEnvelope;
use grdr_wire::messages::UplinkCommandFrame;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::p8_scrub::scrub_p8_text;
use crate::runtime_loops::ready_uplink_link;
use crate::state::{DaemonData, DaemonState, UplinkState, now_wall};
use crate::update_ops::{execute_rollback, poll_and_verify_update, send_updater_control};

const MAX_QUEUED_REPORTS: usize = 64;
const MAX_EXECUTED_CMD_IDS: usize = 256;
pub(crate) const SIGNED_COMMAND_DOMAIN: &str = "grdr.command.v1\0";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SignedUpdateDirective {
    pub(crate) action: String,
    #[serde(default)]
    pub(crate) version: Option<String>,
    #[serde(default)]
    pub(crate) reason: Option<String>,
    #[serde(default)]
    pub(crate) source: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct EnvelopeSignatureEntry {
    key_id: String,
    signature_b64: String,
}

/// Validates and queues/executes an endpoint update directive carried in a signed `CommandEnvelope`.
pub(crate) fn verify_signed_command_envelope(
    data: &mut DaemonData,
    env: &CommandEnvelope,
    now: Timestamp,
) -> Result<Option<SignedUpdateDirective>, String> {
    let cmd_id = env.command_id.trim();
    if cmd_id.is_empty() || cmd_id.len() > 128 {
        return Err("signed command_id missing or invalid".to_owned());
    }
    if data.executed_command_ids.iter().any(|id| id == cmd_id) {
        return Err(format!("replay command_id `{cmd_id}` rejected"));
    }
    let Some(ref not_after) = env.not_after else {
        return Err(format!("command `{cmd_id}` missing not_after deadline"));
    };
    if now.as_second() > not_after.seconds {
        return Err(format!(
            "command `{cmd_id}` expired at {}",
            not_after.seconds
        ));
    }
    if env.signatures.is_empty() {
        return Err(format!("command `{cmd_id}` carries zero signatures"));
    }
    let canonical = canonical_command_payload(env, not_after.seconds);
    if verify_envelope_signatures(&data.trusted_keys, canonical.as_bytes(), &env.signatures)
        != SignatureStatus::Verified
    {
        return Err(format!(
            "command `{cmd_id}` failed Ed25519 signature verification"
        ));
    }
    while data.executed_command_ids.len() >= MAX_EXECUTED_CMD_IDS {
        let _ = data.executed_command_ids.pop_front();
    }
    data.executed_command_ids.push_back(cmd_id.to_owned());
    let directive = serde_json::from_slice::<SignedUpdateDirective>(&env.payload).ok();
    Ok(directive)
}

pub(crate) fn canonical_command_payload(env: &CommandEnvelope, not_after_s: i64) -> String {
    format!(
        "{}:{}:{}:{}:{}",
        env.command_id.trim(),
        env.action,
        env.scope,
        not_after_s,
        sha256_hex(&env.payload)
    )
}

fn verify_envelope_signatures(
    keys: &[TrustedKeyInfo],
    canonical: &[u8],
    raw_sigs: &[Vec<u8>],
) -> SignatureStatus {
    for raw in raw_sigs {
        let Ok(text) = std::str::from_utf8(raw) else {
            continue;
        };
        let parsed = serde_json::from_str::<EnvelopeSignatureEntry>(text)
            .ok()
            .or_else(|| {
                text.split_once(':').map(|(k, s)| EnvelopeSignatureEntry {
                    key_id: k.trim().to_owned(),
                    signature_b64: s.trim().to_owned(),
                })
            });
        let Some(entry) = parsed else {
            continue;
        };
        if let Some(key) = keys.iter().find(|k| {
            k.key_id == entry.key_id
                && (k.allows(KeyPurpose::Grant) || k.allows(KeyPurpose::PolicyBundle))
        }) && verify_bytes(
            &key.public_key_b64,
            SIGNED_COMMAND_DOMAIN,
            canonical,
            &entry.signature_b64,
        )
        .is_ok()
        {
            return SignatureStatus::Verified;
        }
    }
    SignatureStatus::Invalid
}

/// Enqueues an `UpdateReport` into bounded daemon buffer if not already tracked by `report_id`.
pub(crate) fn enqueue_update_report(data: &mut DaemonData, report: UpdateReport) {
    if report.report_id.trim().is_empty()
        || data
            .pending_update_reports
            .iter()
            .any(|r| r.report_id == report.report_id)
    {
        return;
    }
    while data.pending_update_reports.len() >= MAX_QUEUED_REPORTS {
        let _ = data.pending_update_reports.pop_front();
    }
    data.pending_update_reports.push_back(report);
}

pub(crate) fn enqueue_failure_report_if_needed(
    state: &DaemonState,
    channel: &str,
    code: &str,
    detail: &str,
) -> Option<()> {
    let mut guard = state.inner.lock().ok()?;
    let report = UpdateReport {
        device_id: guard.device_id.clone(),
        report_id: uuid::Uuid::now_v7().to_string(),
        channel: channel.to_owned(),
        outcome: UpdateAttemptOutcome::Failed,
        from_version: env!("CARGO_PKG_VERSION").to_owned(),
        target_version: String::new(),
        active_slot: "none".to_owned(),
        authority: guard.update_authority,
        reason_code: code.to_owned(),
        reason: scrub_p8_text(detail),
        reported_at: now_wall(),
    };
    enqueue_update_report(&mut guard, report);
    Some(())
}

/// Flushes queued `UpdateReport` entries to `grdr-server` through `grdr-uplink`'s `report_update`.
pub(crate) fn flush_pending_update_reports(seq: u64, state: &DaemonState) {
    loop {
        let next = {
            let Ok(guard) = state.inner.lock() else {
                return;
            };
            let server_url = match &guard.uplink {
                UplinkState::Connected { server_url } => Some(server_url.clone()),
                _ => None,
            };
            let Some(srv) = server_url else {
                return;
            };
            let Some(report) = guard.pending_update_reports.front().cloned() else {
                return;
            };
            (srv, report)
        };
        let payload = match serde_json::to_vec(&json!({
            "report": next.1,
            "server_url": next.0,
            "resolved_ips": [],
        })) {
            Ok(p) => p,
            Err(_) => return,
        };
        let Some(link) = ready_uplink_link(state) else {
            return;
        };
        let cmd_id = format!("upd-report-{seq}-{}", next.1.report_id);
        let Ok(frame) = link.send_uplink_command(UplinkCommandFrame {
            command_id: cmd_id,
            action: "report_update".to_owned(),
            lane: "update".to_owned(),
            seq_hint: 0,
            payload,
        }) else {
            return;
        };
        let Some(grdr_wire::frame::WirePayload::UplinkEvent(ev)) = frame.payload else {
            return;
        };
        if !ev.degraded_reason.is_empty() {
            tracing::debug!(reason = %ev.degraded_reason, "update report flush deferred");
            return;
        }
        if let Ok(mut guard) = state.inner.lock()
            && guard
                .pending_update_reports
                .front()
                .is_some_and(|r| r.report_id == next.1.report_id)
        {
            let _ = guard.pending_update_reports.pop_front();
        }
    }
}

pub(crate) fn poll_pending_signed_commands(seq: u64, state: &DaemonState) {
    let server_url = {
        let Ok(guard) = state.inner.lock() else {
            return;
        };
        match &guard.uplink {
            UplinkState::Connected { server_url } => Some(server_url.clone()),
            _ => None,
        }
    };
    let Some(srv) = server_url else {
        return;
    };
    let Ok(payload) = serde_json::to_vec(&json!({ "server_url": srv, "resolved_ips": [] })) else {
        return;
    };
    let Some(link) = ready_uplink_link(state) else {
        return;
    };
    let Ok(reply) = link.send_uplink_command(UplinkCommandFrame {
        command_id: format!("sched-cmd-poll-{seq}"),
        action: "fetch_commands".to_owned(),
        lane: "control".to_owned(),
        seq_hint: 0,
        payload,
    }) else {
        return;
    };
    let Some(grdr_wire::frame::WirePayload::UplinkEvent(ev)) = reply.payload else {
        return;
    };
    if !ev.degraded_reason.is_empty() || ev.checkin_blob.is_empty() {
        return;
    }
    let Ok(resp) = serde_json::from_slice::<grdr_proto::canonical::fleet::PendingCommandsResponse>(
        &ev.checkin_blob,
    ) else {
        return;
    };
    let now = now_wall();
    for env in &resp.commands {
        let verified = {
            let Ok(mut guard) = state.inner.lock() else {
                return;
            };
            verify_signed_command_envelope(&mut guard, env, now)
        };
        match verified {
            Ok(Some(dir)) => apply_signed_update_directive(state, &env.command_id, &dir),
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(reason = %scrub_p8_text(&err), "rejected signed server command");
            }
        }
    }
}

fn apply_signed_update_directive(state: &DaemonState, cmd_id: &str, dir: &SignedUpdateDirective) {
    let res = match dir.action.as_str() {
        "check" => poll_and_verify_update(state, dir.source.as_deref(), false).map(|_| ()),
        "apply" => poll_and_verify_update(state, dir.source.as_deref(), true).map(|_| ()),
        "rollback" => execute_rollback(state, cmd_id, dir.reason.as_deref()).map(|_| ()),
        "pause" => send_updater_control(
            state,
            cmd_id,
            "set_pause",
            json!({ "reason": dir.reason.as_deref().unwrap_or("fleet command pause") }),
        )
        .map(|_| ()),
        "resume" => {
            send_updater_control(state, cmd_id, "set_pause", json!({ "reason": Value::Null }))
                .map(|_| ())
        }
        "pin" => send_updater_control(state, cmd_id, "set_pin", json!({ "version": dir.version }))
            .map(|_| ()),
        other => Err(format!("unknown signed update action `{other}`")),
    };
    if let Err(err) = res {
        tracing::warn!(cmd_id = %cmd_id, reason = %scrub_p8_text(&err), "signed update command failed");
    }
}

#[cfg(test)]
#[path = "update_ops_tests.rs"]
mod tests;
