// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Read-only local status, receipt, history, and spool queries over IPC.

use grdr_store_local::daemon_codecs::{encode_history_entries_json, encode_receipt_list_json};
use grdr_wire::messages::{LocalRequestFrame, LocalResponseFrame};

use crate::local_dispatch::{local_err, local_ok};
use crate::p8_scrub::scrub_p8_text;
use crate::state::{CallerPrincipal, DaemonState, now_wall};

const MAX_LOCAL_RECEIPTS: usize = 64;
const MAX_LOCAL_HISTORY: usize = 64;

pub(crate) fn handle_local_status(
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    let mut update_status = if privileged_caller {
        match crate::update_ops::refresh_updater_status(state, &req.request_id) {
            Ok(snap) => Some(snap),
            Err(_) => state
                .inner
                .lock()
                .ok()
                .and_then(|g| g.update_status.clone()),
        }
    } else {
        let mut cached = state
            .inner
            .lock()
            .ok()
            .and_then(|g| g.update_status.clone());
        if let Some(ref mut s) = cached {
            s.active_binary_path = None;
        }
        cached
    };
    let health = state.health_summary();
    let payload = state
        .inner
        .lock()
        .ok()
        .and_then(|g| {
            let uplink = match &g.uplink {
                crate::state::UplinkState::LocalOnly
                    if g.fleet == crate::state::FleetEnrollment::Unenrolled =>
                {
                    "not_enrolled".to_string()
                }
                crate::state::UplinkState::LocalOnly => "connecting".to_string(),
                crate::state::UplinkState::Connected { server_url } => {
                    if privileged_caller {
                        format!("connected:{server_url}")
                    } else {
                        "connected".to_string()
                    }
                }
                crate::state::UplinkState::Degraded { reason } => {
                    if privileged_caller {
                        format!("degraded:{}", scrub_p8_text(reason))
                    } else {
                        "degraded".to_string()
                    }
                }
            };
            let mut discovery = g.discovery.clone();
            if !privileged_caller {
                discovery.scanned_paths.clear();
                discovery.warnings.clear();
                discovery.mcp_servers.clear();
                discovery.artifacts.clear();
                for ag in &mut discovery.agents {
                    ag.config_path = String::new();
                }
            }
            let now = now_wall();
            let grants =
                crate::status_projection::collect_status_grants(&g, privileged_caller, caller, now);
            let rules = crate::status_projection::collect_status_rules(&g);
            let mut device_key = g.device_keystore.report();
            device_key.fallback_reason = device_key.fallback_reason.map(|r| scrub_p8_text(&r));
            let key_custody_tier = device_key.custody_tier.as_str();
            let (updater_journal_key, updater_journal_key_error) =
                crate::status_projection::project_updater_journal_key(&g);
            if let Some(ref mut s) = update_status
                && s.missing_root_reason.is_none()
            {
                s.missing_root_reason = g.update_missing_root_reason.clone();
            }
            serde_json::to_vec(&serde_json::json!({
                "device_id": g.device_id,
                "hostname": g.hostname,
                "install_profile": g.install_profile,
                "uplink": uplink,
                "join": g.join.as_ref().filter(|_| privileged_caller).map(|j| &j.progress),
                "enrolment_record_refused": g.record_refusal.as_ref().filter(|_| privileged_caller),
                "kill_switch": g.kill_switch,
                "packs_count": g.packs.len(),
                "grants_count": g.grants.len(),
                "discovery": discovery,
                "inventory": g.inventory.status_json(privileged_caller),
                "epoch": g.epoch,
                "lifecycle": g.lifecycle.as_str(),
                "recovery_code": g.lifecycle.recovery_code(),
                "recovery_snapshot_code": g.lifecycle.recovery_snapshot_code(),
                "caller_privileged": privileged_caller,
                "grants": grants,
                "rules": rules,
                "sensors": g.sensors,
                "device_key": device_key,
                "key_custody_tier": key_custody_tier,
                "updater_journal_key": updater_journal_key,
                "updater_journal_key_error": updater_journal_key_error,
                "identity_signing_custody": "software-file",
                "update_authority": g.update_authority.as_str(),
                "update_status": update_status,
                "update_missing_root_reason": g.update_missing_root_reason,
            }))
            .ok()
        })
        .unwrap_or_default();
    local_ok(req, "status", payload, Some(health))
}

pub(crate) fn handle_list_receipts(
    req: &LocalRequestFrame,
    state: &DaemonState,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    let limit = usize::try_from(req.limit)
        .unwrap_or(MAX_LOCAL_RECEIPTS)
        .clamp(1, MAX_LOCAL_RECEIPTS);
    let session_filter = req.argument.trim();
    let Ok(guard) = state.inner.lock() else {
        return local_err(req, "GRDR-DAEM-0002", "state lock poisoned");
    };
    let filtered: Vec<_> = guard
        .recent_receipts
        .iter()
        .rev()
        .filter(|r| {
            let owner_ok = guard.receipt_owners.iter().any(|owner| {
                owner.receipt_id == r.receipt_id && owner.principal.same_account(caller)
            });
            owner_ok
                && (session_filter.is_empty()
                    || r.session_id == session_filter
                    || r.root_session_id.as_deref() == Some(session_filter)
                    || r.claimed_session_id.as_deref() == Some(session_filter))
        })
        .take(limit)
        .cloned()
        .collect();
    let mut ordered = filtered;
    ordered.reverse();
    match encode_receipt_list_json(&ordered) {
        Ok(bytes) => local_ok(req, &format!("receipts:{}", ordered.len()), bytes, None),
        Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err.to_string())),
    }
}

pub(crate) fn handle_query_history(
    req: &LocalRequestFrame,
    state: &DaemonState,
) -> LocalResponseFrame {
    let limit = usize::try_from(req.limit)
        .unwrap_or(MAX_LOCAL_HISTORY)
        .clamp(1, MAX_LOCAL_HISTORY);
    let now_s = now_wall().as_second();
    let from_s = now_s.saturating_sub(72 * 3600);
    let session_arg = req.argument.trim();
    if session_arg.is_empty() {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "QueryHistory requires non-empty session argument",
        );
    }
    let query_res = {
        let Ok(guard) = state.inner.lock() else {
            return local_err(req, "GRDR-DAEM-0002", "state lock poisoned");
        };
        crate::session_claims::query_history_entries_for_session(
            &guard,
            session_arg,
            from_s,
            now_s,
            limit,
        )
    };
    match query_res {
        Ok(entries) => match encode_history_entries_json(&entries) {
            Ok(bytes) => local_ok(
                req,
                &format!("history_entries:{}", entries.len()),
                bytes,
                Some(state.health_summary()),
            ),
            Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err.to_string())),
        },
        Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err.to_string())),
    }
}

pub(crate) fn handle_query_spool(
    req: &LocalRequestFrame,
    state: &DaemonState,
) -> LocalResponseFrame {
    let health = state.health_summary();
    let summary = format!(
        "spool_bytes:{};gap_count:{}",
        health.spool_bytes, health.gap_count
    );
    local_ok(req, &summary, Vec::new(), Some(health))
}
