// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Authenticated IPC dispatch for decisions, sensor observations, and local commands.

use std::sync::atomic::{AtomicBool, Ordering};

use grdr_os_clock::{Clock, SystemClock};
use grdr_store_local::daemon_codecs::{encode_history_entries_json, encode_receipt_list_json};
use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::{
    DaemonHealthSummary, DecideRequestFrame, DecideVerdictFrame, EndpointServiceKind, ErrorFrame,
    HandoverStage, HeartbeatFrame, LocalCommandKind, LocalRequestFrame, LocalResponseFrame,
    UpdaterCommandFrame, WireVerdict,
};
use grdr_wire::peer_auth::{AuthenticatedChannel, FrameStream};
use prost::Message;

use crate::approval_ops::{
    handle_issue_grant, handle_kill_switch, handle_prepare_approval, handle_revoke_grant,
};
use crate::dir_guard::session_recorder_key;
use crate::p8_scrub::scrub_p8_text;
use crate::sensor_ingest::handle_sensor_ingest_frame;
use crate::state::{
    AuthenticatedClientInfo, CallerPrincipal, DaemonState, DecisionOrigin, now_wall,
};
use crate::types::LocalAccess;

const MAX_LOCAL_RECEIPTS: usize = 64;
const MAX_LOCAL_HISTORY: usize = 64;

pub(crate) fn authorize_client<S: FrameStream>(
    chan: &AuthenticatedChannel<S>,
    service: EndpointServiceKind,
    expected_started_at_ticks: Option<u64>,
    win_elevated_admin: Option<bool>,
    state: &DaemonState,
) -> AuthenticatedClientInfo {
    let peer = chan.peer();
    let decide_origin = if service == EndpointServiceKind::Decide
        && state.is_supervised_proxy_peer(peer.pid(), expected_started_at_ticks)
    {
        DecisionOrigin::SupervisedProxy
    } else {
        DecisionOrigin::Interactive
    };
    AuthenticatedClientInfo {
        principal: CallerPrincipal::from_peer(peer),
        local_access: if service == EndpointServiceKind::Local {
            crate::dir_guard::local_caller_access(
                peer,
                expected_started_at_ticks,
                win_elevated_admin,
            )
        } else {
            LocalAccess::ReadOnly
        },
        decide_origin,
    }
}

pub fn handle_authenticated_client<S: FrameStream>(
    mut chan: AuthenticatedChannel<S>,
    service: EndpointServiceKind,
    state: &DaemonState,
    stop: &AtomicBool,
    client: AuthenticatedClientInfo,
) {
    let clock = SystemClock::new();
    while !stop.load(Ordering::Acquire) {
        let frame = match chan.recv_frame() {
            Ok(f) => f,
            Err(_) => break,
        };
        let stream_id = frame.stream_id;
        match frame.payload {
            Some(WirePayload::Heartbeat(hb)) => {
                let mono = clock
                    .boot_uptime()
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                let epoch = state.current_epoch();
                if let Err(err) = chan.send_frame(WireFrame::with_payload(
                    stream_id,
                    0,
                    WirePayload::Heartbeat(HeartbeatFrame {
                        seq: hb.seq,
                        monotonic_ms: mono,
                        rss_bytes: grdr_os_service::current_process_rss_bytes(),
                        queue_depth: 0,
                        epoch,
                    }),
                )) {
                    tracing::debug!(error = %err, "client heartbeat reply send failed");
                    break;
                }
            }
            Some(WirePayload::CreditGrant(_)) => {}
            Some(WirePayload::DecideRequest(req)) if service == EndpointServiceKind::Decide => {
                handle_decide_frame(
                    &mut chan,
                    stream_id,
                    &req,
                    state,
                    &clock,
                    &client.principal,
                    client.decide_origin,
                );
            }
            Some(WirePayload::DecideRequest(req))
                if service == EndpointServiceKind::SensorIngest =>
            {
                if !handle_sensor_ingest_frame(
                    &mut chan,
                    stream_id,
                    req,
                    state,
                    &clock,
                    &client.principal,
                ) {
                    break;
                }
            }
            Some(WirePayload::LocalRequest(req)) if service == EndpointServiceKind::Local => {
                let resp =
                    dispatch_with_access(&req, state, client.local_access, &client.principal);
                if chan
                    .send_frame(WireFrame::with_payload(
                        stream_id,
                        0,
                        WirePayload::LocalResponse(resp),
                    ))
                    .is_err()
                {
                    break;
                }
            }
            Some(_) => {
                if let Err(err) = chan.send_frame(WireFrame::with_payload(
                    stream_id,
                    0,
                    WirePayload::Error(ErrorFrame {
                        code: "GRDR-DAEM-0004".to_string(),
                        message: "unsupported frame for endpoint service".to_string(),
                        retryable: false,
                    }),
                )) {
                    tracing::debug!(error = %err, "unsupported frame error send failed");
                }
                break;
            }
            None => break,
        }
    }
}

pub(crate) fn handle_decide_frame<S: FrameStream>(
    chan: &mut AuthenticatedChannel<S>,
    stream_id: u64,
    req: &DecideRequestFrame,
    state: &DaemonState,
    clock: &SystemClock,
    caller: &CallerPrincipal,
    origin: DecisionOrigin,
) {
    let epoch = state.current_epoch();
    let accepted_mono = clock
        .boot_uptime()
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let ack = grdr_wire::messages::DecideAckFrame {
        request_id: req.request_id.clone(),
        epoch,
        accepted_at_mono_ms: accepted_mono,
        handover_stage: HandoverStage::Normal as i32,
    };
    if chan
        .send_frame(WireFrame::with_payload(
            stream_id,
            0,
            WirePayload::DecideAck(ack),
        ))
        .is_err()
    {
        return;
    }

    let verdict = match state.decide_request_with_origin(req, Some(caller), origin, None) {
        Ok(v) => v,
        Err(err) => DecideVerdictFrame {
            retry_token: None,
            approval_request_id: None,
            required_grade: None,
            binding_code: None,
            request_id: req.request_id.clone(),
            verdict: WireVerdict::Block as i32,
            receipt_id: String::new(),
            rule_id: "DAEMON-FAIL-CLOSED".to_string(),
            reason: scrub_p8_text(&err),
            degraded_reason: "daemon-error".to_string(),
            floor_fallback: false,
            audit_fsynced: false,
            labels: Vec::new(),
        },
    };
    if let Err(err) = chan.send_frame(WireFrame::with_payload(
        stream_id,
        0,
        WirePayload::DecideVerdict(verdict),
    )) {
        tracing::warn!(error = %err, "failed sending DecideVerdictFrame");
    }
}

#[cfg(test)]
pub fn dispatch_local_command(
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    let access = if privileged_caller {
        LocalAccess::Privileged
    } else {
        LocalAccess::ReadOnly
    };
    dispatch_with_access(req, state, access, caller)
}

pub(crate) fn dispatch_with_access(
    req: &LocalRequestFrame,
    state: &DaemonState,
    access: LocalAccess,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    let kind = LocalCommandKind::try_from(req.kind).unwrap_or(LocalCommandKind::Unspecified);
    let Some(ctx) = crate::dir_guard::dispatch_access_and_recovery(state, access, caller) else {
        return local_err(req, "GRDR-DAEM-0002", "state lock poisoned");
    };
    let (access, recovery) = (ctx.access, ctx.recovery);
    let privileged_caller = access == LocalAccess::Privileged;
    let accessible = match kind {
        LocalCommandKind::Ping
        | LocalCommandKind::Status
        | LocalCommandKind::QuerySpool
        | LocalCommandKind::ListReceipts => true,
        LocalCommandKind::PrepareApproval
        | LocalCommandKind::ListApprovals
        | LocalCommandKind::GetApproval
        | LocalCommandKind::AnswerApproval
        | LocalCommandKind::PrepareQueuedApproval
        | LocalCommandKind::IssueGrant
        | LocalCommandKind::RevokeGrant
        | LocalCommandKind::SetKillSwitch
        | LocalCommandKind::Reload => access != LocalAccess::ReadOnly,
        _ => privileged_caller,
    };
    if !accessible {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "unprivileged local caller limited to status queries",
        );
    }
    let mutates_trust_or_policy = matches!(
        kind,
        LocalCommandKind::SetKillSwitch
            | LocalCommandKind::IssueGrant
            | LocalCommandKind::PrepareApproval
            | LocalCommandKind::AnswerApproval
            | LocalCommandKind::PrepareQueuedApproval
            | LocalCommandKind::RevokeGrant
            | LocalCommandKind::Reload
            | LocalCommandKind::SetRuleMode
    );
    if mutates_trust_or_policy && let Some((code, reason)) = recovery {
        return local_err(req, code, &scrub_p8_text(&reason));
    }
    match kind {
        LocalCommandKind::Ping => local_ok(req, "pong", Vec::new(), Some(state.health_summary())),
        LocalCommandKind::Status => handle_local_status(req, state, privileged_caller, caller),
        LocalCommandKind::Evaluate => handle_local_evaluate(req, state, caller),
        LocalCommandKind::ListReceipts => handle_list_receipts(req, state, caller),
        LocalCommandKind::SetKillSwitch => handle_kill_switch(req, state, caller),
        LocalCommandKind::IssueGrant => handle_issue_grant(req, state, caller),
        LocalCommandKind::PrepareApproval => handle_prepare_approval(req, state, caller),
        LocalCommandKind::ListApprovals
        | LocalCommandKind::GetApproval
        | LocalCommandKind::AnswerApproval
        | LocalCommandKind::PrepareQueuedApproval => {
            crate::approvals::dispatch(kind, req, state, caller)
        }
        LocalCommandKind::RevokeGrant => handle_revoke_grant(req, state, caller),
        LocalCommandKind::Reload => {
            crate::rule_ops::handle_local_reload(req, state, caller, privileged_caller)
        }
        LocalCommandKind::QueryHistory => handle_query_history(req, state),
        LocalCommandKind::QuerySpool => handle_query_spool(req, state),
        LocalCommandKind::SetRuleMode => {
            crate::rule_ops::handle_set_rule_mode(req, state, privileged_caller, caller)
        }
        LocalCommandKind::Unspecified => {
            local_err(req, "GRDR-DAEM-0004", "unspecified local command kind")
        }
    }
}

fn handle_local_status(
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    if privileged_caller
        && let Some(updater) = crate::child_loop::live_link(&state.updater_child)
        && let Err(err) = updater.send_updater_command(UpdaterCommandFrame {
            command_id: req.request_id.clone(),
            action: "query_slots".to_string(),
            security_floor: 0,
            payload: Vec::new(),
        })
    {
        tracing::warn!(error = %err, "updater slot query failed during status");
    }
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
            serde_json::to_vec(&serde_json::json!({
                "device_id": g.device_id,
                "hostname": g.hostname,
                "install_profile": g.install_profile,
                "daemon_version": env!("CARGO_PKG_VERSION"),
                "uplink": uplink,
                "kill_switch": g.kill_switch,
                "packs_count": g.packs.len(),
                "grants_count": g.grants.len(),
                "discovery": discovery,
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
                "identity_signing_custody": "software-file",
            }))
            .ok()
        })
        .unwrap_or_default();
    local_ok(req, "status", payload, Some(health))
}

fn handle_local_evaluate(
    req: &LocalRequestFrame,
    state: &DaemonState,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    let Ok(dreq) = DecideRequestFrame::decode(req.payload.as_slice()) else {
        return local_err(req, "GRDR-DAEM-0004", "invalid DecideRequestFrame payload");
    };
    match state.decide_request(&dreq, Some(caller)) {
        Ok(verdict) => local_ok(
            req,
            "evaluated",
            verdict.encode_to_vec(),
            Some(state.health_summary()),
        ),
        Err(err) => local_err_for_message(req, "GRDR-DAEM-0002", &scrub_p8_text(&err)),
    }
}

fn handle_list_receipts(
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
            owner_ok && (session_filter.is_empty() || r.session_id == session_filter)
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

fn handle_query_history(req: &LocalRequestFrame, state: &DaemonState) -> LocalResponseFrame {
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
        let hashed_session = session_recorder_key(&guard.device_id, session_arg);
        guard
            .recorder
            .query_events(from_s, now_s, Some(&hashed_session), limit)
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

fn handle_query_spool(req: &LocalRequestFrame, state: &DaemonState) -> LocalResponseFrame {
    let health = state.health_summary();
    let summary = format!(
        "spool_bytes:{};gap_count:{}",
        health.spool_bytes, health.gap_count
    );
    local_ok(req, &summary, Vec::new(), Some(health))
}

pub(crate) fn local_ok(
    req: &LocalRequestFrame,
    msg: &str,
    payload: Vec<u8>,
    health: Option<DaemonHealthSummary>,
) -> LocalResponseFrame {
    LocalResponseFrame {
        request_id: req.request_id.clone(),
        ok: true,
        error_code: String::new(),
        message: msg.to_string(),
        payload,
        health,
    }
}

pub(crate) fn local_err(req: &LocalRequestFrame, code: &str, msg: &str) -> LocalResponseFrame {
    LocalResponseFrame {
        request_id: req.request_id.clone(),
        ok: false,
        error_code: code.to_string(),
        message: msg.to_string(),
        payload: Vec::new(),
        health: None,
    }
}

fn leading_daemon_code(err: &str) -> Option<&str> {
    let (prefix, _) = err.trim_start().split_once(':')?;
    let code = prefix.trim();
    let suffix = code.strip_prefix("GRDR-DAEM-")?;
    (suffix.len() == 4 && suffix.bytes().all(|b| b.is_ascii_digit())).then_some(code)
}

pub(crate) fn local_err_for_message(
    req: &LocalRequestFrame,
    default_code: &str,
    err: &str,
) -> LocalResponseFrame {
    let code = leading_daemon_code(err).unwrap_or(default_code);
    local_err(req, code, &scrub_p8_text(err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir_guard::{default_principal, private_ephemeral_base_dir};
    use grdr_model::{
        ActionClass, ApprovalGrade, Grant, GrantScope, InstallProfile, SigningKeypairExt,
    };
    use grdr_store_local::daemon_codecs::{decode_history_entries_json, encode_grant_json};
    use grdr_wire::messages::{WireActionClass, WireControlPoint};
    use std::path::PathBuf;

    #[test]
    fn protected_daemon_writes_install_mode_record_and_status_reports_protected() {
        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-prot-mode-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let data_dir: PathBuf = dir.join("data");
        let state_dir: PathBuf = dir.join("state");
        let state = DaemonState::initialize_with_keystore(
            data_dir,
            state_dir.clone(),
            InstallProfile::Protected,
            crate::dir_guard::key_scope_for_profile(InstallProfile::User),
            crate::dir_guard::DirTrust::UserOwned,
            None,
        )
        .expect("Protected DaemonState init with user test dir trust");
        let principal = default_principal();

        let status_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "status-prot-1".into(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            false,
            &principal,
        );
        assert!(status_resp.ok, "{status_resp:?}");
        let doc: serde_json::Value =
            serde_json::from_slice(&status_resp.payload).expect("status JSON");
        assert_eq!(
            doc.get("install_profile").and_then(|v| v.as_str()),
            Some("protected")
        );
        assert_eq!(
            doc.get("daemon_version").and_then(|v| v.as_str()),
            Some(env!("CARGO_PKG_VERSION"))
        );

        let mode_raw =
            std::fs::read(state_dir.join(grdr_model::enrolment::INSTALL_MODE_RECORD_FILE))
                .expect("read protected install-mode.json");
        let mode = grdr_wire::data_dirs::parse_install_mode_record(&mode_raw).expect("parse mode");
        assert_eq!(mode.install_profile, InstallProfile::Protected);
        assert_eq!(mode.device_id, state.device_id());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn privileged_local_dispatch_handles_status_discovery_grants_killswitch_and_history() {
        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-dispatch-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let data_dir: PathBuf = dir.join("data");
        let state_dir: PathBuf = dir.join("state");
        let state = DaemonState::initialize(data_dir, state_dir, InstallProfile::User)
            .expect("DaemonState init");
        let principal = default_principal();

        // Non-privileged caller cannot IssueGrant.
        let unpriv_grant = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "unpriv-1".into(),
                kind: LocalCommandKind::IssueGrant as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            false,
            &principal,
        );
        assert!(!unpriv_grant.ok);
        assert_eq!(unpriv_grant.error_code, "GRDR-DAEM-0004");

        // Status returns real OS hostname and DiscoveryReport JSON.
        let status_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "status-1".into(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            false,
            &principal,
        );
        assert!(status_resp.ok, "{status_resp:?}");
        let doc: serde_json::Value =
            serde_json::from_slice(&status_resp.payload).expect("status JSON");
        assert_eq!(
            doc.get("device_id").and_then(|value| value.as_str()),
            Some(state.device_id().as_str())
        );
        assert_ne!(
            doc.get("hostname").and_then(|v| v.as_str()).unwrap_or(""),
            "localhost"
        );
        assert!(doc.get("discovery").is_some());
        assert!(doc.get("device_key").is_some());
        assert!(doc.get("key_custody_tier").is_some());
        assert_eq!(
            doc.get("identity_signing_custody").and_then(|v| v.as_str()),
            Some("software-file")
        );
        assert_eq!(
            doc.get("install_profile").and_then(|v| v.as_str()),
            Some("user")
        );
        assert_eq!(
            doc.get("daemon_version").and_then(|v| v.as_str()),
            Some(env!("CARGO_PKG_VERSION"))
        );
        let mode_raw = std::fs::read(
            dir.join("state")
                .join(grdr_model::enrolment::INSTALL_MODE_RECORD_FILE),
        )
        .expect("read user install-mode.json");
        let mode =
            grdr_wire::data_dirs::parse_install_mode_record(&mode_raw).expect("parse user mode");
        assert_eq!(mode.install_profile, InstallProfile::User);
        assert_eq!(mode.device_id, state.device_id());

        // Privileged DecideRequest evaluation, grant issue/revoke, kill-switch, and history query.
        let dreq = DecideRequestFrame {
            request_id: "eval-1".into(),
            hook_seq: 1,
            agent: "claude-code".into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::Exec as i32,
            session_id: "sess-dispatch-1".into(),
            target: "git commit --no-verify".into(),
            summary: "Bash".into(),
            command_line: "git commit --no-verify".into(),
            cwd: "/".into(),
            sha256: String::new(),
            emitted_mono_ms: 10,
            tool_name: "Bash".into(),
            raw_payload: Vec::new(),
            ..Default::default()
        };
        let eval_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "local-eval".into(),
                kind: LocalCommandKind::Evaluate as i32,
                argument: String::new(),
                payload: dreq.encode_to_vec(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(eval_resp.ok, "{eval_resp:?}");

        let (device_id, keypair) = {
            let g = state.inner.lock().expect("lock state");
            (g.device_id.clone(), g.signing_key.clone())
        };
        let mut grant = Grant {
            grant_id: "gr-unit-1".into(),
            rule_id: "essentials.credential-read".into(),
            session_id: "sess-dispatch-1".into(),
            device_id,
            action_class: ActionClass::FileRead,
            target_pattern: "/home/user/.ssh/id_rsa".into(),
            scope: GrantScope::Session,
            grade: ApprovalGrade::G0,
            granted_at: now_wall(),
            expires_at: now_wall()
                .checked_add(jiff::SignedDuration::from_secs(300))
                .ok(),
            remaining_uses: Some(1),
            note: "unit test grant".into(),
            key_id: None,
            signature: None,
        };
        keypair.sign_grant(&mut grant).expect("sign grant");
        let issue_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "grant-1".into(),
                kind: LocalCommandKind::IssueGrant as i32,
                argument: String::new(),
                payload: encode_grant_json(&grant).expect("encode grant"),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert_eq!(issue_resp.error_code, "GRDR-DAEM-0004");

        let revoke_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "revoke-1".into(),
                kind: LocalCommandKind::RevokeGrant as i32,
                argument: "gr-unit-1".into(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert_eq!(revoke_resp.error_code, "GRDR-DAEM-0004");

        // Duplicate revoke must fail cleanly and unprivileged status must redact uplink URL & scanned paths.
        let dup_revoke = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "revoke-dup".into(),
                kind: LocalCommandKind::RevokeGrant as i32,
                argument: "gr-unit-1".into(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(!dup_revoke.ok);

        {
            let mut g = state.inner.lock().expect("lock uplink");
            g.uplink = crate::state::UplinkState::Connected {
                server_url: "https://internal-control.secret.local".into(),
            };
        }
        let redacted_status = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "status-redacted".into(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            false,
            &principal,
        );
        assert!(redacted_status.ok);
        let redacted_doc: serde_json::Value =
            serde_json::from_slice(&redacted_status.payload).expect("status json");
        let uplink_str = redacted_doc
            .get("uplink")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert_eq!(uplink_str, "connected");
        assert!(
            redacted_doc
                .pointer("/discovery/scanned_paths")
                .and_then(|v| v.as_array())
                .is_some_and(Vec::is_empty)
        );

        let priv_status = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "status-priv".into(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(priv_status.ok);
        let priv_doc: serde_json::Value =
            serde_json::from_slice(&priv_status.payload).expect("priv status json");
        assert!(
            priv_doc
                .get("uplink")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .contains("internal-control.secret.local")
        );

        let ks_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "ks-1".into(),
                kind: LocalCommandKind::SetKillSwitch as i32,
                argument: "hard_stop".into(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert_eq!(ks_resp.error_code, "GRDR-DAEM-0004");

        let hist_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "hist-1".into(),
                kind: LocalCommandKind::QueryHistory as i32,
                argument: "sess-dispatch-1".into(),
                payload: Vec::new(),
                limit: 10,
            },
            &state,
            true,
            &principal,
        );
        assert!(hist_resp.ok, "{hist_resp:?}");
        let entries = decode_history_entries_json(&hist_resp.payload).expect("history entries");
        assert!(!entries.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn callers_without_daemon_verified_approval_cannot_issue_grants_or_reload() {
        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-approve-seam-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state = DaemonState::initialize_unprivileged_for_test(
            dir.join("data"),
            dir.join("state"),
            InstallProfile::Protected,
        )
        .expect("DaemonState init");
        let principal = default_principal();

        let unsigned_grant = Grant {
            grant_id: "g-approve-1".into(),
            rule_id: "ess.exec-ssh-private-key".into(),
            session_id: "sess-approve-1".into(),
            device_id: String::new(),
            action_class: ActionClass::Exec,
            target_pattern: "cat ~/.ssh/id_ed25519.pub".into(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G2,
            granted_at: now_wall(),
            expires_at: None,
            remaining_uses: Some(1),
            note: "os-step-up:biometric-verified".into(),
            key_id: None,
            signature: None,
        };
        let payload = encode_grant_json(&unsigned_grant).expect("encode grant");
        let issue = |id: &str, payload: Vec<u8>, privileged: bool| {
            dispatch_local_command(
                &LocalRequestFrame {
                    request_id: id.into(),
                    kind: LocalCommandKind::IssueGrant as i32,
                    argument: String::new(),
                    payload,
                    limit: 0,
                },
                &state,
                privileged,
                &principal,
            )
        };

        // A same-image impostor is an unprivileged caller: the daemon trusts no executable identity.
        let impostor = issue("impostor-unsigned", payload.clone(), false);
        assert!(!impostor.ok);
        assert_eq!(impostor.error_code, "GRDR-DAEM-0004");

        let privileged_unsigned = issue("privileged-unsigned", payload, true);
        assert!(!privileged_unsigned.ok);
        assert_eq!(privileged_unsigned.error_code, "GRDR-DAEM-0004");

        // A grant signed by a key the daemon does not trust is refused.
        let mut forged = unsigned_grant;
        forged.device_id = state.device_id();
        grdr_crypto::SigningKeypair::generate()
            .expect("keygen")
            .sign_grant(&mut forged)
            .expect("sign forged grant");
        let forged_resp = issue(
            "untrusted-signer",
            encode_grant_json(&forged).expect("encode forged"),
            true,
        );
        assert!(!forged_resp.ok);
        assert_eq!(forged_resp.error_code, "GRDR-DAEM-0004");

        for (id, kind, argument) in [
            (
                "impostor-reload",
                LocalCommandKind::Reload,
                "ess.exec-ssh-private-key=allow",
            ),
            (
                "impostor-kill",
                LocalCommandKind::SetKillSwitch,
                "hard_stop",
            ),
        ] {
            let resp = dispatch_local_command(
                &LocalRequestFrame {
                    request_id: id.into(),
                    kind: kind as i32,
                    argument: argument.into(),
                    payload: Vec::new(),
                    limit: 0,
                },
                &state,
                false,
                &principal,
            );
            assert!(!resp.ok, "{id}: {resp:?}");
            assert_eq!(resp.error_code, "GRDR-DAEM-0004");
        }
        assert!(state.inner.lock().expect("lock").grants.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensor_coverage_gaps_surface_in_status_health_and_findings() {
        use crate::sensor_health::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};

        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-sensors-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_dir = dir.join("state");
        let state =
            DaemonState::initialize(dir.join("data"), state_dir.clone(), InstallProfile::User)
                .expect("DaemonState init");
        let reports = vec![
            SensorReport::new(
                "kernel-events",
                SensorCoverage::Unavailable(SensorReason::with_detail(
                    SensorReasonCode::PollFailed,
                    "read /home/alice/.ssh/id_rsa failed",
                )),
            ),
            SensorReport::new(
                "procfs",
                SensorCoverage::Reduced(SensorReason::with_detail(
                    SensorReasonCode::DispatchFailed,
                    "",
                )),
            ),
        ];
        state.publish_sensor_reports(reports.clone());
        state.publish_sensor_reports(reports);

        let status = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "sensors-status".into(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            false,
            &default_principal(),
        );
        assert!(status.ok, "{status:?}");
        let doc: serde_json::Value = serde_json::from_slice(&status.payload).expect("status JSON");
        let sensors = doc
            .get("sensors")
            .and_then(|v| v.as_array())
            .expect("sensors");
        assert_eq!(sensors.len(), 2);
        assert_eq!(
            sensors
                .first()
                .and_then(|s| s.pointer("/coverage/state"))
                .and_then(|v| v.as_str()),
            Some("unavailable")
        );
        let degraded = status.health.as_ref().map(|h| h.degraded_reason.clone());
        assert_eq!(
            degraded.as_deref(),
            Some("sensor-unavailable:kernel-events:poll_failed")
        );

        let log = crate::engine_snapshot::engine_state_dir(&state_dir).join("findings-spool.jsonl");
        let raw = std::fs::read_to_string(log).expect("findings log");
        assert_eq!(
            raw.lines().count(),
            2,
            "unchanged reports must not repeat findings"
        );
        assert!(raw.lines().all(|line| line.contains("coverage_gap")));
        assert!(!raw.contains("alice"), "finding detail must be scrubbed");
        let status_text = String::from_utf8_lossy(&status.payload);
        assert!(
            !status_text.contains("alice"),
            "status detail must be scrubbed"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_finding_write_is_counted_and_retried_on_the_next_publish() {
        use crate::sensor_health::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};

        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-sensor-retry-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_dir = dir.join("state");
        let state =
            DaemonState::initialize(dir.join("data"), state_dir.clone(), InstallProfile::User)
                .expect("DaemonState init");
        let log = crate::engine_snapshot::engine_state_dir(&state_dir).join("findings-spool.jsonl");
        std::fs::create_dir_all(&log).expect("block the findings log with a directory");
        let reports = vec![SensorReport::new(
            "kernel-events",
            SensorCoverage::Unavailable(SensorReason::with_detail(
                SensorReasonCode::PollFailed,
                "",
            )),
        )];

        state.publish_sensor_reports(reports.clone());
        assert_eq!(
            state.health_summary().degraded_reason,
            "audit-persistence-fault:1"
        );

        std::fs::remove_dir_all(&log).expect("unblock the findings log");
        state.publish_sensor_reports(reports.clone());
        state.publish_sensor_reports(reports);
        let raw = std::fs::read_to_string(&log).expect("findings log");
        assert_eq!(raw.lines().count(), 1, "retried once, then recorded");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_persistent_failure_with_changing_error_text_records_one_finding() {
        use crate::sensor_health::{SensorCoverage, SensorReason, SensorReasonCode, SensorReport};

        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-sensor-detail-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_dir = dir.join("state");
        let state =
            DaemonState::initialize(dir.join("data"), state_dir.clone(), InstallProfile::User)
                .expect("DaemonState init");
        for detail in ["os error 5", "os error 13", "os error 5"] {
            state.publish_sensor_reports(vec![SensorReport::new(
                "kernel-events",
                SensorCoverage::Unavailable(SensorReason::with_detail(
                    SensorReasonCode::PollFailed,
                    detail,
                )),
            )]);
        }
        let log = crate::engine_snapshot::engine_state_dir(&state_dir).join("findings-spool.jsonl");
        let raw = std::fs::read_to_string(log).expect("findings log");
        assert_eq!(raw.lines().count(), 1, "same code, varying detail");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensor_ingest_dispatch_overrides_control_point_signs_receipt_protects_once_grants_and_rejects_bad_frames()
     {
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};

        use grdr_model::{
            ControlPoint, KeyPurpose, SignatureStatus, TrustedKeyInfo, verify_receipt,
        };
        use grdr_store_local::LocalStore;
        use grdr_wire::frame::{
            IPC_WIRE_VERSION, IpcFrameError, decode_proto_payload, encode_proto_payload,
        };
        use grdr_wire::messages::{ChannelProfileKind, HelloFrame};
        use grdr_wire::peer_auth::{
            OsPeerClaims, Profile, ServerIdentityPolicy, UnixPeerClaims, accept,
        };

        struct RecordingPipe {
            inbound: VecDeque<Vec<u8>>,
            outbound: Arc<Mutex<Vec<Vec<u8>>>>,
        }

        impl FrameStream for RecordingPipe {
            fn send_frame_bytes(&mut self, payload: &[u8]) -> Result<(), IpcFrameError> {
                if let Ok(mut out) = self.outbound.lock() {
                    out.push(payload.to_vec());
                }
                Ok(())
            }

            fn recv_frame_bytes(&mut self, _max_bytes: usize) -> Result<Vec<u8>, IpcFrameError> {
                self.inbound.pop_front().ok_or_else(|| IpcFrameError::Io {
                    detail: "eof".to_string(),
                })
            }
        }

        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-sensor-ingest-unit-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let data_dir = dir.join("data");
        let state_dir = dir.join("state");
        let state =
            DaemonState::initialize(data_dir.clone(), state_dir.clone(), InstallProfile::User)
                .expect("DaemonState init");

        let now = now_wall();
        let signer = grdr_crypto::SigningKeypair::generate().expect("grant issuer");
        let device_id = {
            let mut data = state.inner.lock().expect("lock state");
            data.trusted_keys
                .push(signer.public_info_for(&[KeyPurpose::Grant]));
            data.device_id.clone()
        };
        let mut once_grant = Grant {
            grant_id: "gr-sensor-untouched-once".to_string(),
            rule_id: "essentials.credential-stores".to_string(),
            session_id: "sess-sensor".to_string(),
            device_id,
            action_class: ActionClass::FileRead,
            target_pattern: "/home/user/.ssh/id_rsa".to_string(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: now.checked_add(jiff::SignedDuration::from_secs(300)).ok(),
            remaining_uses: Some(1),
            note: "interactive single-use grant".to_string(),
            key_id: None,
            signature: None,
        };
        signer.sign_grant(&mut once_grant).expect("sign once grant");
        state
            .issue_grant(once_grant, None)
            .expect("issue once grant");

        let encode = |frame: WireFrame| encode_proto_payload(&frame, 1_048_576).expect("encode");
        let hello = encode(WireFrame::with_payload(
            1,
            1,
            WirePayload::Hello(HelloFrame {
                protocol_version: IPC_WIRE_VERSION,
                service: EndpointServiceKind::SensorIngest as i32,
                profile: ChannelProfileKind::User as i32,
                client_nonce: vec![0xAB; 24],
                pid: 4242,
                capabilities: vec!["sensor-ingest".into()],
            }),
        ));
        let valid_obs = encode(WireFrame::with_payload(
            1,
            2,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "obs-unit-1".into(),
                session_id: "sess-sensor".into(),
                action_class: WireActionClass::FileRead as i32,
                control_point: WireControlPoint::Hook as i32,
                target: "/home/user/.ssh/id_rsa".into(),
                ..Default::default()
            }),
        ));
        let bad_class = encode(WireFrame::with_payload(
            2,
            3,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "obs-bad-class".into(),
                action_class: WireActionClass::Unspecified as i32,
                target: "/tmp/x".into(),
                ..Default::default()
            }),
        ));
        let bad_payload = encode(WireFrame::with_payload(
            3,
            4,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "obs-bad-payload".into(),
                action_class: WireActionClass::FileRead as i32,
                target: "/tmp/x".into(),
                raw_payload: vec![9, 8, 7],
                ..Default::default()
            }),
        ));
        let bad_local = encode(WireFrame::with_payload(
            4,
            5,
            WirePayload::LocalRequest(LocalRequestFrame {
                kind: LocalCommandKind::Status as i32,
                ..Default::default()
            }),
        ));

        let outbound = Arc::new(Mutex::new(Vec::new()));
        let pipe = RecordingPipe {
            inbound: VecDeque::from(vec![hello, valid_obs, bad_class, bad_payload, bad_local]),
            outbound: Arc::clone(&outbound),
        };
        let claims = OsPeerClaims::Unix(UnixPeerClaims {
            uid: 1000,
            gid: 1000,
            pid: Some(4242),
            peer_started_at_ticks: Some(10),
            has_pidfd: true,
            local_peertoken_verified: false,
            logon_session: None,
        });
        let policy = ServerIdentityPolicy {
            profile: Profile::User,
            allowed_client_uids: vec![1000],
            allowed_windows_sids: vec![],
            minimum_integrity_rid: 0x2000,
            reject_app_container: true,
            require_start_time_before_connect: true,
            require_open_as_self_pipe_check: false,
            require_kernel_peer_token: true,
        };
        let (chan, _) = accept(pipe, &claims, 100, &policy)
            .expect("accept")
            .first_frame(
                EndpointServiceKind::SensorIngest,
                "sha256:floor",
                1,
                HandoverStage::Normal,
                1_048_576,
            )
            .expect("handshake");

        let client = authorize_client(
            &chan,
            EndpointServiceKind::SensorIngest,
            Some(10),
            Some(true),
            &state,
        );
        assert_eq!(client.local_access, LocalAccess::ReadOnly);
        let stop = AtomicBool::new(false);
        handle_authenticated_client(
            chan,
            EndpointServiceKind::SensorIngest,
            &state,
            &stop,
            client,
        );

        let frames: Vec<WireFrame> = outbound
            .lock()
            .expect("lock outbound")
            .iter()
            .map(|b| decode_proto_payload(b, 1_048_576).expect("decode outbound"))
            .collect();
        assert_eq!(frames.len(), 6, "expected Ready + Ack + Verdict + 3 Errors");
        assert!(matches!(frames[0].payload, Some(WirePayload::Ready(_))));
        assert!(matches!(
            &frames[1].payload,
            Some(WirePayload::DecideAck(ack)) if ack.request_id == "obs-unit-1"
        ));
        let Some(WirePayload::DecideVerdict(verdict)) = &frames[2].payload else {
            panic!("expected DecideVerdict frame");
        };
        assert_eq!(verdict.request_id, "obs-unit-1");
        let wv = WireVerdict::try_from(verdict.verdict).expect("wire verdict");
        assert!(
            matches!(wv, WireVerdict::Block | WireVerdict::Ask),
            "expected restrictive verdict, got {wv:?}"
        );
        assert!(matches!(
            &frames[3].payload,
            Some(WirePayload::Error(err)) if err.code == "GRDR-DAEM-0004" && !err.retryable
        ));
        assert!(matches!(
            &frames[4].payload,
            Some(WirePayload::Error(err)) if err.code == "GRDR-DAEM-0004" && !err.retryable
        ));
        assert!(matches!(
            &frames[5].payload,
            Some(WirePayload::Error(err)) if err.code == "GRDR-DAEM-0004" && !err.retryable
        ));

        let receipts = LocalStore::open(data_dir.join("snapshot-store"))
            .expect("open store")
            .read_receipt_wal()
            .expect("read receipts");
        let receipt = receipts
            .iter()
            .find(|r| r.receipt_id == verdict.receipt_id)
            .expect("persisted receipt");
        assert_eq!(receipt.control_point, ControlPoint::Sensor);
        assert_eq!(receipt.agent_name, "os-sensor");
        assert!(receipt.session_id.starts_with("sensor:"));
        assert!(receipt.session_id.ends_with(":sess-sensor"));
        let pub_raw = std::fs::read_to_string(state_dir.join("floor.pub")).expect("floor.pub");
        let (key_id, key_b64) = pub_raw.trim().split_once(':').expect("key pair");
        assert_eq!(
            verify_receipt(
                receipt,
                &[TrustedKeyInfo::new(key_id, key_b64, &[KeyPurpose::Receipt])],
            ),
            SignatureStatus::Verified
        );

        {
            let guard = state.inner.lock().expect("lock state");
            assert_eq!(guard.grants.len(), 1);
            let direct = crate::grant_ops::verify_matching_active_grant(
                &guard,
                "gr-sensor-untouched-once",
                &DecideRequestFrame {
                    request_id: "obs-direct".into(),
                    session_id: "sess-sensor".into(),
                    action_class: WireActionClass::FileRead as i32,
                    control_point: WireControlPoint::Sensor as i32,
                    target: "/home/user/.ssh/id_rsa".into(),
                    ..Default::default()
                },
                "essentials.credential-stores",
                now,
                DecisionOrigin::ExternalSensor,
                None,
            );
            assert!(
                direct.is_none(),
                "ExternalSensor must never match Once grants"
            );
        }

        if let Ok(mut lim) = state.sensor_ingest_limiter.lock() {
            *lim = crate::sensor_ingest::SensorIngestLimiter::with_budget(1, 60_000);
        }
        let outbound_lim = Arc::new(Mutex::new(Vec::new()));
        let obs1 = encode(WireFrame::with_payload(
            1,
            2,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "obs-rate-1".into(),
                action_class: WireActionClass::FileRead as i32,
                target: "/tmp/a".into(),
                ..Default::default()
            }),
        ));
        let obs2 = encode(WireFrame::with_payload(
            2,
            3,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "obs-rate-2".into(),
                action_class: WireActionClass::FileRead as i32,
                target: "/tmp/b".into(),
                ..Default::default()
            }),
        ));
        let hello2 = encode(WireFrame::with_payload(
            1,
            1,
            WirePayload::Hello(HelloFrame {
                protocol_version: IPC_WIRE_VERSION,
                service: EndpointServiceKind::SensorIngest as i32,
                profile: ChannelProfileKind::User as i32,
                client_nonce: vec![0xCD; 24],
                pid: 4242,
                capabilities: vec![],
            }),
        ));
        let pipe2 = RecordingPipe {
            inbound: VecDeque::from(vec![hello2, obs1, obs2]),
            outbound: Arc::clone(&outbound_lim),
        };
        let (chan2, _) = accept(pipe2, &claims, 100, &policy)
            .expect("accept2")
            .first_frame(
                EndpointServiceKind::SensorIngest,
                "sha256:floor",
                1,
                HandoverStage::Normal,
                1_048_576,
            )
            .expect("handshake2");
        let client2 = authorize_client(
            &chan2,
            EndpointServiceKind::SensorIngest,
            Some(10),
            None,
            &state,
        );
        handle_authenticated_client(
            chan2,
            EndpointServiceKind::SensorIngest,
            &state,
            &stop,
            client2,
        );
        let lim_frames: Vec<WireFrame> = outbound_lim
            .lock()
            .expect("lock outbound2")
            .iter()
            .map(|b| decode_proto_payload(b, 1_048_576).expect("decode outbound2"))
            .collect();
        assert_eq!(state.ipc_drops.load(Ordering::Relaxed), 1);
        assert!(matches!(
            lim_frames.last().and_then(|f| f.payload.as_ref()),
            Some(WirePayload::Error(err)) if err.code == "GRDR-DAEM-0002" && err.retryable
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct StubDeviceKeyStore {
        fail_with: Option<grdr_identity::device_keystore::DeviceKeyError>,
        tier: grdr_identity::device_keystore::KeyCustodyTier,
    }

    impl grdr_identity::device_keystore::DeviceKeyStore for StubDeviceKeyStore {
        fn backend_kind(&self) -> grdr_identity::device_keystore::DeviceKeyBackendKind {
            match self.tier {
                grdr_identity::device_keystore::KeyCustodyTier::SecureEnclave => {
                    grdr_identity::device_keystore::DeviceKeyBackendKind::MacOsSecureEnclave
                }
                _ => grdr_identity::device_keystore::DeviceKeyBackendKind::WindowsCngTpm,
            }
        }

        fn custody_tier(&self) -> grdr_identity::device_keystore::KeyCustodyTier {
            self.tier
        }

        fn export_policy(&self) -> grdr_identity::device_keystore::KeyExportPolicy {
            grdr_identity::device_keystore::KeyExportPolicy::NonExportableHardware
        }

        fn probe_availability(&self) -> Result<(), grdr_identity::device_keystore::DeviceKeyError> {
            match &self.fail_with {
                Some(err) => Err(err.clone()),
                None => Ok(()),
            }
        }

        fn load_or_create_key(
            &self,
            _label: &str,
            _scope: grdr_crypto::KeyFileScope,
        ) -> Result<
            grdr_identity::device_keystore::DeviceKeyDescriptor,
            grdr_identity::device_keystore::DeviceKeyError,
        > {
            if let Some(err) = &self.fail_with {
                return Err(err.clone());
            }
            let kp = grdr_crypto::SigningKeypair::from_seed([7u8; 32]);
            let pk = kp.public_key_bytes();
            Ok(grdr_identity::device_keystore::DeviceKeyDescriptor {
                key_id: grdr_identity::device_keystore::compute_device_key_id(&pk),
                custody_tier: self.tier,
                backend: self.backend_kind(),
                algorithm: grdr_identity::device_keystore::DeviceKeyAlgorithm::Ed25519,
                key_protection: self.tier.status_protection_label().to_string(),
                public_key_b64: kp.public_key_b64(),
            })
        }

        fn sign(
            &self,
            _label: &str,
            _scope: grdr_crypto::KeyFileScope,
            domain: &str,
            message: &[u8],
        ) -> Result<Vec<u8>, grdr_identity::device_keystore::DeviceKeyError> {
            let kp = grdr_crypto::SigningKeypair::from_seed([7u8; 32]);
            let payload =
                grdr_identity::device_keystore::domain_separated_device_message(domain, message);
            Ok(kp.sign_ed25519_raw(&payload).to_vec())
        }

        fn verify(
            &self,
            public_key: &[u8],
            algorithm: grdr_identity::device_keystore::DeviceKeyAlgorithm,
            domain: &str,
            message: &[u8],
            signature: &[u8],
        ) -> Result<bool, grdr_identity::device_keystore::DeviceKeyError> {
            grdr_identity::device_keystore::verify_device_signature(
                public_key, algorithm, domain, message, signature,
            )
        }
    }

    #[test]
    fn status_reports_hardware_and_scrubbed_software_custody() {
        let principal = default_principal();
        let hw_dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-custody-hw-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&hw_dir);
        let hw_state = DaemonState::initialize_with_keystore(
            hw_dir.join("data"),
            hw_dir.join("state"),
            InstallProfile::User,
            grdr_crypto::KeyFileScope::User,
            crate::dir_guard::DirTrust::UserOwned,
            Some(Box::new(StubDeviceKeyStore {
                fail_with: None,
                tier: grdr_identity::device_keystore::KeyCustodyTier::HardwareTpm,
            })),
        )
        .expect("init hw state");
        assert_eq!(
            hw_state.device_key_report().map(|r| r.custody_tier),
            Some(grdr_identity::device_keystore::KeyCustodyTier::HardwareTpm)
        );
        #[cfg(windows)]
        {
            let prot_err = DaemonState::initialize_with_keystore(
                hw_dir.join("data"),
                hw_dir.join("state"),
                InstallProfile::Protected,
                grdr_crypto::KeyFileScope::Protected,
                crate::dir_guard::DirTrust::PrivilegedOwned,
                None,
            );
            assert!(
                prot_err.is_err(),
                "non-elevated User-scoped daemon-signing.key must be refused under Protected scope"
            );
        }
        let hw_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "status-hw".into(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &hw_state,
            false,
            &principal,
        );
        assert!(hw_resp.ok);
        let hw_doc: serde_json::Value = serde_json::from_slice(&hw_resp.payload).expect("hw JSON");
        assert_eq!(
            hw_doc.get("key_custody_tier").and_then(|v| v.as_str()),
            Some("hardware-tpm")
        );
        assert_eq!(
            hw_doc
                .pointer("/device_key/device_key_protection")
                .and_then(|v| v.as_str()),
            Some("hardware")
        );
        assert_eq!(
            hw_doc
                .get("identity_signing_custody")
                .and_then(|v| v.as_str()),
            Some("software-file")
        );
        assert!(hw_doc.get("key_protection").is_none());

        let sw_dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-custody-sw-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&sw_dir);
        let sw_state = DaemonState::initialize_with_keystore(
            sw_dir.join("data"),
            sw_dir.join("state"),
            InstallProfile::User,
            grdr_crypto::KeyFileScope::User,
            crate::dir_guard::DirTrust::UserOwned,
            Some(Box::new(StubDeviceKeyStore {
                fail_with: Some(
                    grdr_identity::device_keystore::DeviceKeyError::Unavailable {
                        backend:
                            grdr_identity::device_keystore::DeviceKeyBackendKind::WindowsCngTpm,
                        detail: "failed at C:\\Users\\alice\\secret token=ghp_SecretToken999"
                            .into(),
                    },
                ),
                tier: grdr_identity::device_keystore::KeyCustodyTier::HardwareTpm,
            })),
        )
        .expect("init sw fallback state");
        let sw_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "status-sw".into(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &sw_state,
            false,
            &principal,
        );
        assert!(sw_resp.ok);
        let sw_doc: serde_json::Value = serde_json::from_slice(&sw_resp.payload).expect("sw JSON");
        assert_eq!(
            sw_doc.get("key_custody_tier").and_then(|v| v.as_str()),
            Some("software-fallback")
        );
        assert_eq!(
            sw_doc
                .pointer("/device_key/device_key_protection")
                .and_then(|v| v.as_str()),
            Some("file")
        );
        assert_eq!(
            sw_doc
                .get("identity_signing_custody")
                .and_then(|v| v.as_str()),
            Some("software-file")
        );
        let reason = sw_doc
            .pointer("/device_key/fallback_reason")
            .and_then(|v| v.as_str())
            .expect("scrubbed fallback_reason");
        assert!(!reason.contains("alice"), "raw user path leaked: {reason}");
        assert!(!reason.contains("ghp_"), "raw token leaked: {reason}");

        let _ = std::fs::remove_dir_all(&hw_dir);
        let _ = std::fs::remove_dir_all(&sw_dir);
    }

    #[test]
    fn local_err_for_message_preserves_daemon_codes_and_falls_back() {
        let req = LocalRequestFrame {
            request_id: "err-map".into(),
            ..LocalRequestFrame::default()
        };
        let pending = local_err_for_message(
            &req,
            "GRDR-DAEM-0004",
            "GRDR-DAEM-0017: change saved, not yet confirmed by the engine: GRDR-DAEM-0013: busy",
        );
        assert_eq!(pending.error_code, "GRDR-DAEM-0017");

        let policy = local_err_for_message(&req, "GRDR-DAEM-0002", "GRDR-DAEM-0004: unknown rule");
        assert_eq!(policy.error_code, "GRDR-DAEM-0004");

        let floor = local_err_for_message(&req, "GRDR-DAEM-0002", "GRDR-DAEM-0006: floor failed");
        assert_eq!(floor.error_code, "GRDR-DAEM-0006");

        let fallback = local_err_for_message(&req, "GRDR-DAEM-0004", "Approval request not found.");
        assert_eq!(fallback.error_code, "GRDR-DAEM-0004");

        let non_daemon =
            local_err_for_message(&req, "GRDR-DAEM-0002", "GRDR-WIRE-0006: untrusted key");
        assert_eq!(non_daemon.error_code, "GRDR-DAEM-0002");
    }

    #[test]
    fn local_evaluate_and_decide_dispatch_restrict_proxy_control_point_by_peer_identity() {
        use std::collections::{BTreeMap, VecDeque};
        use std::sync::{Arc, Mutex};

        use crate::types::{Containment, ProcessIdentity, SupervisedProxyIdentity};
        use grdr_model::{ActionAttempt, ControlPoint, ProvenanceSource};
        use grdr_wire::frame::{
            IPC_WIRE_VERSION, IpcFrameError, decode_proto_payload, encode_proto_payload,
        };
        use grdr_wire::messages::{ChannelProfileKind, HelloFrame, WireVerdict};
        use grdr_wire::peer_auth::{
            OsPeerClaims, Profile, ServerIdentityPolicy, UnixPeerClaims, accept,
        };

        struct RecordingPipe {
            inbound: VecDeque<Vec<u8>>,
            outbound: Arc<Mutex<Vec<Vec<u8>>>>,
        }

        impl FrameStream for RecordingPipe {
            fn send_frame_bytes(&mut self, payload: &[u8]) -> Result<(), IpcFrameError> {
                if let Ok(mut out) = self.outbound.lock() {
                    out.push(payload.to_vec());
                }
                Ok(())
            }

            fn recv_frame_bytes(&mut self, _max_bytes: usize) -> Result<Vec<u8>, IpcFrameError> {
                self.inbound.pop_front().ok_or_else(|| IpcFrameError::Io {
                    detail: "eof".to_owned(),
                })
            }
        }

        let root = private_ephemeral_base_dir().join(format!(
            "grdr-local-proxy-origin-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::User,
        )
        .expect("daemon state");
        let caller = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: Containment::Standard,
        };
        let mediated_attempt = ActionAttempt {
            id: "att-eval-1".into(),
            session_id: "sess-proxy-dispatch".into(),
            agent_name: "codex".into(),
            action_class: ActionClass::LlmRequest,
            control_point: ControlPoint::Proxy,
            target: "https://api.example.com/v1/chat".into(),
            summary: "proxy".into(),
            timestamp: now_wall(),
            provenance: ProvenanceSource::Mediated,
            attributes: BTreeMap::from([
                ("cloud.verified".into(), "true".into()),
                ("tenant.verified".into(), "true".into()),
            ]),
            ..Default::default()
        };
        let proxy_req = DecideRequestFrame {
            request_id: "proxy-eval-1".into(),
            session_id: "sess-proxy-dispatch".into(),
            agent: "codex".into(),
            control_point: WireControlPoint::Proxy as i32,
            action_class: WireActionClass::LlmRequest as i32,
            target: "https://api.example.com/v1/chat".into(),
            raw_payload: serde_json::to_vec(&mediated_attempt).expect("serialize mediated attempt"),
            ..Default::default()
        };

        let local_eval = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "local-proxy-eval".into(),
                kind: LocalCommandKind::Evaluate as i32,
                payload: proxy_req.encode_to_vec(),
                ..LocalRequestFrame::default()
            },
            &state,
            true,
            &caller,
        );
        assert!(!local_eval.ok);
        assert_eq!(local_eval.error_code, "GRDR-DAEM-0022");
        assert!(local_eval.message.contains("GRDR-DAEM-0022"));

        *state
            .supervised_proxy
            .lock()
            .expect("lock supervised proxy") = SupervisedProxyIdentity::Running(ProcessIdentity {
            pid: 4242,
            started_at_ticks: 777,
        });

        let encode = |frame: WireFrame| encode_proto_payload(&frame, 1_048_576).expect("encode");
        let policy = ServerIdentityPolicy {
            profile: Profile::User,
            allowed_client_uids: vec![1000],
            allowed_windows_sids: vec![],
            minimum_integrity_rid: 0x2000,
            reject_app_container: true,
            require_start_time_before_connect: true,
            require_open_as_self_pipe_check: false,
            require_kernel_peer_token: true,
        };
        let make_chan =
            |pid: u32, service: EndpointServiceKind, started_ms: Option<u64>, req_id: &str| {
                let hello = encode(WireFrame::with_payload(
                    1,
                    1,
                    WirePayload::Hello(HelloFrame {
                        protocol_version: IPC_WIRE_VERSION,
                        service: service as i32,
                        profile: ChannelProfileKind::User as i32,
                        client_nonce: vec![0xAB; 24],
                        pid,
                        capabilities: vec![],
                    }),
                ));
                let decide = encode(WireFrame::with_payload(
                    1,
                    2,
                    WirePayload::DecideRequest(DecideRequestFrame {
                        request_id: req_id.to_owned(),
                        ..proxy_req.clone()
                    }),
                ));
                let outbound = Arc::new(Mutex::new(Vec::new()));
                let pipe = RecordingPipe {
                    inbound: VecDeque::from([hello, decide]),
                    outbound: Arc::clone(&outbound),
                };
                let claims = OsPeerClaims::Unix(UnixPeerClaims {
                    uid: 1000,
                    gid: 1000,
                    pid: Some(pid),
                    peer_started_at_ticks: started_ms,
                    has_pidfd: true,
                    local_peertoken_verified: false,
                    logon_session: None,
                });
                let (chan, _) = accept(pipe, &claims, 1_000, &policy)
                    .expect("accept")
                    .first_frame(service, "sha256:floor", 1, HandoverStage::Normal, 1_048_576)
                    .expect("handshake");
                (chan, outbound)
            };

        let (local_chan, _) = make_chan(4242, EndpointServiceKind::Local, Some(777), "loc");
        let local_client = authorize_client(
            &local_chan,
            EndpointServiceKind::Local,
            Some(777),
            None,
            &state,
        );
        assert_eq!(local_client.decide_origin, DecisionOrigin::Interactive);

        let (mismatch_chan, mismatch_out) =
            make_chan(4242, EndpointServiceKind::Decide, Some(888), "bad-start");
        let mismatch_client = authorize_client(
            &mismatch_chan,
            EndpointServiceKind::Decide,
            Some(888),
            None,
            &state,
        );
        assert_eq!(mismatch_client.decide_origin, DecisionOrigin::Interactive);
        handle_authenticated_client(
            mismatch_chan,
            EndpointServiceKind::Decide,
            &state,
            &AtomicBool::new(false),
            mismatch_client,
        );
        let mismatch_frames: Vec<WireFrame> = mismatch_out
            .lock()
            .expect("out")
            .iter()
            .map(|b| decode_proto_payload(b, 1_048_576).expect("decode"))
            .collect();
        let Some(WirePayload::DecideVerdict(mismatch_verdict)) = &mismatch_frames[2].payload else {
            panic!("expected DecideVerdict");
        };
        assert_eq!(mismatch_verdict.verdict, WireVerdict::Block as i32);
        assert_eq!(mismatch_verdict.rule_id, "DAEMON-FAIL-CLOSED");
        assert!(mismatch_verdict.reason.contains("GRDR-DAEM-0022"));

        let (proxy_chan, proxy_out) =
            make_chan(4242, EndpointServiceKind::Decide, Some(777), "ok-proxy");
        let proxy_client = authorize_client(
            &proxy_chan,
            EndpointServiceKind::Decide,
            Some(777),
            None,
            &state,
        );
        assert_eq!(proxy_client.decide_origin, DecisionOrigin::SupervisedProxy);
        handle_authenticated_client(
            proxy_chan,
            EndpointServiceKind::Decide,
            &state,
            &AtomicBool::new(false),
            proxy_client,
        );
        let proxy_frames: Vec<WireFrame> = proxy_out
            .lock()
            .expect("out")
            .iter()
            .map(|b| decode_proto_payload(b, 1_048_576).expect("decode"))
            .collect();
        let Some(WirePayload::DecideVerdict(proxy_verdict)) = &proxy_frames[2].payload else {
            panic!("expected DecideVerdict");
        };
        assert_ne!(proxy_verdict.rule_id, "DAEMON-FAIL-CLOSED");
        assert!(!proxy_verdict.reason.contains("GRDR-DAEM-0022"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn handle_decide_frame_emits_ack_without_blocking_on_inner_mutex() {
        use std::collections::VecDeque;
        use std::sync::mpsc;
        use std::time::Duration;

        use grdr_wire::frame::{
            IPC_WIRE_VERSION, IpcFrameError, decode_proto_payload, encode_proto_payload,
        };
        use grdr_wire::messages::{ChannelProfileKind, HelloFrame};
        use grdr_wire::peer_auth::{
            OsPeerClaims, Profile, ServerIdentityPolicy, UnixPeerClaims, accept,
        };

        struct ChannelPipe {
            inbound: VecDeque<Vec<u8>>,
            tx: mpsc::Sender<Vec<u8>>,
        }

        impl FrameStream for ChannelPipe {
            fn send_frame_bytes(&mut self, payload: &[u8]) -> Result<(), IpcFrameError> {
                self.tx
                    .send(payload.to_vec())
                    .map_err(|e| IpcFrameError::Io {
                        detail: e.to_string(),
                    })
            }

            fn recv_frame_bytes(&mut self, _max_bytes: usize) -> Result<Vec<u8>, IpcFrameError> {
                self.inbound.pop_front().ok_or_else(|| IpcFrameError::Io {
                    detail: "eof".to_owned(),
                })
            }
        }

        let root = private_ephemeral_base_dir().join(format!(
            "grdr-ack-lockfree-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::User,
        )
        .expect("daemon state");
        let expected_epoch = state.current_epoch();

        let encode = |frame: WireFrame| encode_proto_payload(&frame, 1_048_576).expect("encode");
        let hello = encode(WireFrame::with_payload(
            1,
            1,
            WirePayload::Hello(HelloFrame {
                protocol_version: IPC_WIRE_VERSION,
                service: EndpointServiceKind::Decide as i32,
                profile: ChannelProfileKind::User as i32,
                client_nonce: vec![0xCD; 24],
                pid: 4242,
                capabilities: vec![],
            }),
        ));
        let hb = encode(WireFrame::with_payload(
            1,
            2,
            WirePayload::Heartbeat(HeartbeatFrame {
                seq: 7,
                ..Default::default()
            }),
        ));
        let decide = encode(WireFrame::with_payload(
            1,
            3,
            WirePayload::DecideRequest(DecideRequestFrame {
                request_id: "ack-while-locked".to_owned(),
                session_id: "sess-ack-lock".to_owned(),
                agent: "codex".to_owned(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::FileRead as i32,
                target: "/tmp/readme.md".to_owned(),
                ..Default::default()
            }),
        ));
        let (tx, rx) = mpsc::channel();
        let pipe = ChannelPipe {
            inbound: VecDeque::from([hello, hb, decide]),
            tx,
        };
        let policy = ServerIdentityPolicy {
            profile: Profile::User,
            allowed_client_uids: vec![1000],
            allowed_windows_sids: vec![],
            minimum_integrity_rid: 0x2000,
            reject_app_container: true,
            require_start_time_before_connect: true,
            require_open_as_self_pipe_check: false,
            require_kernel_peer_token: true,
        };
        let claims = OsPeerClaims::Unix(UnixPeerClaims {
            uid: 1000,
            gid: 1000,
            pid: Some(4242),
            peer_started_at_ticks: Some(777),
            has_pidfd: true,
            local_peertoken_verified: false,
            logon_session: None,
        });
        let (chan, _) = accept(pipe, &claims, 1_000, &policy)
            .expect("accept")
            .first_frame(
                EndpointServiceKind::Decide,
                "sha256:floor",
                expected_epoch,
                HandoverStage::Normal,
                1_048_576,
            )
            .expect("handshake");
        let client = authorize_client(&chan, EndpointServiceKind::Decide, Some(777), None, &state);

        let held_guard = state.inner.lock().expect("hold inner mutex");
        let worker_state = state.clone();
        let worker = std::thread::spawn(move || {
            handle_authenticated_client(
                chan,
                EndpointServiceKind::Decide,
                &worker_state,
                &AtomicBool::new(false),
                client,
            );
        });

        let ready_raw = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Ready frame");
        let hb_raw = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Heartbeat reply");
        let ack_raw = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("DecideAck while mutex held");
        let ready = decode_proto_payload(&ready_raw, 1_048_576).expect("decode ready");
        assert!(matches!(ready.payload, Some(WirePayload::Ready(_))));
        let hb_frame = decode_proto_payload(&hb_raw, 1_048_576).expect("decode hb");
        match hb_frame.payload {
            Some(WirePayload::Heartbeat(frame)) => assert_eq!(frame.epoch, expected_epoch),
            other => panic!("expected Heartbeat, got {other:?}"),
        }
        let ack_frame = decode_proto_payload(&ack_raw, 1_048_576).expect("decode ack");
        match ack_frame.payload {
            Some(WirePayload::DecideAck(ack)) => {
                assert_eq!(ack.request_id, "ack-while-locked");
                assert_eq!(ack.epoch, expected_epoch);
            }
            other => panic!("expected DecideAck, got {other:?}"),
        }

        drop(held_guard);
        let verdict_raw = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("DecideVerdict after mutex released");
        let verdict_frame = decode_proto_payload(&verdict_raw, 1_048_576).expect("decode verdict");
        assert!(matches!(
            verdict_frame.payload,
            Some(WirePayload::DecideVerdict(_))
        ));
        worker.join().expect("join worker");
        let _ = std::fs::remove_dir_all(&root);
    }
}
