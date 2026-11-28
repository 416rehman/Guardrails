// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Authenticated client dispatch for `grdr-daemon` (`decide` and `local` IPC endpoints)
//! enforcing caller lineage/privilege gating on mutations, signed grant lifecycle, and scoped receipts.

use std::sync::atomic::{AtomicBool, Ordering};

use grdr_os_clock::{Clock, SystemClock};
use grdr_store_local::daemon_codecs::{
    decode_grant_json, encode_history_entries_json, encode_receipt_list_json,
};
use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::{
    DaemonHealthSummary, DecideRequestFrame, DecideVerdictFrame, EndpointServiceKind, ErrorFrame,
    HandoverStage, HeartbeatFrame, LocalCommandKind, LocalRequestFrame, LocalResponseFrame,
    UpdaterCommandFrame, WireVerdict,
};
use grdr_wire::peer_auth::{AuthenticatedChannel, FrameStream};
use prost::Message;

use crate::dir_guard::{scrub_p8_text, session_recorder_key};
use crate::state::{AuthenticatedClientInfo, CallerPrincipal, DaemonState, now_wall};

const MAX_LOCAL_RECEIPTS: usize = 64;
const MAX_LOCAL_HISTORY: usize = 64;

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
                let epoch = state.inner.lock().map_or(1, |g| g.epoch);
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
                handle_decide_frame(&mut chan, stream_id, &req, state, &clock, &client.principal);
            }
            Some(WirePayload::LocalRequest(req)) if service == EndpointServiceKind::Local => {
                let resp = dispatch_local_command_with_approve(
                    &req,
                    state,
                    client.privileged_local,
                    client.verified_approve_exe,
                    &client.principal,
                );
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
                let _ = chan.send_frame(WireFrame::with_payload(
                    stream_id,
                    0,
                    WirePayload::Error(ErrorFrame {
                        code: "GRDR-DAEM-0004".to_string(),
                        message: "unsupported frame for endpoint service".to_string(),
                        retryable: false,
                    }),
                ));
                break;
            }
            None => break,
        }
    }
}

fn handle_decide_frame<S: FrameStream>(
    chan: &mut AuthenticatedChannel<S>,
    stream_id: u64,
    req: &DecideRequestFrame,
    state: &DaemonState,
    clock: &SystemClock,
    caller: &CallerPrincipal,
) {
    let epoch = state.inner.lock().map_or(1, |g| g.epoch);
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

    let verdict = match state.decide_request(req, Some(caller)) {
        Ok(v) => v,
        Err(err) => DecideVerdictFrame {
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
    dispatch_local_command_with_approve(req, state, privileged_caller, false, caller)
}

pub fn dispatch_local_command_with_approve(
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
    verified_approve_caller: bool,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    let kind = LocalCommandKind::try_from(req.kind).unwrap_or(LocalCommandKind::Unspecified);
    if !privileged_caller
        && !matches!(
            kind,
            LocalCommandKind::Ping | LocalCommandKind::Status | LocalCommandKind::QuerySpool
        )
        && !(verified_approve_caller
            && matches!(
                kind,
                LocalCommandKind::IssueGrant | LocalCommandKind::Reload
            ))
    {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "unprivileged local caller limited to status queries",
        );
    }
    match kind {
        LocalCommandKind::Ping => local_ok(req, "pong", Vec::new(), Some(state.health_summary())),
        LocalCommandKind::Status => handle_local_status(req, state, privileged_caller),
        LocalCommandKind::Evaluate => handle_local_evaluate(req, state, caller),
        LocalCommandKind::ListReceipts => handle_list_receipts(req, state, caller),
        LocalCommandKind::SetKillSwitch => handle_kill_switch(req, state),
        LocalCommandKind::IssueGrant => handle_issue_grant(req, state, verified_approve_caller),
        LocalCommandKind::RevokeGrant => handle_revoke_grant(req, state),
        LocalCommandKind::Reload => crate::rule_ops::handle_local_reload(
            req,
            state,
            privileged_caller,
            verified_approve_caller,
        ),
        LocalCommandKind::QueryHistory => handle_query_history(req, state),
        LocalCommandKind::QuerySpool => handle_query_spool(req, state),
        LocalCommandKind::Unspecified => {
            local_err(req, "GRDR-DAEM-0004", "unspecified local command kind")
        }
    }
}

fn handle_local_status(
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
) -> LocalResponseFrame {
    if privileged_caller
        && let Ok(mut guard) = state.updater_child.lock()
        && let Some(updater) = guard.child.as_mut()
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
                crate::state::UplinkState::LocalOnly => "local_only".to_string(),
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
            let grants = crate::rule_ops::collect_status_grants(&g, privileged_caller, now);
            let rules = crate::rule_ops::collect_status_rules(&g);
            serde_json::to_vec(&serde_json::json!({
                "device_id": g.device_id,
                "hostname": g.hostname,
                "install_profile": g.install_profile,
                "uplink": uplink,
                "kill_switch": g.kill_switch,
                "packs_count": g.packs.len(),
                "grants_count": g.grants.len(),
                "discovery": discovery,
                "epoch": g.epoch,
                "grants": grants,
                "rules": rules,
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
        Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err)),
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
            let owner_ok = guard
                .receipt_owners
                .iter()
                .any(|(rid, owner)| rid == &r.receipt_id && owner == caller);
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

fn handle_kill_switch(req: &LocalRequestFrame, state: &DaemonState) -> LocalResponseFrame {
    let normalized = req.argument.trim().to_ascii_lowercase();
    let active = normalized != "off" && normalized != "false" && normalized != "clear";
    match state.set_kill_switch(active, &req.argument) {
        Ok(()) => local_ok(
            req,
            if active {
                "kill-switch-active"
            } else {
                "kill-switch-cleared"
            },
            Vec::new(),
            Some(state.health_summary()),
        ),
        Err(err) => local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err)),
    }
}

fn handle_issue_grant(
    req: &LocalRequestFrame,
    state: &DaemonState,
    verified_approve_caller: bool,
) -> LocalResponseFrame {
    let Ok(grant) = decode_grant_json(&req.payload) else {
        return local_err(req, "GRDR-DAEM-0004", "invalid Grant JSON payload");
    };
    let id = grant.grant_id.clone();
    let is_unsigned = grant.key_id.is_none() && grant.signature.is_none();
    let res = if is_unsigned {
        if !verified_approve_caller {
            return local_err(
                req,
                "GRDR-DAEM-0004",
                "unsigned grant requires verified grdr-approve caller",
            );
        }
        state.issue_verified_approve_grant(grant)
    } else {
        state.issue_grant(grant)
    };
    match res {
        Ok(()) => local_ok(
            req,
            &format!("grant-issued:{id}"),
            Vec::new(),
            Some(state.health_summary()),
        ),
        Err(err) => {
            let code = if err.contains("GRDR-DAEM-0004") {
                "GRDR-DAEM-0004"
            } else {
                "GRDR-DAEM-0002"
            };
            local_err(req, code, &scrub_p8_text(&err))
        }
    }
}

fn handle_revoke_grant(req: &LocalRequestFrame, state: &DaemonState) -> LocalResponseFrame {
    match state.revoke_grant(&req.argument) {
        Ok(()) => local_ok(
            req,
            &format!("grant-revoked:{}", req.argument.trim()),
            Vec::new(),
            Some(state.health_summary()),
        ),
        Err(err) => local_err(req, "GRDR-DAEM-0004", &scrub_p8_text(&err)),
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
        assert_ne!(
            doc.get("hostname").and_then(|v| v.as_str()).unwrap_or(""),
            "localhost"
        );
        assert!(doc.get("discovery").is_some());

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
            grade: ApprovalGrade::G1,
            granted_at: now_wall(),
            expires_at: None,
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
        assert!(issue_resp.ok, "{issue_resp:?}");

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
        assert!(revoke_resp.ok, "{revoke_resp:?}");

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
        assert!(ks_resp.ok, "{ks_resp:?}");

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
    fn verified_grdr_approve_signs_unsigned_grant_while_non_approve_unsigned_fails_closed() {
        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-approve-seam-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state = DaemonState::initialize(
            dir.join("data"),
            dir.join("state"),
            InstallProfile::Protected,
        )
        .expect("DaemonState init");
        let principal = default_principal();
        let now = now_wall();

        let unsigned_grant = Grant {
            grant_id: "g-approve-1".into(),
            rule_id: "ess.exec-ssh-private-key".into(),
            session_id: "sess-approve-1".into(),
            device_id: String::new(),
            action_class: ActionClass::Exec,
            target_pattern: "cat ~/.ssh/id_ed25519.pub".into(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G2,
            granted_at: now,
            expires_at: None,
            remaining_uses: Some(1),
            note: "os-step-up:biometric-verified".into(),
            key_id: None,
            signature: None,
        };
        let payload = encode_grant_json(&unsigned_grant).expect("encode grant");

        // Any non-`grdr-approve` caller submitting an unsigned grant (even privileged_caller = true)
        // must be rejected fail-closed with GRDR-DAEM-0004.
        let non_approve_resp = dispatch_local_command_with_approve(
            &LocalRequestFrame {
                request_id: "non-approve-unsigned".into(),
                kind: LocalCommandKind::IssueGrant as i32,
                argument: String::new(),
                payload: payload.clone(),
                limit: 0,
            },
            &state,
            true,
            false,
            &principal,
        );
        assert!(!non_approve_resp.ok);
        assert_eq!(non_approve_resp.error_code, "GRDR-DAEM-0004");

        // Verified `grdr-approve` caller cannot invoke unrelated privileged commands like SetKillSwitch.
        let approve_ks = dispatch_local_command_with_approve(
            &LocalRequestFrame {
                request_id: "approve-ks".into(),
                kind: LocalCommandKind::SetKillSwitch as i32,
                argument: "hard_stop".into(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            false,
            true,
            &principal,
        );
        assert!(!approve_ks.ok);
        assert_eq!(approve_ks.error_code, "GRDR-DAEM-0004");

        // Verified `grdr-approve` caller with empty note or G0 is rejected fail-closed.
        let mut missing_note = unsigned_grant.clone();
        missing_note.note = "   ".into();
        let bad_note_resp = dispatch_local_command_with_approve(
            &LocalRequestFrame {
                request_id: "approve-no-note".into(),
                kind: LocalCommandKind::IssueGrant as i32,
                argument: String::new(),
                payload: encode_grant_json(&missing_note).expect("encode"),
                limit: 0,
            },
            &state,
            false,
            true,
            &principal,
        );
        assert!(!bad_note_resp.ok);
        assert_eq!(bad_note_resp.error_code, "GRDR-DAEM-0004");

        // Verified `grdr-approve` sibling (privileged_caller = false) succeeds without holding signing key;
        // daemon binds device_id and signs the grant itself using protected daemon-signing.key.
        let ok_resp = dispatch_local_command_with_approve(
            &LocalRequestFrame {
                request_id: "approve-ok".into(),
                kind: LocalCommandKind::IssueGrant as i32,
                argument: String::new(),
                payload,
                limit: 0,
            },
            &state,
            false,
            true,
            &principal,
        );
        assert!(ok_resp.ok, "{ok_resp:?}");
        {
            let guard = state.inner.lock().expect("lock");
            assert_eq!(guard.grants.len(), 1);
            let stored = guard.grants.first().expect("stored grant");
            assert_eq!(stored.device_id, guard.device_id);
            assert!(stored.signature.is_some());
            assert_eq!(stored.key_id.as_deref(), Some(guard.signing_key.key_id()));
        }

        // `is_verified_approve_caller` must fail closed for agent ancestry, missing exe, deleted exe, or other binary names.
        assert!(!crate::grant_ops::is_verified_approve_caller(
            None,
            grdr_wire::peer_auth::Profile::Protected,
            false
        ));
        let cur_exe = std::env::current_exe().expect("current exe");
        assert!(!crate::grant_ops::is_verified_approve_caller(
            Some(&cur_exe),
            grdr_wire::peer_auth::Profile::User,
            false
        ));
        assert!(!crate::grant_ops::is_verified_approve_caller(
            Some(std::path::Path::new("/usr/bin/grdr-approve (deleted)")),
            grdr_wire::peer_auth::Profile::User,
            false
        ));
        assert!(!crate::grant_ops::is_verified_approve_caller(
            Some(std::path::Path::new("/usr/bin/grdr-approve")),
            grdr_wire::peer_auth::Profile::Protected,
            true
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
