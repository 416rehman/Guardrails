// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Rule mode updates (`SetRuleMode`), `join-team` step-up note validation,
//! and live `status` rule/grant projections for `grdr-daemon`.

use grdr_model::eval::essentials_pack;
use grdr_model::{
    ActionClass, ApprovalGrade, GrantScope, Mode, PolicyPack, SigningKeypairExt as _,
};
use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::{
    LocalRequestFrame, LocalResponseFrame, RuleModeAppliedFrame, SetRuleModeFrame,
    UplinkCommandFrame,
};
use jiff::Timestamp;
use prost::Message as _;

use crate::grant_ops::{consume_grant, minimum_grade, valid_grant_issuer};
use crate::local_dispatch::{local_err, local_err_for_message, local_ok};
use crate::p8_scrub::scrub_p8_text;
use crate::state::{CallerPrincipal, DaemonData, DaemonState, FleetEnrollment};

const MAX_RULE_ID_LEN: usize = 128;

pub(crate) fn parse_mode_wire_str(raw: &str) -> Option<Mode> {
    match raw {
        "off" => Some(Mode::Off),
        "watch" => Some(Mode::Watch),
        "ask" => Some(Mode::Ask),
        "block" => Some(Mode::Block),
        _ => None,
    }
}

pub(crate) fn mode_wire_str(mode: Mode) -> &'static str {
    match mode {
        Mode::Off => "off",
        Mode::Watch => "watch",
        Mode::Ask => "ask",
        Mode::Block => "block",
    }
}

fn validate_rule_mode_request(frame: &SetRuleModeFrame) -> Result<(&str, Mode), String> {
    let rule_id = frame.rule_id.as_str();
    if rule_id.is_empty()
        || rule_id.len() > MAX_RULE_ID_LEN
        || rule_id
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("GRDR-DAEM-0004: invalid rule identifier".to_owned());
    }
    let Some(next_mode) = parse_mode_wire_str(&frame.mode) else {
        return Err("GRDR-DAEM-0004: mode must be one of off, watch, ask, block".to_owned());
    };
    Ok((rule_id, next_mode))
}

pub(crate) fn apply_rule_mode_mutation(
    guard: &mut DaemonData,
    rule_id: &str,
    next_mode: Mode,
    now: Timestamp,
    caller: Option<&CallerPrincipal>,
) -> Result<u64, String> {
    if let Some(reason) = guard.lifecycle.recovery_reason_string() {
        return Err(reason);
    }
    let essentials = essentials_pack();
    if !guard.packs.iter().any(|p| p.id == essentials.id) {
        guard.packs.insert(0, essentials);
    }
    crate::policy_revisions::ensure_baseline_revision(guard, now);

    let mut located: Option<(usize, usize, Mode, bool)> = None;
    for (p_idx, pack) in guard.packs.iter().enumerate() {
        if let Some((r_idx, rule)) = pack.rules.iter().enumerate().find(|(_, r)| r.id == rule_id) {
            located = Some((p_idx, r_idx, rule.mode, rule.locked));
            break;
        }
    }
    let Some((pack_idx, rule_idx, current_mode, rule_locked)) = located else {
        return Err(format!("GRDR-DAEM-0004: unknown rule `{rule_id}`"));
    };

    let is_locked = rule_locked || guard.forced_deny_rule_ids.contains(rule_id);
    if next_mode < current_mode {
        if is_locked || guard.fleet == FleetEnrollment::Enrolled {
            return Err(format!(
                "GRDR-DAEM-0004: rule `{rule_id}` cannot be widened locally"
            ));
        }
        let matching_grant = find_active_config_change_grant(
            guard,
            &SetRuleModeFrame::approval_target(rule_id, mode_wire_str(next_mode)),
            rule_id,
            now,
            caller,
        );
        let Some(grant_id) = matching_grant else {
            return Err(format!(
                "GRDR-DAEM-0004: widening rule `{rule_id}` requires step-up grant"
            ));
        };
        if !consume_grant(&mut guard.grants, &mut guard.revoked_grant_ids, &grant_id) {
            return Err("GRDR-DAEM-0004: failed consuming ConfigChange Once grant".to_owned());
        }
        guard.local_grant_owners.remove(&grant_id);
    }

    let previous_packs = guard.packs.clone();
    let Some(pack) = guard.packs.get_mut(pack_idx) else {
        return Err("GRDR-DAEM-0004: rule pack disappeared".to_owned());
    };
    let Some(rule) = pack.rules.get_mut(rule_idx) else {
        return Err("GRDR-DAEM-0004: rule disappeared".to_owned());
    };
    rule.mode = next_mode;
    guard
        .signing_key
        .sign_pack(pack)
        .map_err(|err| format!("GRDR-DAEM-0002: failed signing updated policy pack: {err}"))?;
    crate::approval_mutations::invalidate_approvals_for_rule_changes(guard, &previous_packs, now);
    let rev = crate::policy_revisions::record_policy_revision(
        guard,
        grdr_store_local::policy_revisions::PolicyRevisionOrigin::SetMode {
            rule_id: rule_id.to_owned(),
            previous_mode: current_mode,
            new_mode: next_mode,
        },
        format!(
            "Set mode of `{rule_id}` from {} to {}",
            mode_wire_str(current_mode),
            mode_wire_str(next_mode)
        ),
        now,
    );
    Ok(rev)
}

pub(crate) fn find_active_config_change_grant(
    guard: &DaemonData,
    approved_target: &str,
    rule_id: &str,
    now: Timestamp,
    caller: Option<&CallerPrincipal>,
) -> Option<String> {
    let required_grade = minimum_grade(guard, rule_id)?.max(ApprovalGrade::G2);
    find_active_config_change_grant_for_grade(
        guard,
        approved_target,
        rule_id,
        required_grade,
        now,
        caller,
    )
}

pub(crate) fn find_active_config_change_grant_for_grade(
    guard: &DaemonData,
    approved_target: &str,
    rule_id: &str,
    required_grade: ApprovalGrade,
    now: Timestamp,
    caller: Option<&CallerPrincipal>,
) -> Option<String> {
    for grant in &guard.grants {
        if guard.revoked_grant_ids.iter().any(|r| r == &grant.grant_id) {
            continue;
        }
        if grant.device_id != guard.device_id || grant.action_class != ActionClass::ConfigChange {
            continue;
        }
        if grant.scope != GrantScope::Once || !grant.is_active(now) {
            continue;
        }
        if grant.rule_id == rule_id
            && grant.target_pattern.trim() == approved_target
            && grant.grade >= required_grade
            && guard
                .local_grant_owners
                .get(&grant.grant_id)
                .is_none_or(|owner| caller.is_some_and(|caller| caller.may_use_grants_of(owner)))
            && valid_grant_issuer(guard, grant)
        {
            return Some(grant.grant_id.clone());
        }
    }
    None
}

pub(crate) fn merge_narrowed_essentials_into_floor(
    packs: &[PolicyPack],
    essentials: &mut PolicyPack,
) {
    if let Some(daemon_ess) = packs.iter().find(|p| p.id == essentials.id) {
        for ess_rule in &mut essentials.rules {
            if let Some(updated) = daemon_ess.rules.iter().find(|r| r.id == ess_rule.id)
                && updated.mode > ess_rule.mode
            {
                ess_rule.mode = updated.mode;
            }
        }
    }
}

/// Applies a rule mode change for a privileged caller and replies with the mode the rule holds
/// afterwards. Narrowing applies at once; widening needs a live ConfigChange grant, which only a
/// verified approval (its time lock and grade) can issue, and a locked rule never widens.
pub(crate) fn handle_set_rule_mode(
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    if !privileged_caller {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "rule mode update requires a privileged caller",
        );
    }
    let Ok(frame) = SetRuleModeFrame::decode(req.payload.as_slice()) else {
        return local_err(req, "GRDR-DAEM-0004", "invalid SetRuleModeFrame payload");
    };
    let (rule_id, next_mode) = match validate_rule_mode_request(&frame) {
        Ok(parsed) => parsed,
        Err(err) => return local_err(req, "GRDR-DAEM-0004", &scrub_p8_text(&err)),
    };
    let revision = match state.set_rule_mode(rule_id, next_mode, Some(caller)) {
        Ok(rev) => rev,
        Err(err) => return local_err_for_message(req, "GRDR-DAEM-0002", &err),
    };
    match state.rule_mode(rule_id) {
        Some(effective) if effective == next_mode => local_ok(
            req,
            "mode-updated",
            RuleModeAppliedFrame {
                rule_id: rule_id.to_owned(),
                effective_mode: mode_wire_str(effective).to_owned(),
                revision,
            }
            .encode_to_vec(),
            Some(state.health_summary()),
        ),
        _ => local_err(
            req,
            "GRDR-DAEM-0002",
            "the rule mode was not applied by the daemon",
        ),
    }
}

pub(crate) fn handle_local_reload(
    req: &LocalRequestFrame,
    state: &DaemonState,
    caller: &CallerPrincipal,
    privileged_caller: bool,
) -> LocalResponseFrame {
    let approval = crate::receipt_audit::now_wall_checked().and_then(|now| {
        let mut data = state
            .inner
            .lock()
            .map_err(|_| "GRDR-DAEM-0002: state lock poisoned".to_owned())?;
        crate::approval_ops::accept_reload_proof(
            &mut data,
            &req.argument,
            caller,
            now,
            privileged_caller,
        )
    });
    match approval {
        Ok(grdr_wire::approval::StatementPurpose::JoinTeam) => {
            return local_ok(
                req,
                "join-team-confirmed",
                Vec::new(),
                Some(state.health_summary()),
            );
        }
        Ok(grdr_wire::approval::StatementPurpose::Reload) => {}
        Ok(_) => return local_err(req, "GRDR-DAEM-0004", crate::approval_ops::INVALID_APPROVAL),
        Err(err) => return local_err(req, "GRDR-DAEM-0004", &scrub_p8_text(&err)),
    }
    if let Err(err) = state.recompile_floor(None) {
        return local_err_for_message(req, "GRDR-DAEM-0006", &err);
    }
    if state
        .inner
        .lock()
        .is_ok_and(|guard| guard.fleet == FleetEnrollment::Unenrolled)
    {
        return local_ok(
            req,
            "floor-reloaded",
            Vec::new(),
            Some(state.health_summary()),
        );
    }
    let payload = match crate::uplink::build_checkin_payload(state) {
        Ok(bytes) => bytes,
        Err(err) => return local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err)),
    };
    let link = crate::uplink_transport::UplinkSession::from_slot(&state.uplink_child)
        .map(|session| session.ready_link(state));
    let reply = link.map(|link| {
        link.and_then(|link| {
            link.send_uplink_command(UplinkCommandFrame {
                command_id: req.request_id.clone(),
                action: "check_in".to_string(),
                lane: "decision".to_string(),
                seq_hint: 0,
                payload,
            })
        })
    });
    let Some(reply_res) = reply else {
        return local_err(
            req,
            "GRDR-DAEM-0002",
            "enrolled device has no running uplink worker for the fleet check-in",
        );
    };
    match reply_res {
        Ok(WireFrame {
            payload: Some(WirePayload::UplinkEvent(ev)),
            ..
        }) => {
            if !ev.degraded_reason.is_empty() && ev.checkin_blob.is_empty() {
                crate::uplink::record_worker_refusal(state, &ev.error_code);
                return local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&ev.degraded_reason));
            }
            if !ev.checkin_blob.is_empty()
                && ev.ack_lane != "local-checkin-validated"
                && let Err(err) = crate::uplink::apply_checkin_reply(
                    state,
                    &ev.ack_lane,
                    &ev.checkin_blob,
                    &ev.checkin_signature_b64,
                    &ev.checkin_response_cert_b64,
                )
            {
                return local_err_for_message(req, "GRDR-DAEM-0002", &err);
            }
        }
        Ok(_) => {
            return local_err(req, "GRDR-DAEM-0002", "unexpected reply from uplink worker");
        }
        Err(err) => {
            return local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err.to_string()));
        }
    }
    local_ok(
        req,
        "floor-reloaded",
        Vec::new(),
        Some(state.health_summary()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_dispatch::dispatch_local_command;
    use crate::state::{CallerPrincipal, DaemonState, FleetEnrollment};
    use grdr_model::{ActionClass, ApprovalGrade, Grant, GrantScope, InstallProfile};
    use grdr_wire::messages::{LocalCommandKind, LocalRequestFrame};

    fn set_mode_request(id: String, rule_id: &str, mode: &str) -> LocalRequestFrame {
        LocalRequestFrame {
            request_id: id,
            kind: LocalCommandKind::SetRuleMode as i32,
            argument: String::new(),
            payload: SetRuleModeFrame {
                rule_id: rule_id.to_owned(),
                mode: mode.to_owned(),
            }
            .encode_to_vec(),
            limit: 0,
        }
    }

    #[test]
    fn reload_mode_updates_step_up_widening_join_team_and_status_grants_isolation() {
        let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-rule-ops-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let data_dir = dir.join("data");
        let state_dir = dir.join("state");
        let init =
            DaemonState::initialize(data_dir.clone(), state_dir.clone(), InstallProfile::User);
        assert!(init.is_ok(), "init failed: {:?}", init.as_ref().err());
        let Ok(state) = init else {
            return;
        };
        let principal = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };

        // Narrow unlocked rule -> succeeds and persists across Status + DaemonState restart.
        let narrow = dispatch_local_command(
            &set_mode_request(
                "narrow-1".to_owned(),
                "essentials.secret-exfil-egress",
                "block",
            ),
            &state,
            true,
            &principal,
        );
        assert!(narrow.ok, "{narrow:?}");
        assert_eq!(narrow.message, "mode-updated");

        let status_priv = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "st-priv-1".to_owned(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(status_priv.ok);
        let st_json: serde_json::Value =
            serde_json::from_slice(&status_priv.payload).unwrap_or(serde_json::Value::Null);
        let rules = st_json.get("rules").and_then(serde_json::Value::as_array);
        assert!(rules.is_some());
        if let Some(arr) = rules {
            let hit = arr.iter().find(|r| {
                r.get("id").and_then(serde_json::Value::as_str)
                    == Some("essentials.secret-exfil-egress")
            });
            assert!(
                hit.is_some_and(|r| {
                    r.get("mode").and_then(serde_json::Value::as_str) == Some("block")
                        && r.get("floor_mode").and_then(serde_json::Value::as_str) == Some("watch")
                        && r.get("locked").and_then(serde_json::Value::as_bool) == Some(false)
                }),
                "unexpected status rule projection: {hit:?}"
            );
        }

        // Restart persistence: fresh DaemonState loaded from data_dir/state_dir retains narrowed mode.
        let restarted =
            DaemonState::initialize(data_dir.clone(), state_dir.clone(), InstallProfile::User);
        assert!(restarted.is_ok(), "{:?}", restarted.as_ref().err());
        if let Ok(re_state) = restarted {
            let st2 = dispatch_local_command(
                &LocalRequestFrame {
                    request_id: "st-re".to_owned(),
                    kind: LocalCommandKind::Status as i32,
                    argument: String::new(),
                    payload: Vec::new(),
                    limit: 0,
                },
                &re_state,
                true,
                &principal,
            );
            let re_json: serde_json::Value =
                serde_json::from_slice(&st2.payload).unwrap_or(serde_json::Value::Null);
            let re_hit = re_json
                .get("rules")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| {
                    arr.iter().find(|r| {
                        r.get("id").and_then(serde_json::Value::as_str)
                            == Some("essentials.secret-exfil-egress")
                    })
                });
            assert!(
                re_hit.is_some_and(
                    |r| r.get("mode").and_then(serde_json::Value::as_str) == Some("block")
                ),
                "narrowed rule mode must persist across daemon restart: {re_hit:?}"
            );
        }

        // Locked rule widening must fail closed with GRDR-DAEM-0004 even for a privileged caller.
        let locked_widen = dispatch_local_command(
            &set_mode_request(
                "widen-locked".to_owned(),
                "essentials.agent-control-files",
                "watch",
            ),
            &state,
            true,
            &principal,
        );
        assert!(!locked_widen.ok);
        assert_eq!(locked_widen.error_code, "GRDR-DAEM-0004");

        // Unlocked widening without ConfigChange grant fails closed.
        let widen_no_grant = dispatch_local_command(
            &set_mode_request(
                "widen-no-grant".to_owned(),
                "essentials.secret-exfil-egress",
                "watch",
            ),
            &state,
            true,
            &principal,
        );
        assert!(!widen_no_grant.ok);
        assert_eq!(widen_no_grant.error_code, "GRDR-DAEM-0004");

        // Issue signed ConfigChange Once grant, verify Status grants visibility vs !privileged isolation.
        let (device_id, signing_key) = match state.inner.lock() {
            Ok(mut g) => {
                let key = grdr_crypto::SigningKeypair::generate().expect("approver key");
                g.trusted_keys
                    .push(key.public_info_for(&[grdr_model::KeyPurpose::Grant]));
                (g.device_id.clone(), key)
            }
            Err(_) => return,
        };
        let now = Timestamp::now();
        let mut cfg_grant = Grant {
            grant_id: "gr-cfg-once-1".to_owned(),
            rule_id: "essentials.secret-exfil-egress".to_owned(),
            session_id: "cli".to_owned(),
            device_id,
            action_class: ActionClass::ConfigChange,
            target_pattern: SetRuleModeFrame::approval_target(
                "essentials.secret-exfil-egress",
                "watch",
            ),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G2,
            granted_at: now,
            expires_at: now.checked_add(jiff::SignedDuration::from_secs(300)).ok(),
            remaining_uses: Some(1),
            note: "widen once".to_owned(),
            key_id: None,
            signature: None,
        };
        assert!(signing_key.sign_grant(&mut cfg_grant).is_ok());
        assert!(state.issue_grant(cfg_grant, None).is_ok());

        // Privileged status exposes grant details; non-privileged status returns `grants: []`.
        let st_unpriv = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "st-unpriv".to_owned(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            false,
            &principal,
        );
        let unpriv_json: serde_json::Value =
            serde_json::from_slice(&st_unpriv.payload).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            unpriv_json
                .get("grants")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(0),
            "unprivileged Status must emit empty grants: {unpriv_json:?}"
        );
        let st_with_grant = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "st-priv-grant".to_owned(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        let priv_json: serde_json::Value =
            serde_json::from_slice(&st_with_grant.payload).unwrap_or(serde_json::Value::Null);
        let priv_grants = priv_json
            .get("grants")
            .and_then(serde_json::Value::as_array);
        assert_eq!(priv_grants.map(Vec::len), Some(1));
        let first_grant = priv_grants.and_then(|g| g.first());
        assert_eq!(
            first_grant
                .and_then(|g| g.get("action_class"))
                .and_then(serde_json::Value::as_str),
            Some("config.change")
        );
        assert_eq!(
            first_grant
                .and_then(|g| g.get("remaining_uses"))
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );

        // Widening consumes ConfigChange Once grant cleanly; subsequent widening fails closed.
        let widen_ok = dispatch_local_command(
            &set_mode_request(
                "widen-ok".to_owned(),
                "essentials.secret-exfil-egress",
                "watch",
            ),
            &state,
            true,
            &principal,
        );
        assert!(widen_ok.ok, "{widen_ok:?}");
        let st_after_consume = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "st-after".to_owned(),
                kind: LocalCommandKind::Status as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        let after_json: serde_json::Value =
            serde_json::from_slice(&st_after_consume.payload).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            after_json
                .get("grants")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(0)
        );

        assert!(
            state
                .set_rule_mode("essentials.secret-exfil-egress", Mode::Block, None)
                .is_ok()
        );
        let widen_reused = dispatch_local_command(
            &set_mode_request(
                "widen-reused".to_owned(),
                "essentials.secret-exfil-egress",
                "watch",
            ),
            &state,
            true,
            &principal,
        );
        assert!(!widen_reused.ok);
        assert_eq!(widen_reused.error_code, "GRDR-DAEM-0004");

        // Malformed rule mode requests fail closed with GRDR-DAEM-0004.
        for (bad_rule, bad_mode) in [
            ("bad id", "block"),
            ("unknown.rule", "block"),
            ("essentials.secret-exfil-egress", "bogus"),
            ("", "block"),
        ] {
            let bad = dispatch_local_command(
                &set_mode_request("bad-mode".to_owned(), bad_rule, bad_mode),
                &state,
                true,
                &principal,
            );
            assert!(!bad.ok, "expected failure for `{bad_rule}={bad_mode}`");
            assert_eq!(bad.error_code, "GRDR-DAEM-0004");
        }

        let jt_g0 = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "jt-g0".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: r#"{"summary":"join-team org-acme","challenge_nonce":"n1","action_digest":"d1","grade":"G0"}"#.to_owned(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(!jt_g0.ok);
        assert_eq!(jt_g0.error_code, "GRDR-DAEM-0004");

        let jt_unauth = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "jt-unauth".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: r#"{"summary":"join-team org-acme","challenge_nonce":"n1","action_digest":"d1","grade":"G1"}"#.to_owned(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            false,
            &principal,
        );
        assert!(!jt_unauth.ok);
        assert_eq!(jt_unauth.error_code, "GRDR-DAEM-0004");

        let jt_ok = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "jt-ok".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: r#"{"summary":"join-team org-acme","challenge_nonce":"n1","action_digest":"d1","grade":"G1"}"#.to_owned(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(!jt_ok.ok, "{jt_ok:?}");
        assert_eq!(jt_ok.error_code, "GRDR-DAEM-0004");

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn reload_with_fleet(fleet: FleetEnrollment) -> grdr_wire::messages::LocalResponseFrame {
        let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-reload-fleet-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state =
            DaemonState::initialize(dir.join("data"), dir.join("state"), InstallProfile::User)
                .expect("DaemonState init");
        let caller = crate::dir_guard::default_principal();
        let note = {
            use crate::approval_ops::tests::{command_statement, install_approver, signed_note};
            use grdr_wire::approval::{RELOAD_TARGET, StatementPurpose};

            let now = Timestamp::now();
            let mut data = state.inner.lock().expect("lock");
            data.fleet = fleet;
            let approver = install_approver(&mut data, ApprovalGrade::G1);
            let statement = command_statement(
                &data,
                StatementPurpose::Reload,
                "",
                RELOAD_TARGET,
                ApprovalGrade::G0,
                now,
            );
            signed_note(&mut data, &statement, &approver, &caller, now)
        };
        let response = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "reload-fleet".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: serde_json::to_string(&note).expect("reload note"),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &caller,
        );
        let _ = std::fs::remove_dir_all(&dir);
        response
    }

    fn fresh_state(tag: &str) -> Result<DaemonState, String> {
        let dir = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-set-mode-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        DaemonState::initialize(dir.join("data"), dir.join("state"), InstallProfile::User)
    }

    fn user_principal() -> CallerPrincipal {
        CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        }
    }

    #[test]
    fn a_tightened_rule_is_applied_and_the_reply_names_the_mode_the_daemon_holds() {
        let init = fresh_state("tighten");
        assert!(init.is_ok(), "init failed: {:?}", init.as_ref().err());
        let Ok(state) = init else {
            return;
        };
        let reply = dispatch_local_command(
            &set_mode_request("t-1".to_owned(), "essentials.secret-exfil-egress", "block"),
            &state,
            true,
            &user_principal(),
        );
        assert!(reply.ok, "{reply:?}");
        let applied = RuleModeAppliedFrame::decode(reply.payload.as_slice());
        assert_eq!(
            applied.map(|a| (a.rule_id, a.effective_mode)).ok(),
            Some((
                "essentials.secret-exfil-egress".to_owned(),
                "block".to_owned()
            ))
        );
        assert_eq!(
            state.rule_mode("essentials.secret-exfil-egress"),
            Some(Mode::Block)
        );
    }

    #[test]
    fn a_widening_without_a_step_up_grant_is_refused_and_the_mode_stays() {
        let init = fresh_state("widen");
        assert!(init.is_ok(), "init failed: {:?}", init.as_ref().err());
        let Ok(state) = init else {
            return;
        };
        let rule = "essentials.secret-exfil-egress";
        let before = state.rule_mode(rule);
        let reply = dispatch_local_command(
            &set_mode_request("w-1".to_owned(), rule, "off"),
            &state,
            true,
            &user_principal(),
        );
        assert!(!reply.ok);
        assert_eq!(reply.error_code, "GRDR-DAEM-0004");
        assert!(reply.payload.is_empty());
        assert_eq!(state.rule_mode(rule), before);
    }

    #[test]
    fn an_approval_for_one_mode_is_not_spent_on_a_wider_one() {
        let init = fresh_state("bound");
        assert!(init.is_ok(), "init failed: {:?}", init.as_ref().err());
        let Ok(state) = init else {
            return;
        };
        let rule = "essentials.secret-exfil-egress";
        assert!(state.set_rule_mode(rule, Mode::Block, None).is_ok());
        let (device_id, signing_key) = match state.inner.lock() {
            Ok(mut g) => {
                let key = grdr_crypto::SigningKeypair::generate().expect("approver key");
                g.trusted_keys
                    .push(key.public_info_for(&[grdr_model::KeyPurpose::Grant]));
                (g.device_id.clone(), key)
            }
            Err(_) => return,
        };
        let now = Timestamp::now();
        let mut ask_grant = Grant {
            grant_id: "gr-ask-only".to_owned(),
            rule_id: rule.to_owned(),
            session_id: "cli".to_owned(),
            device_id,
            action_class: ActionClass::ConfigChange,
            target_pattern: SetRuleModeFrame::approval_target(rule, "ask"),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G2,
            granted_at: now,
            expires_at: now.checked_add(jiff::SignedDuration::from_secs(300)).ok(),
            remaining_uses: Some(1),
            note: "approved Block to Ask".to_owned(),
            key_id: None,
            signature: None,
        };
        assert!(signing_key.sign_grant(&mut ask_grant).is_ok());
        assert!(state.issue_grant(ask_grant, None).is_ok());

        let wider = dispatch_local_command(
            &set_mode_request("wider".to_owned(), rule, "off"),
            &state,
            true,
            &user_principal(),
        );
        assert!(!wider.ok);
        assert_eq!(wider.error_code, "GRDR-DAEM-0004");
        assert_eq!(state.rule_mode(rule), Some(Mode::Block));

        let approved = dispatch_local_command(
            &set_mode_request("approved".to_owned(), rule, "ask"),
            &state,
            true,
            &user_principal(),
        );
        assert!(approved.ok, "{approved:?}");
        assert_eq!(state.rule_mode(rule), Some(Mode::Ask));
    }

    #[test]
    fn a_session_grant_never_approves_a_mode_change() {
        let init = fresh_state("session-scope");
        assert!(init.is_ok(), "init failed: {:?}", init.as_ref().err());
        let Ok(state) = init else {
            return;
        };
        let rule = "essentials.secret-exfil-egress";
        assert!(state.set_rule_mode(rule, Mode::Block, None).is_ok());
        let (device_id, signing_key) = match state.inner.lock() {
            Ok(mut g) => {
                let key = grdr_crypto::SigningKeypair::generate().expect("approver key");
                g.trusted_keys
                    .push(key.public_info_for(&[grdr_model::KeyPurpose::Grant]));
                (g.device_id.clone(), key)
            }
            Err(_) => return,
        };
        let now = Timestamp::now();
        let mut grant = Grant {
            grant_id: "gr-session".to_owned(),
            rule_id: rule.to_owned(),
            session_id: "cli".to_owned(),
            device_id,
            action_class: ActionClass::ConfigChange,
            target_pattern: SetRuleModeFrame::approval_target(rule, "ask"),
            scope: GrantScope::Session,
            grade: ApprovalGrade::G2,
            granted_at: now,
            expires_at: now.checked_add(jiff::SignedDuration::from_secs(300)).ok(),
            remaining_uses: None,
            note: String::new(),
            key_id: None,
            signature: None,
        };
        assert!(signing_key.sign_grant(&mut grant).is_ok());
        assert!(state.issue_grant(grant, None).is_ok());
        let reply = dispatch_local_command(
            &set_mode_request("session".to_owned(), rule, "ask"),
            &state,
            true,
            &user_principal(),
        );
        assert!(!reply.ok);
        assert_eq!(reply.error_code, "GRDR-DAEM-0004");
        assert_eq!(state.rule_mode(rule), Some(Mode::Block));
    }

    #[test]
    fn a_one_use_grant_without_an_expiry_inside_the_limit_is_refused() {
        let init = fresh_state("ttl");
        assert!(init.is_ok(), "init failed: {:?}", init.as_ref().err());
        let Ok(state) = init else {
            return;
        };
        let (device_id, signing_key) = match state.inner.lock() {
            Ok(mut g) => {
                let key = grdr_crypto::SigningKeypair::generate().expect("approver key");
                g.trusted_keys
                    .push(key.public_info_for(&[grdr_model::KeyPurpose::Grant]));
                (g.device_id.clone(), key)
            }
            Err(_) => return,
        };
        let now = Timestamp::now();
        let build = |id: &str, expires_at: Option<Timestamp>| Grant {
            grant_id: id.to_owned(),
            rule_id: "r".to_owned(),
            session_id: "cli".to_owned(),
            device_id: device_id.clone(),
            action_class: ActionClass::ConfigChange,
            target_pattern: "mode:r:ask".to_owned(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G2,
            granted_at: now,
            expires_at,
            remaining_uses: Some(1),
            note: String::new(),
            key_id: None,
            signature: None,
        };
        let day = now
            .checked_add(jiff::SignedDuration::from_secs(86_400))
            .ok();
        for (id, expiry) in [("no-expiry", None), ("too-long", day)] {
            let mut grant = build(id, expiry);
            assert!(signing_key.sign_grant(&mut grant).is_ok());
            assert!(
                state.issue_grant(grant, None).is_err(),
                "{id} must be refused"
            );
        }
    }

    #[test]
    fn a_locked_rule_never_widens_even_for_a_privileged_caller() {
        let init = fresh_state("locked");
        assert!(init.is_ok(), "init failed: {:?}", init.as_ref().err());
        let Ok(state) = init else {
            return;
        };
        let rule = "essentials.agent-control-files";
        let before = state.rule_mode(rule);
        let reply = dispatch_local_command(
            &set_mode_request("l-1".to_owned(), rule, "off"),
            &state,
            true,
            &user_principal(),
        );
        assert!(!reply.ok);
        assert_eq!(state.rule_mode(rule), before);
    }

    #[test]
    fn a_change_from_an_unprivileged_caller_is_refused_and_applies_nothing() {
        let init = fresh_state("agent");
        assert!(init.is_ok(), "init failed: {:?}", init.as_ref().err());
        let Ok(state) = init else {
            return;
        };
        let rule = "essentials.secret-exfil-egress";
        let before = state.rule_mode(rule);
        let reply = dispatch_local_command(
            &set_mode_request("a-1".to_owned(), rule, "block"),
            &state,
            false,
            &user_principal(),
        );
        assert!(!reply.ok);
        assert_eq!(reply.error_code, "GRDR-DAEM-0004");
        assert!(reply.payload.is_empty());
        assert_eq!(state.rule_mode(rule), before);
    }

    #[test]
    fn reload_of_an_unenrolled_device_reloads_the_floor_without_fleet_contact() {
        let response = reload_with_fleet(FleetEnrollment::Unenrolled);
        assert!(response.ok, "{response:?}");
        assert_eq!(response.message, "floor-reloaded");
    }

    #[test]
    fn reload_of_an_enrolled_device_never_reports_success_without_the_fleet_check_in() {
        let response = reload_with_fleet(FleetEnrollment::Enrolled);
        assert!(!response.ok, "{response:?}");
        assert_eq!(response.error_code, "GRDR-DAEM-0002");
    }
}
