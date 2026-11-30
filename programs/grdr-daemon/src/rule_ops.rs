// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Rule mode updates (`<rule_id>=<mode>`), `join-team` step-up note validation,
//! and live `status` rule/grant projections for `grdr-daemon`.

use std::collections::VecDeque;

use grdr_model::eval::essentials_pack;
use grdr_model::{
    ActionClass, ApprovalGrade, Grant, GrantScope, Mode, PolicyPack, SigningKeypairExt as _,
};
use grdr_wire::frame::{WireFrame, WirePayload};
use grdr_wire::messages::{LocalRequestFrame, LocalResponseFrame, UplinkCommandFrame};
use jiff::Timestamp;
use serde::{Deserialize, Deserializer};

use crate::dir_guard::scrub_p8_text;
use crate::grant_ops::consume_grant;
use crate::local_dispatch::{local_err, local_ok};
use crate::state::FleetEnrollment;
use crate::state::{DaemonData, DaemonState};

const MAX_STEP_UP_NOTE_BYTES: usize = 8 * 1024;
const MAX_RULE_ID_LEN: usize = 128;

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct GrantStepUpNotePayload {
    #[serde(default)]
    pub(crate) summary: String,
    #[serde(default)]
    pub(crate) challenge_nonce: String,
    #[serde(default)]
    pub(crate) action_digest: String,
    #[serde(deserialize_with = "deserialize_step_up_grade")]
    pub(crate) grade: ApprovalGrade,
}

fn deserialize_step_up_grade<'de, D>(deserializer: D) -> Result<ApprovalGrade, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    match raw.trim().to_ascii_uppercase().as_str() {
        "G0" => Ok(ApprovalGrade::G0),
        "G1" => Ok(ApprovalGrade::G1),
        "G2" => Ok(ApprovalGrade::G2),
        "G3" => Ok(ApprovalGrade::G3),
        other => Err(serde::de::Error::custom(format!(
            "unsupported approval grade `{other}`"
        ))),
    }
}

pub(crate) fn parse_mode_wire_str(raw: &str) -> Option<Mode> {
    match raw {
        "off" => Some(Mode::Off),
        "watch" => Some(Mode::Watch),
        "ask" => Some(Mode::Ask),
        "block" => Some(Mode::Block),
        _ => None,
    }
}

pub(crate) fn parse_rule_mode_assignment(arg: &str) -> Result<(&str, Mode), String> {
    let Some((rule_id, mode_raw)) = arg.split_once('=') else {
        return Err("GRDR-DAEM-0004: invalid rule mode assignment".to_owned());
    };
    if rule_id.is_empty()
        || rule_id.len() > MAX_RULE_ID_LEN
        || rule_id
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("GRDR-DAEM-0004: invalid rule identifier in reload assignment".to_owned());
    }
    let Some(next_mode) = parse_mode_wire_str(mode_raw) else {
        return Err("GRDR-DAEM-0004: mode must be one of off, watch, ask, block".to_owned());
    };
    Ok((rule_id, next_mode))
}

pub(crate) fn validate_join_team_step_up_note(raw: &str) -> Result<GrantStepUpNotePayload, String> {
    if raw.len() > MAX_STEP_UP_NOTE_BYTES {
        return Err("GRDR-DAEM-0004: join-team step-up note exceeds size cap".to_owned());
    }
    let note: GrantStepUpNotePayload = serde_json::from_str(raw)
        .map_err(|err| format!("GRDR-DAEM-0004: invalid join-team step-up note JSON: {err}"))?;
    let Some(tail) = note.summary.strip_prefix("join-team ") else {
        return Err(
            "GRDR-DAEM-0004: join-team step-up note summary must begin with `join-team `"
                .to_owned(),
        );
    };
    if tail.trim().is_empty() {
        return Err(
            "GRDR-DAEM-0004: join-team step-up note summary target cannot be empty".to_owned(),
        );
    }
    if note.challenge_nonce.trim().is_empty() {
        return Err("GRDR-DAEM-0004: join-team step-up note missing challenge_nonce".to_owned());
    }
    if note.action_digest.trim().is_empty() {
        return Err("GRDR-DAEM-0004: join-team step-up note missing action_digest".to_owned());
    }
    if note.grade < ApprovalGrade::G1 {
        return Err(
            "GRDR-DAEM-0004: join-team confirmation requires step-up grade >= G1".to_owned(),
        );
    }
    Ok(note)
}

pub(crate) fn apply_rule_mode_mutation(
    guard: &mut DaemonData,
    rule_id: &str,
    next_mode: Mode,
    now: Timestamp,
) -> Result<(), String> {
    let essentials = essentials_pack();
    if !guard.packs.iter().any(|p| p.id == essentials.id) {
        guard.packs.insert(0, essentials);
    }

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
        if is_locked {
            return Err(format!(
                "GRDR-DAEM-0004: locked rule `{rule_id}` cannot be widened"
            ));
        }
        let matching_grant = find_active_config_change_grant(
            &guard.grants,
            &guard.revoked_grant_ids,
            &guard.device_id,
            rule_id,
            now,
        );
        match matching_grant {
            Some((grant_id, GrantScope::Once)) => {
                if !consume_grant(&mut guard.grants, &mut guard.revoked_grant_ids, &grant_id) {
                    return Err(
                        "GRDR-DAEM-0004: failed consuming ConfigChange Once grant".to_owned()
                    );
                }
            }
            Some(_) => {}
            None => {
                return Err(format!(
                    "GRDR-DAEM-0004: widening rule `{rule_id}` requires step-up grant"
                ));
            }
        }
    }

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
    Ok(())
}

fn find_active_config_change_grant(
    grants: &[Grant],
    revoked_ids: &VecDeque<String>,
    device_id: &str,
    rule_id: &str,
    now: Timestamp,
) -> Option<(String, GrantScope)> {
    for grant in grants {
        if revoked_ids.iter().any(|r| r == &grant.grant_id) {
            continue;
        }
        if grant.device_id != device_id || grant.action_class != ActionClass::ConfigChange {
            continue;
        }
        if grant.granted_at.as_second() > now.as_second().saturating_add(60) {
            continue;
        }
        if grant.expires_at.is_some_and(|exp| exp <= now) {
            continue;
        }
        if matches!(grant.scope, GrantScope::Once)
            && grant.remaining_uses.is_none_or(|rem| rem == 0)
        {
            continue;
        }
        if config_change_grant_matches_rule(grant, rule_id) {
            return Some((grant.grant_id.clone(), grant.scope));
        }
    }
    None
}

fn config_change_grant_matches_rule(grant: &Grant, rule_id: &str) -> bool {
    if grant.rule_id == rule_id {
        return true;
    }
    let pat = grant.target_pattern.trim();
    if pat.is_empty() || pat == "*" || pat == "**" {
        return false;
    }
    if grant.rule_id == "install" {
        return pat == rule_id
            || pat == format!("mode:{rule_id}")
            || (pat.len() > 1
                && pat.ends_with('*')
                && rule_id.starts_with(pat.trim_end_matches('*')));
    }
    pat == rule_id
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

pub(crate) fn handle_local_reload(
    req: &LocalRequestFrame,
    state: &DaemonState,
    privileged_caller: bool,
) -> LocalResponseFrame {
    let arg = req.argument.trim();
    if arg.starts_with('{') {
        if !privileged_caller {
            return local_err(
                req,
                "GRDR-DAEM-0004",
                "join-team confirmation requires a privileged caller",
            );
        }
        return match validate_join_team_step_up_note(arg) {
            Ok(_) => local_ok(
                req,
                "join-team-confirmed",
                Vec::new(),
                Some(state.health_summary()),
            ),
            Err(err) => local_err(req, "GRDR-DAEM-0004", &scrub_p8_text(&err)),
        };
    }
    if arg.contains('=') {
        if !privileged_caller {
            return local_err(
                req,
                "GRDR-DAEM-0004",
                "rule mode update requires a privileged caller",
            );
        }
        let (rule_id, next_mode) = match parse_rule_mode_assignment(arg) {
            Ok(parsed) => parsed,
            Err(err) => return local_err(req, "GRDR-DAEM-0004", &scrub_p8_text(&err)),
        };
        return match state.set_rule_mode(rule_id, next_mode) {
            Ok(()) => local_ok(
                req,
                "mode-updated",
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
        };
    }
    if !arg.is_empty() {
        return local_err(req, "GRDR-DAEM-0004", "unrecognized local reload argument");
    }
    if !privileged_caller {
        return local_err(
            req,
            "GRDR-DAEM-0004",
            "unprivileged caller cannot trigger fleet reload",
        );
    }
    if let Err(err) = state.recompile_floor(None) {
        return local_err(req, "GRDR-DAEM-0006", &scrub_p8_text(&err));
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
    let reply = {
        let Ok(mut guard) = state.uplink_child.lock() else {
            return local_err(req, "GRDR-DAEM-0002", "uplink slot lock poisoned");
        };
        guard.child.as_mut().map(|uplink| {
            uplink.send_uplink_command(UplinkCommandFrame {
                command_id: req.request_id.clone(),
                action: "check_in".to_string(),
                lane: "decision".to_string(),
                seq_hint: 0,
                payload,
            })
        })
    };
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
                crate::uplink::record_worker_refusal(state, &ev.degraded_reason);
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
                return local_err(req, "GRDR-DAEM-0002", &scrub_p8_text(&err));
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
        };

        // Narrow unlocked rule -> succeeds and persists across Status + DaemonState restart.
        let narrow = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "narrow-1".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: "essentials.secret-exfil-egress=block".to_owned(),
                payload: Vec::new(),
                limit: 0,
            },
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
            &LocalRequestFrame {
                request_id: "widen-locked".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: "essentials.agent-control-files=watch".to_owned(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(!locked_widen.ok);
        assert_eq!(locked_widen.error_code, "GRDR-DAEM-0004");

        // Unlocked widening without ConfigChange grant fails closed.
        let widen_no_grant = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "widen-no-grant".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: "essentials.secret-exfil-egress=watch".to_owned(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(!widen_no_grant.ok);
        assert_eq!(widen_no_grant.error_code, "GRDR-DAEM-0004");

        // Issue signed ConfigChange Once grant, verify Status grants visibility vs !privileged isolation.
        let (device_id, signing_key) = match state.inner.lock() {
            Ok(g) => (g.device_id.clone(), g.signing_key.clone()),
            Err(_) => return,
        };
        let now = Timestamp::now();
        let mut cfg_grant = Grant {
            grant_id: "gr-cfg-once-1".to_owned(),
            rule_id: "essentials.secret-exfil-egress".to_owned(),
            session_id: "cli".to_owned(),
            device_id,
            action_class: ActionClass::ConfigChange,
            target_pattern: "essentials.secret-exfil-egress".to_owned(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G2,
            granted_at: now,
            expires_at: None,
            remaining_uses: Some(1),
            note: "widen once".to_owned(),
            key_id: None,
            signature: None,
        };
        assert!(signing_key.sign_grant(&mut cfg_grant).is_ok());
        assert!(state.issue_grant(cfg_grant).is_ok());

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
            &LocalRequestFrame {
                request_id: "widen-ok".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: "essentials.secret-exfil-egress=watch".to_owned(),
                payload: Vec::new(),
                limit: 0,
            },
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
                .set_rule_mode("essentials.secret-exfil-egress", Mode::Block)
                .is_ok()
        );
        let widen_reused = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "widen-reused".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: "essentials.secret-exfil-egress=watch".to_owned(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(!widen_reused.ok);
        assert_eq!(widen_reused.error_code, "GRDR-DAEM-0004");

        // Malformed Reload arguments fail closed with GRDR-DAEM-0004.
        for bad_arg in [
            "malformed-no-equals",
            "bad id=block",
            "unknown.rule=block",
            "essentials.secret-exfil-egress=bogus",
        ] {
            let bad = dispatch_local_command(
                &LocalRequestFrame {
                    request_id: "bad-reload".to_owned(),
                    kind: LocalCommandKind::Reload as i32,
                    argument: bad_arg.to_owned(),
                    payload: Vec::new(),
                    limit: 0,
                },
                &state,
                true,
                &principal,
            );
            assert!(!bad.ok, "expected failure for `{bad_arg}`");
            assert_eq!(bad.error_code, "GRDR-DAEM-0004");
        }

        // join-team step-up note validation: G0 and unprivileged callers rejected; G1 from a privileged caller accepted.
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
        assert!(jt_ok.ok, "{jt_ok:?}");
        assert_eq!(jt_ok.message, "join-team-confirmed");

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
        state.inner.lock().expect("lock").fleet = fleet;
        let response = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "reload-fleet".to_owned(),
                kind: LocalCommandKind::Reload as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &CallerPrincipal {
                uid: Some(1000),
                windows_sid: None,
            },
        );
        let _ = std::fs::remove_dir_all(&dir);
        response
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
