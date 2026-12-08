// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Cryptographic grant verification, anti-replay tracking, single-use consumption, and local
//! kill-switch invariants for `grdr-daemon`.

use std::collections::VecDeque;
use std::sync::LazyLock;

use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ControlPoint, Grant, GrantScope, InstallProfile,
    KeyPurpose, KillScope, KillSwitchState, Mode, SignatureStatus, keys_for, verify_grant,
};
use grdr_wire::messages::{DecideRequestFrame, WireActionClass, WireControlPoint};
use jiff::Timestamp;

use crate::approval_ops::{
    accept_grant_proof, approval_action_digest, device_max_grade, grant_action_digest,
    verify_enrolled_grant,
};
use crate::state::{CallerPrincipal, DaemonData, FleetEnrollment};
use crate::types::DecisionOrigin;

pub(crate) const MAX_ACTIVE_GRANTS: usize = 256;
const MAX_REVOKED_GRANT_HISTORY: usize = 2_048;
const GRANT_CLOCK_SKEW_SECONDS: i64 = 60;
static ESSENTIALS: LazyLock<grdr_model::PolicyPack> =
    LazyLock::new(grdr_model::eval::essentials_pack);

pub(crate) fn fresh_grant_time(granted_at: Timestamp, now: Timestamp) -> bool {
    grant_time_within_window(granted_at, now, GRANT_CLOCK_SKEW_SECONDS)
}

fn grant_time_within_window(granted_at: Timestamp, now: Timestamp, max_past_seconds: i64) -> bool {
    let granted = granted_at.as_second();
    let current = now.as_second();
    granted <= current.saturating_add(GRANT_CLOCK_SKEW_SECONDS)
        && current.saturating_sub(granted) <= max_past_seconds
}

fn validate_grant_scope(grant: &Grant) -> Result<(), String> {
    let gid = grant.grant_id.as_str();
    if gid.is_empty()
        || gid.len() > 128
        || gid
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("GRDR-DAEM-0004: invalid grant_id".to_string());
    }
    if grant.rule_id.trim().is_empty() {
        return Err("GRDR-DAEM-0004: grant rule_id must not be empty".to_string());
    }
    let target = grant.target_pattern.trim();
    if target.is_empty() || target == "*" || target == "**" {
        return Err(
            "GRDR-DAEM-0004: grant target_pattern cannot be empty or universal wildcard"
                .to_string(),
        );
    }
    match grant.scope {
        GrantScope::Once => {
            if grant.remaining_uses != Some(1) {
                return Err(
                    "GRDR-DAEM-0004: Once grant requires remaining_uses == Some(1)".to_string(),
                );
            }
            let ttl = grdr_wire::limits::embedded_limits()
                .map_err(|e| format!("GRDR-DAEM-0002: limits unavailable: {e}"))?
                .once_grant_ttl_s;
            let latest = grant
                .granted_at
                .as_second()
                .saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX));
            match grant.expires_at {
                Some(exp) if exp.as_second() <= latest => {}
                _ => {
                    return Err(
                        "GRDR-DAEM-0004: Once grant requires an expiry within the configured limit"
                            .to_string(),
                    );
                }
            }
        }
        GrantScope::OneHour => {
            let Some(exp) = grant.expires_at else {
                return Err("GRDR-DAEM-0004: OneHour grant requires expires_at".to_string());
            };
            if exp.as_second() > grant.granted_at.as_second().saturating_add(3_600) {
                return Err("GRDR-DAEM-0004: OneHour grant expiry out of bounds".to_string());
            }
        }
        GrantScope::Session => {
            if grant.session_id.trim().is_empty() {
                return Err("GRDR-DAEM-0004: Session grant requires session_id".to_string());
            }
        }
    }
    if grant.scope != GrantScope::Once && grant.remaining_uses.is_some() {
        return Err("GRDR-DAEM-0004: only Once grants may carry a use count".to_owned());
    }
    if grant.expires_at.is_some_and(|exp| exp <= grant.granted_at) {
        return Err("GRDR-DAEM-0004: invalid grant lifetime".to_owned());
    }
    Ok(())
}

pub(crate) fn validate_and_insert_grant(
    guard: &mut DaemonData,
    mut grant: Grant,
    now: Timestamp,
    caller: Option<&CallerPrincipal>,
) -> Result<(), String> {
    if grant.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX) {
        return Err("GRDR-DAEM-0004: queued grants must be issued by the daemon".to_owned());
    }
    let max_past_seconds = if grant.signature.is_none() && grant.key_id.is_none() {
        let step_up_timeout_s = grdr_wire::limits::embedded_limits()
            .map_err(|_| "GRDR-DAEM-0004: limits unavailable".to_owned())?
            .step_up_timeout_s;
        GRANT_CLOCK_SKEW_SECONDS
            .saturating_add(i64::try_from(step_up_timeout_s).unwrap_or(i64::MAX))
    } else {
        GRANT_CLOCK_SKEW_SECONDS
    };
    validate_grant_insertion(guard, &grant, now, max_past_seconds)?;

    if grant.signature.is_none() && grant.key_id.is_none() {
        let caller =
            caller.ok_or_else(|| "GRDR-DAEM-0004: approval requires a caller".to_owned())?;
        if !local_grant_allowed(guard, &grant) {
            return Err("GRDR-DAEM-0004: local approver cannot issue this grant".to_owned());
        }
        accept_grant_proof(guard, &grant, caller, now)?;
        guard.grant_signer.sign(&mut grant)?;
        guard
            .local_grant_owners
            .insert(grant.grant_id.clone(), caller.clone());
    } else if !valid_server_grant(guard, &grant) {
        return Err("GRDR-DAEM-0004: grant requires a verified server signature".to_owned());
    }
    guard.grants.push(grant);
    Ok(())
}

pub(crate) fn insert_queued_grant(
    guard: &mut DaemonData,
    mut grant: Grant,
    now: Timestamp,
) -> Result<(), String> {
    validate_grant_insertion(guard, &grant, now, GRANT_CLOCK_SKEW_SECONDS)?;
    if !local_grant_allowed(guard, &grant) {
        return Err("GRDR-DAEM-0004: the current policy does not admit this approval".to_owned());
    }
    guard.grant_signer.sign(&mut grant)?;
    guard.grants.push(grant);
    Ok(())
}

fn validate_grant_insertion(
    guard: &mut DaemonData,
    grant: &Grant,
    now: Timestamp,
    max_past_seconds: i64,
) -> Result<(), String> {
    validate_grant_scope(grant)?;
    if grant.expires_at.is_some_and(|exp| exp <= now) {
        return Err("GRDR-DAEM-0004: grant is already expired".to_owned());
    }
    if !grant_time_within_window(grant.granted_at, now, max_past_seconds) {
        return Err("GRDR-DAEM-0004: grant issue time outside the allowed window".to_string());
    }
    if grant.device_id != guard.device_id {
        return Err("GRDR-DAEM-0004: grant device_id mismatch".to_string());
    }
    prune_expired_grants(guard, now);
    let gid = grant.grant_id.as_str();
    if guard.revoked_grant_ids.iter().any(|r| r == gid)
        || guard.grants.iter().any(|entry| entry.grant_id == gid)
    {
        return Err("GRDR-DAEM-0004: grant replay rejected".to_string());
    }
    if guard.grants.len() >= MAX_ACTIVE_GRANTS {
        return Err("GRDR-DAEM-0002: active grant table full".to_string());
    }

    Ok(())
}

fn prune_expired_grants(guard: &mut DaemonData, now: Timestamp) {
    guard.grants.retain(|grant| {
        if grant.expires_at.is_none_or(|expiry| expiry > now) && grant.remaining_uses != Some(0) {
            return true;
        }
        guard.local_grant_owners.remove(&grant.grant_id);
        record_revoked_grant_id(&mut guard.revoked_grant_ids, &grant.grant_id);
        false
    });
}

fn local_grant_allowed(guard: &DaemonData, grant: &Grant) -> bool {
    if grant.grade > device_max_grade(guard) {
        return false;
    }
    if grant.action_class == ActionClass::ConfigChange {
        return guard.install_profile == InstallProfile::Protected
            && guard.fleet == FleetEnrollment::Unenrolled
            && grant.grade >= ApprovalGrade::G2
            && grant.scope == GrantScope::Once;
    }
    !guard.forced_deny_rule_ids.contains(&grant.rule_id)
        && minimum_grade(guard, &grant.rule_id).is_some_and(|minimum| grant.grade >= minimum)
        && policy_rules(guard)
            .filter(|rule| rule.enabled && rule.id == grant.rule_id)
            .all(|rule| rule.mode == Mode::Ask)
}

pub(crate) fn valid_server_grant(guard: &DaemonData, grant: &Grant) -> bool {
    server_grant_admissible(guard, grant)
        && verify_grant(grant, &keys_for(&guard.trusted_keys, KeyPurpose::Grant))
            == SignatureStatus::Verified
}

pub(crate) fn server_grant_admissible(guard: &DaemonData, grant: &Grant) -> bool {
    // The fleet signature covers the caller's note, which cannot confer a role.
    if grant.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX)
        || grant
            .approver_kind()
            .is_some_and(|role| !role.eq_ignore_ascii_case("self"))
    {
        return false;
    }
    let key_id = grant.key_id.as_deref();
    grant.device_id == guard.device_id
        && key_id != Some(guard.signing_key.key_id())
        && !guard
            .grant_signer
            .verifier()
            .is_some_and(|key| key_id == Some(key.key_id.as_str()))
        && validate_grant_scope(grant).is_ok()
}

pub(crate) fn valid_grant_issuer(guard: &DaemonData, grant: &Grant) -> bool {
    if grant.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX) {
        return grant.scope == GrantScope::Once
            && local_grant_allowed(guard, grant)
            && guard.grant_signer.verifier().is_some_and(|key| {
                verify_grant(grant, std::slice::from_ref(key)) == SignatureStatus::Verified
            });
    }
    if let Some(key) = guard.grant_signer.verifier()
        && grant.key_id.as_deref() == Some(key.key_id.as_str())
    {
        return guard.local_grant_owners.contains_key(&grant.grant_id)
            && local_grant_allowed(guard, grant)
            && verify_enrolled_grant(guard, grant).is_ok()
            && verify_grant(grant, std::slice::from_ref(key)) == SignatureStatus::Verified;
    }
    valid_server_grant(guard, grant)
}

pub(crate) fn minimum_grade(guard: &DaemonData, rule_id: &str) -> Option<ApprovalGrade> {
    policy_rules(guard)
        .filter(|rule| rule.enabled && rule.id == rule_id)
        .map(|rule| rule.min_grade)
        .max()
}

pub(crate) fn policy_rules(guard: &DaemonData) -> impl Iterator<Item = &grdr_model::PolicyRule> {
    let baseline =
        (!guard.packs.iter().any(|pack| pack.id == ESSENTIALS.id)).then_some(&*ESSENTIALS);
    guard
        .packs
        .iter()
        .chain(baseline)
        .flat_map(|pack| &pack.rules)
}

pub(crate) fn revoke_grant_entry(guard: &mut DaemonData, grant_id: &str) -> Result<(), String> {
    let trimmed = grant_id.trim();
    if trimmed.is_empty() {
        return Err("grant_id must not be empty".to_string());
    }
    let before = guard.grants.len();
    guard.grants.retain(|g| g.grant_id != trimmed);
    if guard.grants.len() == before {
        return Err(format!("grant '{trimmed}' not found"));
    }
    record_revoked_grant_id(&mut guard.revoked_grant_ids, trimmed);
    Ok(())
}

pub(crate) fn apply_local_kill_switch(
    guard: &mut DaemonData,
    active: bool,
    reason: &str,
    now: Timestamp,
) -> Result<(), String> {
    if matches!(
        guard.kill_switch,
        KillSwitchState::Frozen {
            scope: KillScope::Session | KillScope::Organisation,
            ..
        } | KillSwitchState::Killed { .. }
    ) {
        return Err("GRDR-DAEM-0004: this kill switch requires fleet control".to_owned());
    }
    guard.kill_switch = if active {
        KillSwitchState::Frozen {
            scope: KillScope::Device,
            target_id: guard.device_id.clone(),
            reason: reason.to_string(),
            issued_at: now,
            expires_at: Timestamp::MAX,
        }
    } else {
        KillSwitchState::Inactive
    };
    Ok(())
}

pub(crate) fn record_revoked_grant_id(ring: &mut VecDeque<String>, id: &str) {
    if ring.iter().any(|existing| existing == id) {
        return;
    }
    if ring.len() >= MAX_REVOKED_GRANT_HISTORY {
        let _ = ring.pop_front();
    }
    ring.push_back(id.to_string());
}

pub(crate) fn consume_grant(
    grants: &mut Vec<Grant>,
    revoked_ring: &mut VecDeque<String>,
    grant_id: &str,
) -> bool {
    let Some(idx) = grants.iter().position(|g| g.grant_id == grant_id) else {
        return false;
    };
    let Some(grant) = grants.get_mut(idx) else {
        return false;
    };
    let Some(rem) = grant.remaining_uses else {
        return false;
    };
    let next = rem.saturating_sub(1);
    if next == 0 {
        let _ = grants.remove(idx);
        record_revoked_grant_id(revoked_ring, grant_id);
    } else {
        grant.remaining_uses = Some(next);
    }
    true
}

pub(crate) fn verify_matching_active_grant(
    guard: &DaemonData,
    grant_id: &str,
    req: &DecideRequestFrame,
    rule_id: &str,
    now: Timestamp,
    origin: DecisionOrigin,
    caller: Option<&CallerPrincipal>,
) -> Option<String> {
    let trimmed = grant_id.trim();
    if trimmed.is_empty() || guard.revoked_grant_ids.iter().any(|r| r == trimmed) {
        return None;
    }
    let grant = guard.grants.iter().find(|g| g.grant_id == trimmed)?;
    if !grant_applies_to_caller(
        guard,
        grant,
        req,
        origin,
        caller,
        &approval_action_digest(req),
    ) || (grant.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX) && now < grant.granted_at)
    {
        return None;
    }
    if guard.forced_deny_rule_ids.contains(rule_id) {
        return None;
    }
    if grant.rule_id != rule_id
        || minimum_grade(guard, rule_id).is_none_or(|grade| grant.grade < grade)
        || !policy_rules(guard)
            .filter(|rule| rule.enabled && rule.id == rule_id)
            .all(|rule| rule.mode == Mode::Ask)
        || !valid_grant_issuer(guard, grant)
    {
        return None;
    }
    let action_class =
        WireActionClass::from_wire_i32(req.action_class).and_then(WireActionClass::to_model)?;
    let control_point = WireControlPoint::from_wire_i32(req.control_point)
        .and_then(WireControlPoint::to_model)
        .unwrap_or(ControlPoint::Hook);
    let resolved_target = grdr_wire::messages::decision_target(
        action_class,
        &req.target,
        &req.command_line,
        &req.summary,
    )
    .to_owned();
    let attempt = ActionAttempt {
        id: req.request_id.clone(),
        session_id: if req.session_id.is_empty() {
            "default".to_string()
        } else {
            req.session_id.clone()
        },
        device_id: guard.device_id.clone(),
        device_name: guard.hostname.clone(),
        agent_name: req.agent.clone(),
        action_class,
        control_point,
        target: resolved_target,
        summary: req.summary.clone(),
        timestamp: now,
        ..ActionAttempt::default()
    };
    grant.matches(&attempt, now).then(|| trimmed.to_string())
}

pub(crate) fn eligible_grant_ids(
    guard: &DaemonData,
    req: &DecideRequestFrame,
    origin: DecisionOrigin,
    caller: Option<&CallerPrincipal>,
    now: Timestamp,
) -> Vec<String> {
    let digest = (!guard.local_grant_owners.is_empty()).then(|| approval_action_digest(req));
    guard
        .grants
        .iter()
        .filter(|grant| {
            grant.is_active(now)
                && grant_applies_to_caller(
                    guard,
                    grant,
                    req,
                    origin,
                    caller,
                    digest.as_deref().unwrap_or_default(),
                )
        })
        .map(|grant| grant.grant_id.clone())
        .collect()
}

fn grant_applies_to_caller(
    guard: &DaemonData,
    grant: &Grant,
    req: &DecideRequestFrame,
    origin: DecisionOrigin,
    caller: Option<&CallerPrincipal>,
    digest: &str,
) -> bool {
    if grant.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX) {
        return origin == DecisionOrigin::Interactive
            && caller.is_some_and(|caller| {
                crate::approvals::matches_grant(guard, &grant.grant_id, req, caller, origin)
            });
    }
    if origin == DecisionOrigin::SupervisedProxy && !crate::decision::proxy_payload_is_mediated(req)
    {
        return false;
    }
    if !matches!(
        origin,
        DecisionOrigin::Interactive | DecisionOrigin::SupervisedProxy
    ) && (grant.scope == GrantScope::Once || grant.remaining_uses.is_some())
    {
        return false;
    }
    match guard.local_grant_owners.get(&grant.grant_id) {
        Some(owner) => {
            caller.is_some_and(|caller| caller.may_use_grants_of(owner))
                && grant_action_digest(grant).is_ok_and(|bound| bound == digest)
        }
        None => {
            origin != DecisionOrigin::Interactive
                || caller.is_some_and(|c| guard.session_owners.owned_by(&grant.session_id, c))
        }
    }
}

pub(crate) fn restore_revoked_grant_ids(
    grants: &mut Vec<Grant>,
    raw_revoked: &[String],
) -> VecDeque<String> {
    let mut ring = VecDeque::new();
    for id in raw_revoked {
        record_revoked_grant_id(&mut ring, id);
    }
    grants.retain(|g| !ring.iter().any(|rev| rev == &g.grant_id));
    ring
}
