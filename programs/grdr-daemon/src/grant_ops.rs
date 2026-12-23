// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Cryptographic grant verification, anti-replay tracking, single-use consumption, and local
//! kill-switch invariants for `grdr-daemon`.

use std::collections::VecDeque;
use std::sync::LazyLock;

use grdr_model::{
    ActionClass, ApprovalGrade, ContainmentOrigin, ContainmentRecord, ContainmentState, Grant,
    GrantScope, InstallProfile, KeyPurpose, KillScope, Mode, SignatureStatus, keys_for,
    verify_grant,
};
use grdr_wire::messages::{DecideRequestFrame, WireActionClass};
use jiff::Timestamp;
use uuid::Uuid;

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

pub(crate) fn apply_local_containment(
    guard: &mut DaemonData,
    active: bool,
    reason: &str,
    now: Timestamp,
) -> Result<(), String> {
    let held_by_fleet = guard
        .containments
        .iter()
        .any(|record| record.origin == ContainmentOrigin::Server && record.is_enforcing(now));
    let held_locally = guard
        .containments
        .iter()
        .any(|record| record.origin == ContainmentOrigin::Local);
    if !active && held_by_fleet {
        if !held_locally {
            return Err("GRDR-DAEM-0004: this kill switch requires fleet control".to_owned());
        }
        tracing::warn!(
            "local freeze released while fleet containment remains active on this device"
        );
    }
    guard
        .containments
        .retain(|record| record.origin != ContainmentOrigin::Local);
    if active {
        let mut record = ContainmentRecord::freeze(
            format!("local-{}", Uuid::now_v7().simple()),
            ContainmentOrigin::Local,
            (KillScope::Device, guard.device_id.clone()),
            reason.to_string(),
            now,
            Timestamp::MAX,
        );
        record.state = ContainmentState::InForce { enforced_at: now };
        guard.containments.push(record);
    }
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_matching_active_grant(
    guard: &DaemonData,
    grant_id: &str,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    rule_id: &str,
    now: Timestamp,
    origin: DecisionOrigin,
    caller: Option<&CallerPrincipal>,
) -> Option<String> {
    if resolved.is_some_and(|res| res.claim_mismatch) {
        return None;
    }
    let trimmed = grant_id.trim();
    if trimmed.is_empty() || guard.revoked_grant_ids.iter().any(|r| r == trimmed) {
        return None;
    }
    let grant = guard.grants.iter().find(|g| g.grant_id == trimmed)?;
    if !grant_applies_to_caller(
        guard,
        grant,
        req,
        resolved,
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
    let attempt =
        crate::session_claims::build_grant_attempt(guard, req, resolved, origin, action_class, now);
    grant.matches(&attempt, now).then(|| trimmed.to_string())
}

pub(crate) fn eligible_grant_ids(
    guard: &DaemonData,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    origin: DecisionOrigin,
    caller: Option<&CallerPrincipal>,
    now: Timestamp,
) -> Vec<String> {
    if resolved.is_some_and(|r| r.claim_mismatch) {
        return Vec::new();
    }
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
                    resolved,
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
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    origin: DecisionOrigin,
    caller: Option<&CallerPrincipal>,
    digest: &str,
) -> bool {
    if !crate::session_claims::grant_lineage_allows(grant, resolved) {
        return false;
    }
    if grant.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX) {
        return origin == DecisionOrigin::Interactive
            && caller.is_some_and(|caller| {
                crate::approvals::matches_grant(guard, &grant.grant_id, req, caller, origin)
            });
    }
    if origin == DecisionOrigin::SupervisedProxy
        && !crate::decision::proxy_payload_is_mediated(origin, req)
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
    let effective_caller = crate::session_owners::resolve_grant_caller(guard, req, origin, caller);
    match guard.local_grant_owners.get(&grant.grant_id) {
        Some(owner) => {
            effective_caller.as_ref().is_some_and(|c| {
                c.may_use_grants_of(owner)
                    && guard
                        .session_owners
                        .principal_of(&grant.session_id)
                        .is_none_or(|so| c.may_use_grants_of(so))
            }) && grant_action_digest(grant).is_ok_and(|bound| bound == digest)
        }
        None => match origin {
            DecisionOrigin::BuiltInSensor | DecisionOrigin::ExternalSensor => true,
            DecisionOrigin::Interactive => {
                caller.is_some_and(|c| guard.session_owners.owned_by(&grant.session_id, c))
            }
            DecisionOrigin::SupervisedProxy => effective_caller.as_ref().is_some_and(|eff| {
                if guard
                    .session_owners
                    .principal_of(&grant.session_id)
                    .is_some()
                {
                    guard.session_owners.owned_by(&grant.session_id, eff)
                } else {
                    !grant.session_id.is_empty() && grant.session_id == req.session_id
                }
            }),
        },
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

#[cfg(test)]
mod tests {
    use grdr_crypto::SigningKeypair;
    use grdr_model::{
        ActionAttempt, ApprovalGrade, ControlPoint, Grant, GrantScope, InstallProfile, KeyPurpose,
        Mode, PolicyPack, PolicyRule, ProvenanceSource, RuleMatch, SigningKeypairExt as _,
    };
    use grdr_wire::approval::{ApprovalStatement, StepUpNote};
    use grdr_wire::messages::{DecideRequestFrame, WireActionClass, WireControlPoint};
    use jiff::{SignedDuration, Timestamp};

    use super::*;
    use crate::approval_ops::approval_action_digest;
    use crate::approval_ops::tests::{install_approver, signed_note};
    use crate::session_owners::claim_session;
    use crate::state::DaemonState;
    use crate::types::{CallerPrincipal, Containment, DecisionOrigin};

    fn test_rule_pack(rule_id: &str) -> PolicyPack {
        PolicyPack {
            id: "pack.proxy-grant-test".to_owned(),
            name: "Proxy grant test".to_owned(),
            description: String::new(),
            version: "1".to_owned(),
            channel: "custom".to_owned(),
            rules: vec![PolicyRule {
                id: rule_id.to_owned(),
                title: "Ask on LLM request".to_owned(),
                description: String::new(),
                mode: Mode::Ask,
                min_grade: ApprovalGrade::G0,
                enabled: true,
                locked: false,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::LlmRequest],
                    target_prefixes: vec!["https://api.example.com/".to_owned()],
                    target_contains: vec![],
                    agents: vec![],
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "Approval needed".to_owned(),
                cedar: None,
            }],
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        }
    }

    fn mediated_proxy_request(
        session_id: &str,
        provenance: ProvenanceSource,
        owner_uid: Option<u32>,
        now: Timestamp,
    ) -> DecideRequestFrame {
        let attempt = ActionAttempt {
            id: format!("att-{session_id}"),
            session_id: session_id.to_owned(),
            device_id: "dev-test".to_owned(),
            device_name: "host-test".to_owned(),
            agent_name: "codex".to_owned(),
            action_class: ActionClass::LlmRequest,
            control_point: ControlPoint::Proxy,
            target: "https://api.example.com/v1/messages".to_owned(),
            summary: "proxy llm".to_owned(),
            timestamp: now,
            provenance,
            ..Default::default()
        };
        DecideRequestFrame {
            request_id: format!("req-{session_id}"),
            session_id: session_id.to_owned(),
            agent: "codex".to_owned(),
            control_point: WireControlPoint::Proxy as i32,
            action_class: WireActionClass::LlmRequest as i32,
            target: "https://api.example.com/v1/messages".to_owned(),
            summary: "proxy llm".to_owned(),
            raw_payload: serde_json::to_vec(&attempt).expect("serialize attempt"),
            session_owner_uid: owner_uid,
            ..Default::default()
        }
    }

    #[test]
    fn protected_proxy_grants_require_matching_user_principal_and_isolate_accounts() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-grant-ops-protected-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::Protected,
        )
        .expect("init Protected daemon");
        let now = Timestamp::now();
        let proxy_service = CallerPrincipal {
            uid: Some(999),
            windows_sid: None,
            containment: Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let alice = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let alice_contained = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: Containment::Contained,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let bob = CallerPrincipal {
            uid: Some(1001),
            windows_sid: None,
            containment: Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };

        let rule_id = "proxy.test.ask";
        let base_req = mediated_proxy_request("sess-alice", ProvenanceSource::Mediated, None, now);
        let fleet_key = SigningKeypair::generate().expect("fleet key");

        let mut guard = state.inner.lock().expect("lock");
        guard.packs.push(test_rule_pack(rule_id));
        guard
            .trusted_keys
            .push(fleet_key.public_info_for(&[KeyPurpose::Grant]));
        let approver = install_approver(&mut guard, ApprovalGrade::G1);

        claim_session(&mut guard, "sess-alice", &alice, now);
        claim_session(&mut guard, "sess-contained", &alice_contained, now);

        let mut local_grant = Grant {
            grant_id: "local-proxy-alice".to_owned(),
            rule_id: rule_id.to_owned(),
            session_id: "sess-alice".to_owned(),
            device_id: guard.device_id.clone(),
            action_class: ActionClass::LlmRequest,
            target_pattern: grdr_model::receipt_target_fingerprint(
                "https://api.example.com/v1/messages",
            ),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: now.checked_add(SignedDuration::from_secs(60)).ok(),
            remaining_uses: Some(1),
            note: String::new(),
            key_id: None,
            signature: None,
        };
        let unsigned_note = StepUpNote {
            summary: "Allow proxy LLM request".to_owned(),
            action_digest: approval_action_digest(&base_req),
            receipt_id: "rcpt-alice-proxy".to_owned(),
            daemon_challenge: String::new(),
            statement: None,
            proof: None,
        };
        let statement = ApprovalStatement::for_grant(&local_grant, &unsigned_note);
        let signed = signed_note(&mut guard, &statement, &approver, &alice, now);
        local_grant.note = serde_json::to_string(&signed).expect("encode note");
        validate_and_insert_grant(&mut guard, local_grant.clone(), now, Some(&alice))
            .expect("insert Alice signed local grant");

        let mut fleet_once = Grant {
            grant_id: "fleet-proxy-alice".to_owned(),
            rule_id: rule_id.to_owned(),
            session_id: "sess-alice".to_owned(),
            device_id: guard.device_id.clone(),
            action_class: ActionClass::LlmRequest,
            target_pattern: "https://api.example.com/v1/messages".to_owned(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: now.checked_add(SignedDuration::from_secs(25)).ok(),
            remaining_uses: Some(1),
            note: String::new(),
            key_id: None,
            signature: None,
        };
        fleet_key.sign_grant(&mut fleet_once).expect("sign fleet");
        guard.grants.push(fleet_once.clone());

        let mut fleet_one_hour = Grant {
            grant_id: "fleet-onehour-alice".to_owned(),
            rule_id: rule_id.to_owned(),
            session_id: "sess-alice".to_owned(),
            device_id: guard.device_id.clone(),
            action_class: ActionClass::LlmRequest,
            target_pattern: "https://api.example.com/v1/messages".to_owned(),
            scope: GrantScope::OneHour,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: now.checked_add(SignedDuration::from_secs(600)).ok(),
            remaining_uses: None,
            note: String::new(),
            key_id: None,
            signature: None,
        };
        fleet_key
            .sign_grant(&mut fleet_one_hour)
            .expect("sign 1h fleet");
        guard.grants.push(fleet_one_hour.clone());

        // 1. Missing attribution under Protected matches neither local nor fleet grants.
        let unattributed =
            mediated_proxy_request("sess-alice", ProvenanceSource::Mediated, None, now);
        assert!(
            eligible_grant_ids(
                &guard,
                &unattributed,
                None,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
                now,
            )
            .is_empty()
        );
        assert_eq!(
            verify_matching_active_grant(
                &guard,
                &local_grant.grant_id,
                &unattributed,
                None,
                rule_id,
                now,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
            ),
            None
        );
        assert_eq!(
            verify_matching_active_grant(
                &guard,
                &fleet_once.grant_id,
                &unattributed,
                None,
                rule_id,
                now,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
            ),
            None
        );

        // 2. Wrong user principal attribution (Bob) cannot use Alice's grants or session.
        let bob_attributed =
            mediated_proxy_request("sess-alice", ProvenanceSource::Mediated, bob.uid, now);
        assert!(
            eligible_grant_ids(
                &guard,
                &bob_attributed,
                None,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
                now,
            )
            .is_empty()
        );

        // 3. Matching user principal (Alice) matches via separate-principal proxy peer under Protected.
        let alice_attributed =
            mediated_proxy_request("sess-alice", ProvenanceSource::Mediated, alice.uid, now);
        let eligible = eligible_grant_ids(
            &guard,
            &alice_attributed,
            None,
            DecisionOrigin::SupervisedProxy,
            Some(&proxy_service),
            now,
        );
        assert!(eligible.contains(&local_grant.grant_id), "{eligible:?}");
        assert!(eligible.contains(&fleet_once.grant_id), "{eligible:?}");
        assert_eq!(
            verify_matching_active_grant(
                &guard,
                &local_grant.grant_id,
                &alice_attributed,
                None,
                rule_id,
                now,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
            )
            .as_deref(),
            Some(local_grant.grant_id.as_str())
        );
        assert_eq!(
            verify_matching_active_grant(
                &guard,
                &fleet_once.grant_id,
                &alice_attributed,
                None,
                rule_id,
                now,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
            )
            .as_deref(),
            Some(fleet_once.grant_id.as_str())
        );

        // 4. Cross-session OneHour fleet grant still respects Alice's session ownership and isolates Bob.
        let alice_other_sess =
            mediated_proxy_request("sess-alice-2", ProvenanceSource::Mediated, alice.uid, now);
        assert_eq!(
            verify_matching_active_grant(
                &guard,
                &fleet_one_hour.grant_id,
                &alice_other_sess,
                None,
                rule_id,
                now,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
            )
            .as_deref(),
            Some(fleet_one_hour.grant_id.as_str())
        );
        let bob_other_sess =
            mediated_proxy_request("sess-bob", ProvenanceSource::Mediated, bob.uid, now);
        assert_eq!(
            verify_matching_active_grant(
                &guard,
                &fleet_one_hour.grant_id,
                &bob_other_sess,
                None,
                rule_id,
                now,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
            ),
            None
        );

        // 5. Claimed payload is always excluded even with matching user attribution.
        let claimed =
            mediated_proxy_request("sess-alice", ProvenanceSource::Claimed, alice.uid, now);
        assert!(
            eligible_grant_ids(
                &guard,
                &claimed,
                None,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
                now,
            )
            .is_empty()
        );

        // 6. Contained session cannot spend Alice's Standard-containment OneHour or local grant.
        let alice_contained_req =
            mediated_proxy_request("sess-contained", ProvenanceSource::Mediated, alice.uid, now);
        assert!(
            eligible_grant_ids(
                &guard,
                &alice_contained_req,
                None,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
                now,
            )
            .is_empty()
        );

        drop(guard);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn interactive_mediated_broker_and_gateway_follow_interactive_grant_boundaries() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-grant-ops-mediated-cp-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::Protected,
        )
        .expect("init Protected daemon");
        let now = Timestamp::now();
        let expiry = now
            .checked_add(SignedDuration::from_secs(300))
            .expect("expiry");
        let proxy_service = CallerPrincipal {
            uid: Some(999),
            windows_sid: None,
            containment: Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let alice = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let bob = CallerPrincipal {
            uid: Some(1001),
            windows_sid: None,
            containment: Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let rule_id = "proxy.test.ask";
        let fleet_key = SigningKeypair::generate().expect("fleet key");

        let make_frame = |session_id: &str,
                          wire_cp: WireControlPoint,
                          model_cp: ControlPoint,
                          prov: ProvenanceSource,
                          owner_uid: Option<u32>| {
            let attempt = ActionAttempt {
                id: format!("att-{session_id}"),
                session_id: session_id.to_owned(),
                device_id: "dev-test".to_owned(),
                device_name: "host-test".to_owned(),
                agent_name: "codex".to_owned(),
                action_class: ActionClass::LlmRequest,
                control_point: model_cp,
                target: "https://api.example.com/v1/messages".to_owned(),
                summary: "mediated mcp/gateway".to_owned(),
                timestamp: now,
                provenance: prov,
                ..Default::default()
            };
            DecideRequestFrame {
                request_id: format!("req-{session_id}"),
                session_id: session_id.to_owned(),
                agent: "codex".to_owned(),
                control_point: wire_cp as i32,
                action_class: WireActionClass::LlmRequest as i32,
                target: "https://api.example.com/v1/messages".to_owned(),
                summary: "mediated mcp/gateway".to_owned(),
                raw_payload: serde_json::to_vec(&attempt).expect("serialize attempt"),
                session_owner_uid: owner_uid,
                ..Default::default()
            }
        };

        let mut guard = state.inner.lock().expect("lock");
        guard.packs.push(test_rule_pack(rule_id));
        guard
            .trusted_keys
            .push(fleet_key.public_info_for(&[KeyPurpose::Grant]));
        claim_session(&mut guard, "sess-alice", &alice, now);

        let mut once_broker = Grant {
            grant_id: "fleet-once-broker".to_owned(),
            rule_id: rule_id.to_owned(),
            session_id: "sess-alice".to_owned(),
            device_id: guard.device_id.clone(),
            action_class: ActionClass::LlmRequest,
            target_pattern: "https://api.example.com/v1/messages".to_owned(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: Some(expiry),
            remaining_uses: Some(1),
            note: String::new(),
            key_id: None,
            signature: None,
        };
        fleet_key.sign_grant(&mut once_broker).expect("sign");
        guard.grants.push(once_broker.clone());

        let mut unclaimed_grant = Grant {
            grant_id: "fleet-unclaimed-gateway".to_owned(),
            session_id: "sess-unclaimed".to_owned(),
            scope: GrantScope::OneHour,
            remaining_uses: None,
            ..once_broker.clone()
        };
        fleet_key.sign_grant(&mut unclaimed_grant).expect("sign");
        guard.grants.push(unclaimed_grant.clone());

        for (wire_cp, model_cp) in [
            (WireControlPoint::McpBroker, ControlPoint::McpBroker),
            (WireControlPoint::Gateway, ControlPoint::Gateway),
        ] {
            let unowned_interactive = make_frame(
                "sess-unclaimed",
                wire_cp,
                model_cp,
                ProvenanceSource::Mediated,
                None,
            );
            assert!(
                eligible_grant_ids(
                    &guard,
                    &unowned_interactive,
                    None,
                    DecisionOrigin::Interactive,
                    Some(&bob),
                    now,
                )
                .is_empty(),
                "Interactive caller must not match unclaimed session fleet grant via Mediated payload"
            );
            assert!(
                verify_matching_active_grant(
                    &guard,
                    &unclaimed_grant.grant_id,
                    &unowned_interactive,
                    None,
                    rule_id,
                    now,
                    DecisionOrigin::Interactive,
                    Some(&bob),
                )
                .is_none()
            );

            let cross_account_interactive = make_frame(
                "sess-alice",
                wire_cp,
                model_cp,
                ProvenanceSource::Mediated,
                None,
            );
            assert!(
                eligible_grant_ids(
                    &guard,
                    &cross_account_interactive,
                    None,
                    DecisionOrigin::Interactive,
                    Some(&bob),
                    now,
                )
                .is_empty(),
                "Interactive Bob must not spend Alice's grant via Mediated payload"
            );
            assert!(
                crate::session_owners::resolve_grant_caller(
                    &guard,
                    &cross_account_interactive,
                    DecisionOrigin::Interactive,
                    Some(&bob),
                )
                .is_some_and(|resolved| resolved.same_principal(&bob))
            );
        }

        let proxy_broker = make_frame(
            "sess-alice",
            WireControlPoint::McpBroker,
            ControlPoint::McpBroker,
            ProvenanceSource::Mediated,
            alice.uid,
        );
        assert!(crate::decision::origin_may_spend_grants(
            DecisionOrigin::SupervisedProxy,
            &proxy_broker
        ));
        let eligible = eligible_grant_ids(
            &guard,
            &proxy_broker,
            None,
            DecisionOrigin::SupervisedProxy,
            Some(&proxy_service),
            now,
        );
        assert!(eligible.contains(&once_broker.grant_id), "{eligible:?}");
        assert_eq!(
            verify_matching_active_grant(
                &guard,
                &once_broker.grant_id,
                &proxy_broker,
                None,
                rule_id,
                now,
                DecisionOrigin::SupervisedProxy,
                Some(&proxy_service),
            )
            .as_deref(),
            Some(once_broker.grant_id.as_str())
        );

        let proxy_out = crate::decision_outcome::EngineOutcome {
            verdict: grdr_wire::messages::WireVerdict::Allow,
            rule_id: rule_id.to_owned(),
            reason: "approved".to_owned(),
            labels: Vec::new(),
            floor_fallback: false,
            degraded_reason: String::new(),
            consumed_grant_ids: vec![once_broker.grant_id.clone()],
            authored_records: Vec::new(),
            approval: None,
            approval_denied: false,
        };
        let (verdict, spent) = crate::decision::commit_outcome_and_queue(
            &mut guard,
            "att-proxy-broker",
            &proxy_broker,
            proxy_out,
            now,
            alice.clone(),
            DecisionOrigin::SupervisedProxy,
            None,
        )
        .expect("commit supervised proxy broker spend");
        assert!(spent);
        let receipt = guard
            .recent_receipts
            .iter()
            .find(|r| r.receipt_id == verdict.receipt_id)
            .expect("proxy receipt");
        assert_eq!(receipt.control_point, ControlPoint::McpBroker);

        let mut once_interactive = Grant {
            grant_id: "fleet-once-interactive".to_owned(),
            ..once_broker
        };
        fleet_key.sign_grant(&mut once_interactive).expect("sign");
        guard.grants.push(once_interactive.clone());

        let interactive_gateway = make_frame(
            "sess-alice",
            WireControlPoint::Gateway,
            ControlPoint::Gateway,
            ProvenanceSource::Mediated,
            None,
        );
        assert!(crate::decision::origin_may_spend_grants(
            DecisionOrigin::Interactive,
            &interactive_gateway
        ));
        assert_eq!(
            verify_matching_active_grant(
                &guard,
                &once_interactive.grant_id,
                &interactive_gateway,
                None,
                rule_id,
                now,
                DecisionOrigin::Interactive,
                Some(&alice),
            )
            .as_deref(),
            Some(once_interactive.grant_id.as_str())
        );
        let int_out = crate::decision_outcome::EngineOutcome {
            verdict: grdr_wire::messages::WireVerdict::Allow,
            rule_id: rule_id.to_owned(),
            reason: "approved".to_owned(),
            labels: Vec::new(),
            floor_fallback: false,
            degraded_reason: String::new(),
            consumed_grant_ids: vec![once_interactive.grant_id],
            authored_records: Vec::new(),
            approval: None,
            approval_denied: false,
        };
        let (int_verdict, int_spent) = crate::decision::commit_outcome_and_queue(
            &mut guard,
            "att-int-gateway",
            &interactive_gateway,
            int_out,
            now,
            alice,
            DecisionOrigin::Interactive,
            None,
        )
        .expect("commit interactive gateway spend");
        assert!(int_spent);
        let int_receipt = guard
            .recent_receipts
            .iter()
            .find(|r| r.receipt_id == int_verdict.receipt_id)
            .expect("interactive receipt");
        assert_eq!(int_receipt.control_point, ControlPoint::Hook);

        drop(guard);
        let _ = std::fs::remove_dir_all(&root);
    }
}
