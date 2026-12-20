// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Local policy revisions and their approval requirements.

mod ipc;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use grdr_model::eval::essentials_pack;
use grdr_model::{ApprovalGrade, InstallProfile, PolicyPack, PolicyRule, SigningKeypairExt as _};
use grdr_store_local::policy_revisions::{
    LocalPolicyMutationResult, LocalPolicyRevision, MAX_DRAFT_PACKS, MAX_LOCAL_POLICY_REVISIONS,
    PolicyRevisionOrigin, compute_local_packs_hash, encode_pack_list_json,
    merge_local_policy_packs, validate_policy_pack_structure,
};
use grdr_wire::messages::{ApplyPolicyDraftFrame, UndoPolicyFrame};
use jiff::Timestamp;

#[cfg(test)]
pub(crate) use self::ipc::build_policy_status_snapshot;
pub(crate) use self::ipc::{
    handle_apply_policy_draft, handle_list_policy_rules, handle_policy_status, handle_undo_policy,
};

use crate::grant_ops::consume_grant;
use crate::p8_scrub::scrub_p8_text;
use crate::receipt_audit::now_wall_checked;
use crate::rule_ops::find_active_config_change_grant_for_grade;
use crate::state::{CallerPrincipal, DaemonData, DaemonState, FleetEnrollment, RuleStateBackup};

const UNDO_GRANT_RULE_ID: &str = "policy.undo";
const APPLY_GRANT_RULE_ID: &str = "policy.apply";
pub(crate) const MAX_DRAFT_REASON_BYTES: usize = 1024;
const ENGINE_CMD_POLICY_PACKS_VALIDATE: &str = "policy_packs_validate";
const RESERVED_RULE_PREFIXES: [&str; 6] =
    ["essentials.", "grdr.", "mcp.", "base.", "floor.", "policy."];

impl DaemonState {
    pub fn undo_policy(
        &self,
        to_revision: u64,
        caller: Option<&CallerPrincipal>,
    ) -> Result<LocalPolicyMutationResult, String> {
        let order = self.bundle_order();
        let now = now_wall_checked()?;
        let result = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let backup = RuleStateBackup::capture(&guard);
            let res = match apply_undo_mutation(&mut guard, to_revision, now, caller) {
                Ok(res) => res,
                Err(err) => {
                    backup.restore(&mut guard);
                    return Err(err);
                }
            };
            if let Err(err) = self.prepare_engine_bundle_from_data(&mut guard) {
                backup.restore(&mut guard);
                return Err(err);
            }
            res
        };
        self.push_bundle_in_order(&order)?;
        Ok(result)
    }

    pub fn apply_policy_draft(
        &self,
        draft_packs: Vec<PolicyPack>,
        reason: &str,
        caller: Option<&CallerPrincipal>,
    ) -> Result<LocalPolicyMutationResult, String> {
        validate_draft_reason(reason)?;
        if draft_packs.is_empty() || draft_packs.len() > MAX_DRAFT_PACKS {
            return Err(
                "GRDR-DAEM-0004: policy draft must contain between 1 and 32 packs".to_owned(),
            );
        }
        validate_policy_pack_structure(&draft_packs)
            .map_err(|err| format!("GRDR-DAEM-0004: {err}"))?;
        self.validate_draft_with_engine(&draft_packs)?;

        let order = self.bundle_order();
        let now = now_wall_checked()?;
        let result = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let backup = RuleStateBackup::capture(&guard);
            let res = match apply_draft_mutation(&mut guard, draft_packs, reason, now, caller) {
                Ok(res) => res,
                Err(err) => {
                    backup.restore(&mut guard);
                    return Err(err);
                }
            };
            if let Err(err) = self.prepare_engine_bundle_from_data(&mut guard) {
                backup.restore(&mut guard);
                return Err(err);
            }
            res
        };
        self.push_bundle_in_order(&order)?;
        Ok(result)
    }

    fn validate_draft_with_engine(&self, draft_packs: &[PolicyPack]) -> Result<(), String> {
        let needs_cedar_compile = draft_packs.iter().any(|pack| {
            !pack.declared_reads.is_empty() || pack.rules.iter().any(|rule| rule.cedar.is_some())
        });
        let Some(child) = crate::child_loop::live_link(&self.engine) else {
            if needs_cedar_compile {
                return Err(
                    "GRDR-DAEM-0004: cannot validate Cedar policy draft without a running engine"
                        .to_owned(),
                );
            }
            return Ok(());
        };
        let payload = encode_pack_list_json(draft_packs)
            .map_err(|err| format!("GRDR-DAEM-0004: encode policy draft for validation: {err}"))?;
        child
            .send_control_request(ENGINE_CMD_POLICY_PACKS_VALIDATE, payload)
            .map(|_| ())
            .map_err(|err| format!("GRDR-DAEM-0004: policy draft validation failed: {err}"))
    }
}

pub(crate) fn validate_draft_reason(reason: &str) -> Result<(), String> {
    if reason.len() > MAX_DRAFT_REASON_BYTES || reason.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(
            "GRDR-DAEM-0004: policy draft reason exceeds cap or contains control characters"
                .to_owned(),
        );
    }
    Ok(())
}

#[must_use]
pub(crate) const fn layer_name_for_profile(profile: InstallProfile) -> &'static str {
    match profile {
        InstallProfile::User => "user",
        InstallProfile::Protected => "local",
    }
}

pub(crate) fn effective_policy_packs(packs: &[PolicyPack]) -> Cow<'_, [PolicyPack]> {
    let essentials = essentials_pack();
    if packs.iter().any(|p| p.id == essentials.id) {
        Cow::Borrowed(packs)
    } else {
        Cow::Owned(
            std::iter::once(essentials)
                .chain(packs.iter().cloned())
                .collect(),
        )
    }
}

pub(crate) fn ensure_baseline_revision(guard: &mut DaemonData, now: Timestamp) {
    if guard.policy_revisions.is_empty() {
        let packs = effective_policy_packs(&guard.packs).into_owned();
        let effective_hash = compute_local_packs_hash(&packs);
        guard.policy_revisions.push(LocalPolicyRevision {
            revision: 1,
            layer: layer_name_for_profile(guard.install_profile).to_owned(),
            effective_hash,
            summary: "Initial local baseline policy".to_owned(),
            origin: PolicyRevisionOrigin::Baseline,
            created_at: now,
            packs,
        });
    }
}

pub(crate) fn record_policy_revision(
    guard: &mut DaemonData,
    origin: PolicyRevisionOrigin,
    summary: String,
    now: Timestamp,
) -> u64 {
    ensure_baseline_revision(guard, now);
    let next_rev = guard
        .policy_revisions
        .last()
        .map_or(1, |r| r.revision.saturating_add(1));
    let effective = effective_policy_packs(&guard.packs);
    let effective_hash = compute_local_packs_hash(&effective);
    guard.policy_revisions.push(LocalPolicyRevision {
        revision: next_rev,
        layer: layer_name_for_profile(guard.install_profile).to_owned(),
        effective_hash,
        summary,
        origin,
        created_at: now,
        packs: effective.into_owned(),
    });
    if guard.policy_revisions.len() > MAX_LOCAL_POLICY_REVISIONS {
        let excess = guard
            .policy_revisions
            .len()
            .saturating_sub(MAX_LOCAL_POLICY_REVISIONS);
        let max_drain = guard.policy_revisions.len().saturating_sub(1);
        let drain_end = excess.saturating_add(1).min(max_drain);
        if drain_end > 1 {
            guard.policy_revisions.drain(1..drain_end);
        }
    }
    next_rev
}

pub(crate) fn apply_undo_mutation(
    guard: &mut DaemonData,
    requested_revision: u64,
    now: Timestamp,
    caller: Option<&CallerPrincipal>,
) -> Result<LocalPolicyMutationResult, String> {
    if let Some(reason) = guard.lifecycle.recovery_reason_string() {
        return Err(reason);
    }
    ensure_baseline_revision(guard, now);
    if guard.policy_revisions.len() < 2 {
        return Err("GRDR-DAEM-0004: no previous policy revision available to undo".to_owned());
    }
    let current_rev = guard.policy_revisions.last().map_or(1, |r| r.revision);
    let target = if requested_revision == 0 {
        let prev_idx = guard.policy_revisions.len().saturating_sub(2);
        guard.policy_revisions.get(prev_idx).cloned()
    } else {
        if requested_revision == current_rev {
            return Err(format!(
                "GRDR-DAEM-0004: revision {requested_revision} is already active"
            ));
        }
        guard
            .policy_revisions
            .iter()
            .find(|r| r.revision == requested_revision)
            .cloned()
    };
    let Some(target_rev) = target else {
        return Err(format!(
            "GRDR-DAEM-0004: policy revision {requested_revision} not found"
        ));
    };

    let restored_packs = target_rev.packs.clone();
    let current_packs = effective_policy_packs(&guard.packs);
    check_locked_floor_preserved(&current_packs, &restored_packs, &guard.forced_deny_rule_ids)?;
    if let Some(required_grade) = required_widening_grade(&current_packs, &restored_packs) {
        if guard.fleet == FleetEnrollment::Enrolled {
            return Err(format!(
                "GRDR-DAEM-0004: undoing to revision {} widens policy and is forbidden on an enrolled device",
                target_rev.revision
            ));
        }
        let approval_target = UndoPolicyFrame::approval_target(target_rev.revision);
        let matching_grant = find_active_config_change_grant_for_grade(
            guard,
            &approval_target,
            UNDO_GRANT_RULE_ID,
            required_grade,
            now,
            caller,
        );
        let Some(grant_id) = matching_grant else {
            return Err(format!(
                "GRDR-DAEM-0004: undoing to revision {} widens policy and requires step-up grant",
                target_rev.revision
            ));
        };
        if !consume_grant(&mut guard.grants, &mut guard.revoked_grant_ids, &grant_id) {
            return Err("GRDR-DAEM-0004: failed consuming undo ConfigChange Once grant".to_owned());
        }
        guard.local_grant_owners.remove(&grant_id);
    }

    let previous_packs = std::mem::replace(&mut guard.packs, restored_packs);
    crate::approval_mutations::invalidate_approvals_for_rule_changes(guard, &previous_packs, now);
    let origin = PolicyRevisionOrigin::Rollback {
        from_revision: current_rev,
        to_revision: target_rev.revision,
    };
    let summary = format!(
        "Rolled back from revision {} to revision {}",
        current_rev, target_rev.revision
    );
    let new_rev = record_policy_revision(guard, origin.clone(), summary.clone(), now);
    let effective = effective_policy_packs(&guard.packs);
    Ok(LocalPolicyMutationResult {
        layer: layer_name_for_profile(guard.install_profile).to_owned(),
        revision: new_rev,
        previous_revision: current_rev,
        effective_hash: compute_local_packs_hash(&effective),
        summary,
        origin,
    })
}

pub(crate) fn apply_draft_mutation(
    guard: &mut DaemonData,
    mut draft_packs: Vec<PolicyPack>,
    reason: &str,
    now: Timestamp,
    caller: Option<&CallerPrincipal>,
) -> Result<LocalPolicyMutationResult, String> {
    if let Some(reason) = guard.lifecycle.recovery_reason_string() {
        return Err(reason);
    }
    if guard.fleet == FleetEnrollment::Enrolled {
        return Err(
            "GRDR-DAEM-0004: local policy drafts are disabled while enrolled in a fleet".to_owned(),
        );
    }
    validate_draft_reason(reason)?;
    ensure_baseline_revision(guard, now);
    if draft_packs.is_empty() || draft_packs.len() > MAX_DRAFT_PACKS {
        return Err("GRDR-DAEM-0004: policy draft must contain between 1 and 32 packs".to_owned());
    }
    validate_policy_pack_structure(&draft_packs).map_err(|err| format!("GRDR-DAEM-0004: {err}"))?;
    let current_packs = effective_policy_packs(&guard.packs).into_owned();
    let own_key_id = guard.signing_key.key_id();
    let mut applied_pack_ids = Vec::with_capacity(draft_packs.len());
    for pack in &draft_packs {
        if is_reserved_pack_id(&pack.id) {
            return Err(format!(
                "GRDR-DAEM-0004: reserved vendor pack `{}` cannot be overwritten by a local draft",
                pack.id
            ));
        }
        if let Some(existing) = current_packs.iter().find(|p| p.id == pack.id)
            && existing.key_id.as_deref() != Some(own_key_id)
        {
            return Err(format!(
                "GRDR-DAEM-0004: pack `{}` is signed by a foreign key and cannot be overwritten locally",
                pack.id
            ));
        }
        for rule in &pack.rules {
            if is_reserved_rule_id(&rule.id) {
                return Err(format!(
                    "GRDR-DAEM-0004: reserved rule prefix in `{}` is forbidden in local drafts",
                    rule.id
                ));
            }
            if let Some(owner_pack) = current_packs
                .iter()
                .find(|p| p.id != pack.id && p.rules.iter().any(|r| r.id == rule.id))
            {
                return Err(format!(
                    "GRDR-DAEM-0004: rule `{}` already belongs to pack `{}`",
                    rule.id, owner_pack.id
                ));
            }
        }
        applied_pack_ids.push(pack.id.clone());
    }

    let merged_preview = merge_local_policy_packs(current_packs.clone(), draft_packs.clone());
    validate_policy_pack_structure(&merged_preview)
        .map_err(|err| format!("GRDR-DAEM-0004: {err}"))?;
    check_locked_floor_preserved(&current_packs, &merged_preview, &guard.forced_deny_rule_ids)?;
    let candidate_hash = compute_local_packs_hash(&merged_preview);
    if let Some(required_grade) = required_widening_grade(&current_packs, &merged_preview) {
        let approval_target = ApplyPolicyDraftFrame::approval_target(&candidate_hash);
        let matching_grant = find_active_config_change_grant_for_grade(
            guard,
            &approval_target,
            APPLY_GRANT_RULE_ID,
            required_grade,
            now,
            caller,
        );
        let Some(grant_id) = matching_grant else {
            return Err(
                "GRDR-DAEM-0004: applying widening policy draft requires step-up grant".to_owned(),
            );
        };
        if !consume_grant(&mut guard.grants, &mut guard.revoked_grant_ids, &grant_id) {
            return Err(
                "GRDR-DAEM-0004: failed consuming draft ConfigChange Once grant".to_owned(),
            );
        }
        guard.local_grant_owners.remove(&grant_id);
    }

    for pack in &mut draft_packs {
        guard
            .signing_key
            .sign_pack(pack)
            .map_err(|err| format!("GRDR-DAEM-0002: failed signing applied policy pack: {err}"))?;
    }
    let merged_packs = merge_local_policy_packs(current_packs, draft_packs);
    let candidate_hash = compute_local_packs_hash(&merged_packs);

    let previous_revision = guard.policy_revisions.last().map_or(1, |r| r.revision);
    let previous_packs = std::mem::replace(&mut guard.packs, merged_packs);
    crate::approval_mutations::invalidate_approvals_for_rule_changes(guard, &previous_packs, now);
    let clean_reason = scrub_p8_text(reason.trim());
    let summary = if clean_reason.is_empty() {
        format!("Applied policy draft ({})", applied_pack_ids.join(", "))
    } else {
        format!(
            "Applied policy draft ({}): {clean_reason}",
            applied_pack_ids.join(", ")
        )
    };
    let origin = PolicyRevisionOrigin::ApplyDraft {
        pack_ids: applied_pack_ids,
        reason: clean_reason,
    };
    let new_rev = record_policy_revision(guard, origin.clone(), summary.clone(), now);
    Ok(LocalPolicyMutationResult {
        layer: layer_name_for_profile(guard.install_profile).to_owned(),
        revision: new_rev,
        previous_revision,
        effective_hash: candidate_hash,
        summary,
        origin,
    })
}

fn is_reserved_pack_id(pack_id: &str) -> bool {
    let lower = pack_id.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "grdr.base" | "grdr.essentials" | "pack-essentials-slice0"
    )
}

fn is_reserved_rule_id(rule_id: &str) -> bool {
    let lower = rule_id.trim().to_ascii_lowercase();
    RESERVED_RULE_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn index_rules(packs: &[PolicyPack]) -> BTreeMap<&str, &PolicyRule> {
    let mut map = BTreeMap::new();
    for pack in packs {
        for rule in &pack.rules {
            map.insert(rule.id.as_str(), rule);
        }
    }
    map
}

fn check_locked_floor_preserved(
    current: &[PolicyPack],
    candidate: &[PolicyPack],
    forced_deny: &BTreeSet<String>,
) -> Result<(), String> {
    let before = index_rules(current);
    let after = index_rules(candidate);
    for (rule_id, prev_rule) in before {
        let locked = prev_rule.locked || forced_deny.contains(rule_id);
        if !locked {
            continue;
        }
        let Some(next_rule) = after.get(rule_id) else {
            return Err(format!(
                "GRDR-DAEM-0004: locked rule `{rule_id}` cannot be removed"
            ));
        };
        if !next_rule.enabled
            || !next_rule.locked
            || next_rule.mode < prev_rule.mode
            || next_rule.min_grade < prev_rule.min_grade
            || prev_rule.cedar != next_rule.cedar
            || prev_rule.matcher != next_rule.matcher
        {
            return Err(format!(
                "GRDR-DAEM-0004: locked rule `{rule_id}` cannot be weakened"
            ));
        }
    }
    Ok(())
}

fn required_widening_grade(
    current: &[PolicyPack],
    candidate: &[PolicyPack],
) -> Option<ApprovalGrade> {
    let before = index_rules(current);
    let after = index_rules(candidate);
    let mut required: Option<ApprovalGrade> = None;
    for (rule_id, prev_rule) in before {
        let widened = match after.get(rule_id) {
            None => true,
            Some(next_rule) => {
                let disabled = prev_rule.enabled && !next_rule.enabled;
                let unlocked = prev_rule.locked && !next_rule.locked;
                let mode_lowered = next_rule.mode < prev_rule.mode;
                let grade_lowered = next_rule.min_grade < prev_rule.min_grade;
                let body_changed =
                    prev_rule.cedar != next_rule.cedar || prev_rule.matcher != next_rule.matcher;
                disabled || unlocked || mode_lowered || grade_lowered || body_changed
            }
        };
        if widened {
            let grade = prev_rule.min_grade.max(ApprovalGrade::G2);
            required = Some(required.map_or(grade, |cur| cur.max(grade)));
        }
    }
    required
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dir_guard::{default_principal, private_ephemeral_base_dir};
    use crate::local_dispatch::dispatch_local_command;
    use crate::state::now_wall;
    use grdr_model::{ActionClass, Grant, GrantScope, Mode, PolicyRule, RuleMatch};
    use grdr_store_local::policy_revisions::{
        decode_policy_mutation_json, decode_policy_rules_json, decode_policy_status_json,
        encode_pack_list_json,
    };
    use grdr_wire::messages::{LocalCommandKind, LocalRequestFrame, SetRuleModeFrame};

    fn fresh_state(tag: &str) -> (std::path::PathBuf, DaemonState) {
        let dir = private_ephemeral_base_dir().join(format!(
            "grdr-daemon-polrev-{tag}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state =
            DaemonState::initialize(dir.join("data"), dir.join("state"), InstallProfile::User)
                .expect("init state");
        (dir, state)
    }

    fn grant_config_change(state: &DaemonState, rule_id: &str, target: String) {
        let (device_id, signing_key) = {
            let mut g = state.inner.lock().expect("lock");
            let key = grdr_crypto::SigningKeypair::generate().expect("approver key");
            g.trusted_keys
                .push(key.public_info_for(&[grdr_model::KeyPurpose::Grant]));
            (g.device_id.clone(), key)
        };
        let now = now_wall();
        let mut grant = Grant {
            grant_id: format!("gr-{}", uuid::Uuid::now_v7().simple()),
            rule_id: rule_id.to_owned(),
            session_id: "cli".to_owned(),
            device_id,
            action_class: ActionClass::ConfigChange,
            target_pattern: target,
            scope: GrantScope::Once,
            grade: ApprovalGrade::G2,
            granted_at: now,
            expires_at: now.checked_add(jiff::SignedDuration::from_secs(300)).ok(),
            remaining_uses: Some(1),
            note: "cli step-up".to_owned(),
            key_id: None,
            signature: None,
        };
        signing_key.sign_grant(&mut grant).expect("sign grant");
        state.issue_grant(grant, None).expect("issue grant");
    }

    #[test]
    fn set_mode_watch_then_undo_restores_mode_and_records_two_new_revisions() {
        let (dir, state) = fresh_state("set-undo");
        let principal = default_principal();
        let rule = "essentials.credential-stores";
        assert_eq!(state.rule_mode(rule), Some(Mode::Ask));

        grant_config_change(
            &state,
            rule,
            SetRuleModeFrame::approval_target(rule, "watch"),
        );
        let set_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "req-set".into(),
                kind: LocalCommandKind::SetRuleMode as i32,
                argument: String::new(),
                payload: SetRuleModeFrame::request_payload(rule, "watch"),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(set_resp.ok, "{set_resp:?}");
        assert_eq!(state.rule_mode(rule), Some(Mode::Watch));

        let undo_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "req-undo".into(),
                kind: LocalCommandKind::UndoPolicy as i32,
                argument: String::new(),
                payload: UndoPolicyFrame::request_payload(0),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(undo_resp.ok, "{undo_resp:?}");
        let undo_res = decode_policy_mutation_json(&undo_resp.payload).expect("decode undo");
        assert_eq!(undo_res.revision, 3);
        assert_eq!(state.rule_mode(rule), Some(Mode::Ask));

        let status_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "req-status".into(),
                kind: LocalCommandKind::PolicyStatus as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            false,
            &principal,
        );
        assert!(status_resp.ok, "{status_resp:?}");
        let status = decode_policy_status_json(&status_resp.payload).expect("decode status");
        assert_eq!(status.layer, "user");
        assert_eq!(status.baseline_revision, 1);
        assert_eq!(status.current_revision, 3);
        assert_eq!(status.new_revisions, 2);
        assert_eq!(status.revisions.len(), 3);

        drop(state);
        let reloaded =
            DaemonState::initialize(dir.join("data"), dir.join("state"), InstallProfile::User)
                .expect("reload state");
        let reloaded_status = {
            let g = reloaded.inner.lock().expect("lock");
            build_policy_status_snapshot(&g)
        };
        assert_eq!(reloaded_status.current_revision, 3);
        assert_eq!(reloaded_status.new_revisions, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn widening_undo_and_reserved_draft_overwrite_are_gated_and_unprivileged_is_refused() {
        let (dir, state) = fresh_state("gates");
        let principal = default_principal();
        let rule = "essentials.secret-exfil-egress";
        assert_eq!(state.rule_mode(rule), Some(Mode::Watch));

        let narrow_rev = state
            .set_rule_mode(rule, Mode::Ask, Some(&principal))
            .expect("narrow to ask");
        assert_eq!(narrow_rev, 2);
        assert_eq!(state.rule_mode(rule), Some(Mode::Ask));

        let refused_undo = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "req-undo-no-grant".into(),
                kind: LocalCommandKind::UndoPolicy as i32,
                argument: String::new(),
                payload: UndoPolicyFrame::request_payload(0),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(!refused_undo.ok);
        assert_eq!(refused_undo.error_code, "GRDR-DAEM-0004");

        grant_config_change(
            &state,
            UNDO_GRANT_RULE_ID,
            UndoPolicyFrame::approval_target(1),
        );
        let ok_undo = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "req-undo-granted".into(),
                kind: LocalCommandKind::UndoPolicy as i32,
                argument: String::new(),
                payload: UndoPolicyFrame::request_payload(0),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(ok_undo.ok, "{ok_undo:?}");
        assert_eq!(state.rule_mode(rule), Some(Mode::Watch));

        let custom_pack = PolicyPack {
            id: "custom.local".into(),
            name: "Custom".into(),
            description: String::new(),
            version: "1.0.0".into(),
            channel: "local".into(),
            rules: vec![PolicyRule {
                id: "custom.no-curl".into(),
                title: "Watch curl".into(),
                description: "Watch curl".into(),
                mode: Mode::Watch,
                min_grade: ApprovalGrade::G1,
                enabled: true,
                locked: false,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::Exec],
                    target_prefixes: Vec::new(),
                    target_contains: vec!["curl".into()],
                    agents: Vec::new(),
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "Custom rule".into(),
                cedar: None,
            }],
            declared_reads: BTreeSet::new(),
            key_id: None,
            signature: None,
        };
        let draft_payload = ApplyPolicyDraftFrame::request_payload(
            "add local custom pack",
            encode_pack_list_json(&[custom_pack]).expect("encode"),
        );
        let unpriv_apply = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "req-apply-unpriv".into(),
                kind: LocalCommandKind::ApplyPolicyDraft as i32,
                argument: String::new(),
                payload: draft_payload.clone(),
                limit: 0,
            },
            &state,
            false,
            &principal,
        );
        assert!(!unpriv_apply.ok);
        assert_eq!(unpriv_apply.error_code, "GRDR-DAEM-0004");

        let ok_apply = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "req-apply-priv".into(),
                kind: LocalCommandKind::ApplyPolicyDraft as i32,
                argument: String::new(),
                payload: draft_payload,
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(ok_apply.ok, "{ok_apply:?}");

        let list_resp = dispatch_local_command(
            &LocalRequestFrame {
                request_id: "req-list".into(),
                kind: LocalCommandKind::ListPolicyRules as i32,
                argument: String::new(),
                payload: Vec::new(),
                limit: 0,
            },
            &state,
            true,
            &principal,
        );
        assert!(list_resp.ok, "{list_resp:?}");
        let listed = decode_policy_rules_json(&list_resp.payload).expect("decode rules");
        assert!(listed.packs.iter().any(|p| p.id == "custom.local"));

        let reserved_err =
            state.apply_policy_draft(vec![essentials_pack()], "overwrite", Some(&principal));
        assert!(reserved_err.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_locked_strip_foreign_or_enrolled_overwrite_duplicates_and_unvalidated_cedar() {
        let (dir, state) = fresh_state("r2-security");
        let principal = default_principal();
        let foreign_key = grdr_crypto::SigningKeypair::generate().expect("foreign key");
        let mut foreign_pack = PolicyPack {
            id: "fleet.locked".into(),
            name: "Fleet".into(),
            description: String::new(),
            version: "1.0.0".into(),
            channel: "fleet".into(),
            rules: vec![PolicyRule {
                id: "fleet.rule".into(),
                title: "Fleet rule".into(),
                description: String::new(),
                mode: Mode::Block,
                min_grade: ApprovalGrade::G2,
                enabled: true,
                locked: true,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::Exec],
                    target_prefixes: Vec::new(),
                    target_contains: vec!["rm".into()],
                    agents: Vec::new(),
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "blocked".into(),
                cedar: None,
            }],
            declared_reads: BTreeSet::new(),
            key_id: None,
            signature: None,
        };
        foreign_key
            .sign_pack(&mut foreign_pack)
            .expect("sign foreign");

        {
            let mut g = state.inner.lock().expect("lock");
            g.packs.push(foreign_pack.clone());
        }
        // B1: foreign-signed pack cannot be overwritten even with unlocked/matching id.
        let mut unlocked_attempt = foreign_pack.clone();
        unlocked_attempt.rules[0].locked = false;
        assert!(
            check_locked_floor_preserved(
                std::slice::from_ref(&foreign_pack),
                std::slice::from_ref(&unlocked_attempt),
                &BTreeSet::new()
            )
            .is_err()
        );
        assert!(
            required_widening_grade(
                std::slice::from_ref(&foreign_pack),
                std::slice::from_ref(&unlocked_attempt)
            )
            .is_some()
        );
        assert!(
            state
                .apply_policy_draft(
                    vec![unlocked_attempt],
                    "overwrite foreign",
                    Some(&principal)
                )
                .is_err()
        );

        // B1: enrolled device refuses all local draft mutations.
        let custom = PolicyPack {
            id: "custom.enrolled".into(),
            name: "Custom".into(),
            description: String::new(),
            version: "1.0.0".into(),
            channel: "local".into(),
            rules: vec![PolicyRule {
                id: "custom.r1".into(),
                title: "Custom".into(),
                description: String::new(),
                mode: Mode::Watch,
                min_grade: ApprovalGrade::G1,
                enabled: true,
                locked: false,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::Exec],
                    target_prefixes: Vec::new(),
                    target_contains: vec!["wget".into()],
                    agents: Vec::new(),
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "watch".into(),
                cedar: None,
            }],
            declared_reads: BTreeSet::new(),
            key_id: None,
            signature: None,
        };
        {
            let mut g = state.inner.lock().expect("lock");
            g.fleet = FleetEnrollment::Enrolled;
        }
        assert!(
            state
                .apply_policy_draft(vec![custom.clone()], "enrolled draft", Some(&principal))
                .is_err()
        );
        {
            let mut g = state.inner.lock().expect("lock");
            g.fleet = FleetEnrollment::Unenrolled;
        }

        // B2: duplicate pack ids, reserved rule prefix, and Cedar without engine are refused.
        assert!(
            state
                .apply_policy_draft(
                    vec![custom.clone(), custom.clone()],
                    "dup packs",
                    Some(&principal)
                )
                .is_err()
        );
        let mut reserved_rule = custom.clone();
        reserved_rule.id = "custom.reserved".into();
        reserved_rule.rules[0].id = "essentials.spoof".into();
        assert!(
            state
                .apply_policy_draft(vec![reserved_rule], "spoof prefix", Some(&principal))
                .is_err()
        );
        let mut cedar_pack = custom;
        cedar_pack.id = "custom.cedar".into();
        cedar_pack.rules[0].id = "custom.cedar-rule".into();
        cedar_pack.rules[0].cedar = Some("forbid(principal, action, resource);".into());
        assert!(
            state
                .apply_policy_draft(vec![cedar_pack], "no engine", Some(&principal))
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
