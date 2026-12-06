// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::eval::essentials_pack;
use grdr_model::{ApprovalState, Grant, Mode, PolicyPack, PolicyRule};
use grdr_wire::approval::{FREEZE_TARGET, StatementPurpose};
use jiff::Timestamp;

use crate::approval_ops::{
    INVALID_APPROVAL, accept_command_proof, invalidate_kill_switch_approvals,
    kill_switch_approval_allowed,
};
use crate::grant_ops::{
    apply_local_kill_switch, record_revoked_grant_id, revoke_grant_entry, validate_and_insert_grant,
};
use crate::receipt_audit::now_wall_checked;
use crate::state::{CallerPrincipal, DaemonData, DaemonState};

type RuleSig<'a> = (
    bool,
    bool,
    Mode,
    grdr_model::ApprovalGrade,
    &'a grdr_model::RuleMatch,
    &'a str,
    Option<&'a str>,
);

impl DaemonState {
    pub fn set_kill_switch(&self, note: &str, caller: &CallerPrincipal) -> Result<bool, String> {
        let order = self.bundle_order();
        let now = now_wall_checked()?;
        let active = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let statement =
                accept_command_proof(&mut guard, note, StatementPurpose::KillSwitch, caller, now)?;
            let active = statement.target_pattern == FREEZE_TARGET;
            if !kill_switch_approval_allowed(&guard, &statement) {
                return Err(INVALID_APPROVAL.to_owned());
            }
            let backup = crate::state::RuleStateBackup::capture(&guard);
            if let Err(err) = apply_local_kill_switch(&mut guard, active, "", now) {
                backup.restore(&mut guard);
                return Err(err);
            }
            match self.prepare_engine_bundle_from_data(&mut guard) {
                Ok(()) => {
                    invalidate_kill_switch_approvals(&mut guard);
                    active
                }
                Err(err) => {
                    backup.restore(&mut guard);
                    return Err(err);
                }
            }
        };
        self.push_bundle_in_order(&order)?;
        Ok(active)
    }

    pub fn issue_grant(
        &self,
        grant: Grant,
        caller: Option<&CallerPrincipal>,
    ) -> Result<(), String> {
        let order = self.bundle_order();
        let now = now_wall_checked()?;
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let backup = crate::state::RuleStateBackup::capture(&guard);
            if let Err(err) = validate_and_insert_grant(&mut guard, grant, now, caller) {
                backup.restore(&mut guard);
                return Err(err);
            }
            if let Err(err) = self.prepare_engine_bundle_from_data(&mut guard) {
                backup.restore(&mut guard);
                return Err(err);
            }
        }
        self.push_bundle_in_order(&order)
    }

    pub fn revoke_grant(&self, note: &str, caller: &CallerPrincipal) -> Result<(), String> {
        let order = self.bundle_order();
        let now = now_wall_checked()?;
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let statement =
                accept_command_proof(&mut guard, note, StatementPurpose::RevokeGrant, caller, now)?;
            let grant_id = &statement.target_pattern;
            if !crate::approvals::grant_visible(&guard, grant_id, caller) {
                return Err(INVALID_APPROVAL.to_owned());
            }
            let backup = crate::state::RuleStateBackup::capture(&guard);
            if revoke_grant_entry(&mut guard, grant_id).is_err() {
                backup.restore(&mut guard);
                return Err(INVALID_APPROVAL.to_owned());
            }
            match self.prepare_engine_bundle_from_data(&mut guard) {
                Ok(()) => {
                    guard.local_grant_owners.remove(grant_id);
                }
                Err(err) => {
                    backup.restore(&mut guard);
                    return Err(err);
                }
            }
        }
        self.push_bundle_in_order(&order)
    }
}

fn extract_cedar_sub_ids(cedar: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut chars = cedar.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '/' && chars.peek() == Some(&'/') {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
            continue;
        }
        if ch == '"' {
            while let Some(c) = chars.next() {
                if c == '\\' {
                    let _ = chars.next();
                    continue;
                }
                if c == '"' {
                    break;
                }
            }
            continue;
        }
        if ch != '@' {
            continue;
        }
        let mut attr = String::new();
        while chars
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
        {
            if let Some(c) = chars.next() {
                attr.push(c);
            }
        }
        if attr != "id" {
            continue;
        }
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            let _ = chars.next();
        }
        if chars.peek() != Some(&'(') {
            continue;
        }
        let _ = chars.next();
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            let _ = chars.next();
        }
        if chars.peek() != Some(&'"') {
            continue;
        }
        let _ = chars.next();
        let mut id = String::new();
        let mut closed = false;
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    id.push(esc);
                }
                continue;
            }
            if c == '"' {
                closed = true;
                break;
            }
            id.push(c);
        }
        if !closed || id.is_empty() {
            continue;
        }
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            let _ = chars.next();
        }
        if chars.peek() == Some(&')') {
            let _ = chars.next();
            ids.push(id);
        }
    }
    ids
}

fn sig_of(r: &PolicyRule) -> RuleSig<'_> {
    (
        r.enabled,
        r.locked,
        r.mode,
        r.min_grade,
        &r.matcher,
        r.reason_template.as_str(),
        r.cedar.as_deref(),
    )
}

fn collect_effective_rule_sigs<'a>(
    packs: &'a [PolicyPack],
    essentials: &'a PolicyPack,
) -> BTreeMap<String, RuleSig<'a>> {
    let mut map = BTreeMap::new();
    let has_essentials = packs.iter().any(|p| p.id == essentials.id);
    for pack in packs.iter().chain((!has_essentials).then_some(essentials)) {
        for rule in &pack.rules {
            let sig = sig_of(rule);
            map.insert(rule.id.clone(), sig);
            if let Some(cedar) = rule.cedar.as_deref() {
                for sub_id in extract_cedar_sub_ids(cedar) {
                    map.insert(sub_id, sig);
                }
            }
        }
    }
    map
}

pub(crate) fn invalidate_approvals_for_rule_changes(
    data: &mut DaemonData,
    previous_packs: &[PolicyPack],
    now: Timestamp,
) {
    let essentials = essentials_pack();
    let previous = collect_effective_rule_sigs(previous_packs, &essentials);
    let current = collect_effective_rule_sigs(&data.packs, &essentials);
    let mut changed: BTreeSet<String> = BTreeSet::new();
    for (id, prev_sig) in previous {
        let unchanged = current
            .get(&id)
            .is_some_and(|now_sig| *now_sig == prev_sig && now_sig.2 == Mode::Ask);
        if !unchanged {
            changed.insert(id);
        }
    }
    if changed.is_empty() {
        return;
    }
    for entry in &mut data.approvals {
        let req = &mut entry.approval.request;
        if changed.contains(&req.rule_id) && matches!(req.state, ApprovalState::Pending { .. }) {
            req.state = ApprovalState::Expired { expired_at: now };
            data.approval_targets.remove(&req.id);
        }
    }
    crate::approval_ops::purge_grant_challenges(data, &changed);
    let mut removed_ids = Vec::new();
    data.grants.retain(|grant| {
        let drop_grant = grant.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX)
            && changed.contains(&grant.rule_id);
        if drop_grant {
            removed_ids.push(grant.grant_id.clone());
        }
        !drop_grant
    });
    for gid in removed_ids {
        data.local_grant_owners.remove(&gid);
        record_revoked_grant_id(&mut data.revoked_grant_ids, &gid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval_ops::tests::{command_statement, install_approver, signed_note};
    use grdr_crypto::SigningKeypair;
    use grdr_model::{
        ActionClass, ApprovalGrade, GrantScope, InstallProfile, KillSwitchState,
        SigningKeypairExt as _,
    };
    use grdr_wire::approval::SpecialActionClass;
    use std::time::Duration;

    #[test]
    fn issue_grant_reads_the_clock_after_waiting_for_bundle_order() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-grant-clock-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .expect("init daemon state");
        let signer = SigningKeypair::generate().expect("keygen");
        let device_id = {
            let mut guard = state.inner.lock().expect("lock");
            guard
                .trusted_keys
                .push(signer.public_info_for(&[grdr_model::KeyPurpose::Grant]));
            guard.device_id.clone()
        };
        let t0 = now_wall_checked().expect("clock");
        let expires_at = t0
            .checked_add(jiff::SignedDuration::from_millis(80))
            .expect("expiry");
        let mut grant = Grant {
            grant_id: "grant-stale-clock".to_owned(),
            rule_id: "essentials.secret-exfil-egress".to_owned(),
            session_id: "sess-clock".to_owned(),
            device_id,
            action_class: ActionClass::Exec,
            target_pattern: "echo *".to_owned(),
            scope: GrantScope::OneHour,
            grade: ApprovalGrade::G2,
            granted_at: t0,
            expires_at: Some(expires_at),
            remaining_uses: None,
            note: String::new(),
            key_id: None,
            signature: None,
        };
        signer.sign_grant(&mut grant).expect("sign grant");

        let order = state.bundle_order();
        let worker = {
            let state = state.clone();
            std::thread::spawn(move || state.issue_grant(grant, None))
        };
        let deadline = std::time::Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("deadline");
        while now_wall_checked().expect("clock") <= expires_at {
            assert!(
                std::time::Instant::now() < deadline,
                "clock must advance past expiry"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(20));
        drop(order);

        let err = worker
            .join()
            .expect("worker")
            .expect_err("grant that expired while waiting on bundle_order must fail");
        assert!(err.contains("already expired"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn set_kill_switch_reads_the_clock_after_waiting_for_bundle_order() {
        let base = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-kill-clock-{}", uuid::Uuid::now_v7().simple()));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .expect("init daemon state");
        let caller = crate::dir_guard::default_principal();
        let now = now_wall_checked().expect("clock");
        let note = {
            let mut guard = state.inner.lock().expect("lock");
            let pair = install_approver(&mut guard, ApprovalGrade::G1);
            let ks_rule = grdr_wire::approval::rule_id_for_class(SpecialActionClass::KillSwitch)
                .expect("kill switch rule");
            let freeze = command_statement(
                &guard,
                StatementPurpose::KillSwitch,
                ks_rule,
                FREEZE_TARGET,
                ApprovalGrade::G0,
                now,
            );
            let note = signed_note(&mut guard, &freeze, &pair, &caller, now);
            serde_json::to_string(&note).expect("note json")
        };

        let order = state.bundle_order();
        let worker = {
            let state = state.clone();
            let caller = caller.clone();
            std::thread::spawn(move || state.set_kill_switch(&note, &caller))
        };
        std::thread::sleep(Duration::from_millis(80));
        let released_at = now_wall_checked().expect("clock");
        drop(order);

        assert!(worker.join().expect("worker").expect("kill switch applied"));
        let issued_at = match &state.inner.lock().expect("lock").kill_switch {
            KillSwitchState::Frozen { issued_at, .. } => *issued_at,
            other => panic!("expected Frozen kill switch, got {other:?}"),
        };
        assert!(
            issued_at >= released_at,
            "issued_at {issued_at} must be read after bundle_order released at {released_at}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
