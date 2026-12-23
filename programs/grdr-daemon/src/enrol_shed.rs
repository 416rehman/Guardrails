// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Sheds organisation policy and organisation intel when a machine returns to standalone,
//! keeping locally signed packs and local approvals.

use grdr_model::{ContainmentOrigin, Grant};

use crate::state::DaemonState;

pub(crate) fn has_non_local_policy_for_standalone(state: &DaemonState) -> bool {
    let Ok(guard) = state.inner.lock() else {
        return true;
    };
    let local_key_id = guard.signing_key.key_id();
    let essentials = grdr_model::eval::essentials_pack();
    let has_non_local_pack = guard
        .packs
        .iter()
        .any(|pack| !is_local_pack(pack, local_key_id));
    let has_non_local_grant = guard
        .grants
        .iter()
        .any(|grant| !is_local_grant(&guard.local_grant_owners, grant));
    let has_org_containment = guard
        .containments
        .iter()
        .any(|record| record.origin == ContainmentOrigin::Server);
    let has_non_local_floor_rule = guard.floor.doc.rules.iter().any(|rule| {
        !essentials.rules.iter().any(|e| e.id == rule.rule_id)
            && !guard
                .packs
                .iter()
                .filter(|pack| is_local_pack(pack, local_key_id))
                .any(|pack| pack.rules.iter().any(|r| r.id == rule.rule_id))
    });
    has_non_local_pack
        || !guard.org_intel_packs.is_empty()
        || has_non_local_grant
        || has_org_containment
        || has_non_local_floor_rule
        || guard.fleet != crate::state::FleetEnrollment::Unenrolled
        || !matches!(guard.uplink, crate::state::UplinkState::LocalOnly)
}

/// Sheds organisation policy in memory and persists the standalone snapshot while holding
/// `order`, before `enrolment-state.json` or the running engine is updated.
pub(crate) fn shed_org_policy_locally(
    state: &DaemonState,
    _order: &crate::engine_bundle::BundleOrder<'_>,
) -> Result<(), String> {
    let now = crate::receipt_audit::now_wall_checked()?;
    let mut guard = state
        .inner
        .lock()
        .map_err(|_| "daemon state lock poisoned".to_owned())?;
    if guard.lifecycle.is_recovery() {
        retain_local_policy_for_standalone(&mut guard, now);
        guard.fleet = crate::state::FleetEnrollment::Unenrolled;
        guard.uplink = crate::state::UplinkState::LocalOnly;
        return Ok(());
    }
    let backup = crate::state::RuleStateBackup::capture(&guard);
    retain_local_policy_for_standalone(&mut guard, now);
    if let Err(err) = state.prepare_engine_bundle_from_data(&mut guard) {
        backup.restore(&mut guard);
        return Err(err);
    }
    guard.fleet = crate::state::FleetEnrollment::Unenrolled;
    guard.uplink = crate::state::UplinkState::LocalOnly;
    let engine_holds_org_intel = guard.org_intel_active_on_engine;
    drop(guard);
    if engine_holds_org_intel && let Some(child) = crate::child_loop::live_link(&state.engine) {
        // The trust-key sync that precedes the bundle push also reloads org intel, which unloads
        // the former organisation's indicators from the running engine.
        child.bundle().record_trust_keys_owed(true);
    }
    Ok(())
}

/// Drops organisation packs, organisation intel, grants, kill switches, and compiled org floor rules when returning
/// to standalone, keeping locally signed packs and local approvals, then recompiles and pushes
/// the standalone bundle to the engine.
pub(crate) fn shed_org_policy_for_standalone(state: &DaemonState) -> Result<(), String> {
    let order = state.bundle_order();
    shed_org_policy_locally(state, &order)?;
    state.push_bundle_in_order(&order)
}

fn is_local_pack(pack: &grdr_model::PolicyPack, local_key_id: &str) -> bool {
    pack.key_id.as_deref() == Some(local_key_id)
}

fn is_local_grant(
    local_grant_owners: &std::collections::HashMap<String, crate::state::CallerPrincipal>,
    grant: &Grant,
) -> bool {
    local_grant_owners.contains_key(&grant.grant_id)
        || grant.grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX)
}

fn retain_local_policy_for_standalone(guard: &mut crate::state::DaemonData, now: jiff::Timestamp) {
    let local_key_id = guard.signing_key.key_id().to_owned();
    if guard
        .packs
        .iter()
        .any(|pack| !is_local_pack(pack, &local_key_id))
    {
        let previous_packs = std::mem::take(&mut guard.packs);
        guard.packs = previous_packs
            .iter()
            .filter(|pack| is_local_pack(pack, &local_key_id))
            .cloned()
            .collect();
        crate::approval_mutations::invalidate_approvals_for_rule_changes(
            guard,
            &previous_packs,
            now,
        );
    }
    let local_grant_owners = &guard.local_grant_owners;
    guard
        .grants
        .retain(|grant| is_local_grant(local_grant_owners, grant));
    if guard
        .containments
        .iter()
        .any(|record| record.origin == ContainmentOrigin::Server)
    {
        crate::approval_ops::invalidate_kill_switch_approvals(guard);
        guard
            .containments
            .retain(|record| record.origin == ContainmentOrigin::Local);
    }
    guard.prior_floor_rules.clear();
    guard.org_intel_packs.clear();
    guard.org_intel_watermarks.clear();
}
