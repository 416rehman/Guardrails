// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Snapshot of the rule-bearing daemon state, restored when a change cannot be applied.

use std::collections::VecDeque;

use grdr_model::{KillSwitchState, PolicyPack, TrustedKeyInfo};
use grdr_store_local::policy_revisions::LocalPolicyRevision;
use grdr_wire::floor_bin::FloorRuleRecord;

use crate::floor_compiler::CompiledFloorCache;
use crate::types::{CallerPrincipal, DaemonData};

/// Everything a failed rule or policy change must put back.
pub(crate) struct RuleStateBackup {
    packs: Vec<PolicyPack>,
    policy_revisions: Vec<LocalPolicyRevision>,
    grants: Vec<grdr_model::Grant>,
    revoked_grant_ids: VecDeque<String>,
    local_grant_owners: std::collections::HashMap<String, CallerPrincipal>,
    approvals: Vec<grdr_store_local::StoredLocalApproval>,
    approval_targets: std::collections::BTreeMap<String, String>,
    approval_streaks: std::collections::BTreeMap<String, grdr_store_local::StoredApprovalStreak>,
    pending_approvals: Vec<crate::approval_ops::PendingApproval>,
    kill_switch: KillSwitchState,
    trusted_keys: Vec<TrustedKeyInfo>,
    org_intel_packs: Vec<grdr_intel::SignedOrgIntelPack>,
    org_intel_watermarks: std::collections::BTreeMap<String, grdr_intel::OrgIntelWatermark>,
    server_pins_published: Option<Vec<String>>,
    last_checkin_server_s: Option<i64>,
    epoch: u64,
    prior_floor_rules: Vec<FloorRuleRecord>,
    floor: CompiledFloorCache,
}

impl RuleStateBackup {
    pub(crate) fn capture(guard: &DaemonData) -> Self {
        Self {
            packs: guard.packs.clone(),
            policy_revisions: guard.policy_revisions.clone(),
            grants: guard.grants.clone(),
            revoked_grant_ids: guard.revoked_grant_ids.clone(),
            local_grant_owners: guard.local_grant_owners.clone(),
            approvals: guard.approvals.clone(),
            approval_targets: guard.approval_targets.clone(),
            approval_streaks: guard.approval_streaks.clone(),
            pending_approvals: guard.pending_approvals.clone(),
            kill_switch: guard.kill_switch.clone(),
            trusted_keys: guard.trusted_keys.clone(),
            org_intel_packs: guard.org_intel_packs.clone(),
            org_intel_watermarks: guard.org_intel_watermarks.clone(),
            server_pins_published: guard.server_pins.published.clone(),
            last_checkin_server_s: guard.last_checkin_server_s,
            epoch: guard.epoch,
            prior_floor_rules: guard.prior_floor_rules.clone(),
            floor: guard.floor.clone(),
        }
    }

    pub(crate) fn restore(self, guard: &mut DaemonData) {
        guard.packs = self.packs;
        guard.policy_revisions = self.policy_revisions;
        guard.grants = self.grants;
        guard.revoked_grant_ids = self.revoked_grant_ids;
        guard.local_grant_owners = self.local_grant_owners;
        guard.approvals = self.approvals;
        guard.approval_targets = self.approval_targets;
        guard.approval_streaks = self.approval_streaks;
        guard.pending_approvals = self.pending_approvals;
        guard.kill_switch = self.kill_switch;
        guard.trusted_keys = self.trusted_keys;
        guard.org_intel_packs = self.org_intel_packs;
        guard.org_intel_watermarks = self.org_intel_watermarks;
        guard.server_pins.published = self.server_pins_published;
        guard.last_checkin_server_s = self.last_checkin_server_s;
        guard.epoch = self.epoch;
        guard.prior_floor_rules = self.prior_floor_rules;
        guard.floor = self.floor;
    }
}
