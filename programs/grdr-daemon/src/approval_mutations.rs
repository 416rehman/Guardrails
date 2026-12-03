// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::Grant;
use grdr_wire::approval::{FREEZE_TARGET, StatementPurpose};

use crate::approval_ops::{
    INVALID_APPROVAL, accept_command_proof, invalidate_kill_switch_approvals,
    minimum_kill_switch_grade,
};
use crate::grant_ops::{apply_local_kill_switch, revoke_grant_entry, validate_and_insert_grant};
use crate::receipt_audit::now_wall_checked;
use crate::state::{CallerPrincipal, DaemonState};

impl DaemonState {
    pub fn set_kill_switch(&self, note: &str, caller: &CallerPrincipal) -> Result<bool, String> {
        let now = now_wall_checked()?;
        let (bundle, active) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let statement =
                accept_command_proof(&mut guard, note, StatementPurpose::KillSwitch, caller, now)?;
            let active = statement.target_pattern == FREEZE_TARGET;
            if statement.grade < minimum_kill_switch_grade(&guard, active) {
                return Err(INVALID_APPROVAL.to_owned());
            }
            let prior = guard.kill_switch.clone();
            apply_local_kill_switch(&mut guard, active, "", now)?;
            match self.prepare_engine_bundle_from_data(&mut guard) {
                Ok(bundle) => {
                    invalidate_kill_switch_approvals(&mut guard);
                    (bundle, active)
                }
                Err(err) => {
                    guard.kill_switch = prior;
                    return Err(err);
                }
            }
        };
        self.push_bundle_to_engine_slot(bundle)?;
        Ok(active)
    }

    pub fn issue_grant(
        &self,
        grant: Grant,
        caller: Option<&CallerPrincipal>,
    ) -> Result<(), String> {
        let now = now_wall_checked()?;
        let bundle = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            validate_and_insert_grant(&mut guard, grant, now, caller)?;
            match self.prepare_engine_bundle_from_data(&mut guard) {
                Ok(bundle) => bundle,
                Err(err) => {
                    if let Some(grant) = guard.grants.pop() {
                        guard.local_grant_owners.remove(&grant.grant_id);
                    }
                    return Err(err);
                }
            }
        };
        self.push_bundle_to_engine_slot(bundle)
    }

    pub fn revoke_grant(&self, note: &str, caller: &CallerPrincipal) -> Result<(), String> {
        let now = now_wall_checked()?;
        let bundle = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let statement =
                accept_command_proof(&mut guard, note, StatementPurpose::RevokeGrant, caller, now)?;
            let grant_id = &statement.target_pattern;
            let prior_grants = guard.grants.clone();
            let prior_revocations = guard.revoked_grant_ids.clone();
            revoke_grant_entry(&mut guard, grant_id).map_err(|_| INVALID_APPROVAL.to_owned())?;
            match self.prepare_engine_bundle_from_data(&mut guard) {
                Ok(bundle) => {
                    guard.local_grant_owners.remove(grant_id);
                    bundle
                }
                Err(err) => {
                    guard.grants = prior_grants;
                    guard.revoked_grant_ids = prior_revocations;
                    return Err(err);
                }
            }
        };
        self.push_bundle_to_engine_slot(bundle)
    }
}
