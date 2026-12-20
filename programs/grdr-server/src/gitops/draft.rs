// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::PolicyPack;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::store::AppState;

use super::binding::{failed_precondition, invalid_arg};
use super::diff::apply_policy_ops;
use super::store::GitopsStore;
use super::types::PolicyChangeState;

impl GitopsStore {
    /// The packs that would be live if the PolicyChange were applied to the live packs now.
    /// Computed in memory: nothing is saved, checked, simulated or rolled out.
    pub async fn draft_packs(
        &self,
        app_state: &AppState,
        auth: &AuthContext,
        change_id: &str,
    ) -> Result<Vec<PolicyPack>, ApiError> {
        let live = app_state
            .inner
            .read()
            .await
            .packs_for(&auth.tenant_id)
            .to_vec();
        let rec = self.load_change(auth, change_id)?.value;
        if matches!(
            rec.state,
            PolicyChangeState::Applied | PolicyChangeState::Denied | PolicyChangeState::Superseded
        ) {
            return Err(failed_precondition(
                "INVALID_CHANGE_STATE",
                "This PolicyChange is already finished, so there is no draft left to test.",
            ));
        }
        let (packs, check_errors) = apply_policy_ops(&live, &rec.operations)?;
        if let Some(first) = check_errors.first() {
            return Err(invalid_arg(
                "DRAFT_FAILED_CHECK",
                &format!("The draft does not pass its checks: {first}"),
            ));
        }
        Ok(packs)
    }
}
