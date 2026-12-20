// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_core::{policy, session};
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{CodedError, DecideInput, DecisionReceipt, PolicyPack};

use super::AppState;

impl AppState {
    /// Decides what the policy would do with an action without recording it. It reads copies of
    /// the session state and grants, signs nothing, stores no attempt, receipt or counter, and
    /// emits no live event, so repeating it changes nothing a later reader can see.
    ///
    /// `draft` replaces the organisation's live packs when the caller tests a PolicyChange.
    pub async fn evaluate_dry_run(
        &self,
        org_id: &str,
        input: DecideInput,
        draft: Option<Vec<PolicyPack>>,
    ) -> Result<DecisionReceipt, CodedError> {
        if input.target.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Action target cannot be empty.",
                "Specify a command, file path, host, or tool name to test.",
            ));
        }
        let continues_session = input
            .session_id
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty());
        let now = Timestamp::now();
        let attempt = input.into_dry_run_attempt("Dry-run action attempt", now);
        let guard = self.inner.read().await;

        let session_is_org_owned = guard
            .respond
            .session_orgs
            .get(&attempt.session_id)
            .is_none_or(|owner| owner == org_id);
        let mut session_state = if continues_session && session_is_org_owned {
            session::replay_session_states(&guard.attempts, &guard.receipts)
                .remove(&attempt.session_id)
        } else {
            None
        }
        .unwrap_or_else(|| session::SessionRuleState::new(attempt.session_id.clone()));

        let mut grants: Vec<_> = guard
            .grants
            .iter()
            .filter(|grant| guard.org_for_record(&grant.session_id, &grant.device_id) == org_id)
            .cloned()
            .collect();
        let packs = draft.unwrap_or_else(|| guard.packs_for(org_id).to_vec());
        let kill_switch = guard.kill_switch_for(org_id).clone();

        Ok(policy::evaluate_with_session(
            &attempt,
            &packs,
            &mut grants,
            &kill_switch,
            &mut session_state,
            now,
        ))
    }
}
