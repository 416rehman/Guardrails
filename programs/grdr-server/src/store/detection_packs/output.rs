// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Folds one detection engine output into the counts the Console reads before a rule is promoted.

use jiff::Timestamp;

use grdr_core::detect::modes::{FindingNotificationTier, ResolvedDetectionPackModes};
use grdr_core::detect::types::DetectOutput;
use grdr_model::{CodedError, Mode};

use super::types::{
    DetectionPacksState, SimulatedDetectionRecord, resolve_pack_modes, trim_simulated_hits,
};

impl DetectionPacksState {
    /// The Mode each rule of `pack_id` runs in for `org_id`; Watch until the organisation sets one.
    pub(crate) fn resolved_modes(
        &self,
        org_id: &str,
        pack_id: &str,
    ) -> Result<ResolvedDetectionPackModes, CodedError> {
        resolve_pack_modes(self, org_id, pack_id)
    }

    /// Counts experimental hits and keeps the Watch findings an organisation would have seen.
    pub(crate) fn record_output(
        &mut self,
        org_id: &str,
        pack_id: &str,
        observed_at: Timestamp,
        out: &DetectOutput,
    ) {
        let experimental = self.experimental_hits.entry(org_id.to_owned()).or_default();
        for (rule_id, count) in &out.experimental_hits {
            let entry = experimental.entry(rule_id.clone()).or_insert(0);
            *entry = entry.saturating_add(*count);
        }

        for disposition in &out.finding_dispositions {
            if disposition.mode_applied != Mode::Watch
                || disposition.notification == FindingNotificationTier::CountedOnly
            {
                continue;
            }
            let would_execute_verbs = out
                .response_intents
                .iter()
                .rev()
                .find(|intent| intent.simulated && intent.rule_id == disposition.rule_id)
                .map(|intent| intent.verbs.clone())
                .unwrap_or_default();
            self.simulated_hits.push(SimulatedDetectionRecord {
                org_id: org_id.to_owned(),
                pack_id: pack_id.to_owned(),
                rule_id: disposition.rule_id.clone(),
                finding_id: disposition.finding_id.clone(),
                observed_at,
                would_execute_verbs,
                status: disposition.status,
            });
        }
        trim_simulated_hits(&mut self.simulated_hits);
    }
}
