// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_core::{detect, policy, session};
use grdr_export::redaction::{RedactionPolicy, redact_untrusted_text};
use grdr_model::{
    ActionAttempt, CodedError, DecisionReceipt, Mode, SigningKeypairExt as _, Verdict,
};
use jiff::Timestamp;

use super::decision_state::trim_retained;
use super::rule_tunables::tuned_session_rules;
use super::surfaces_holds::push_compliance_audit;
use super::surfaces_suppressions::finding_is_suppressed;
use super::{AppState, MAX_RETAINED_EVENTS};

const OBSERVED_TITLE_PREFIX: &str = "Observed: ";

impl AppState {
    /// Records activity a vendor's compliance feed reported. The server saw it after the fact and
    /// cannot stop it, so each record is judged against the packs in Watch mode with no grants:
    /// it is kept as an allowed action with the verdict the packs would have given, and the
    /// finding a live block of the same action would have raised is raised for it too.
    ///
    /// Ids are prefixed with the source, so a vendor's session or record id can never join an
    /// endpoint's session or collide with another source. Records already stored are skipped, so
    /// a repeated poll adds nothing. Records are taken in groups no larger than the store keeps,
    /// so none is trimmed before the event feed has seen it.
    pub(crate) async fn ingest_observed_attempts(
        &self,
        source_id: &str,
        attempts: Vec<ActionAttempt>,
    ) -> Result<usize, CodedError> {
        let server_org = self.org_id().as_str();
        let mut recorded = 0_usize;
        for group in attempts.chunks(MAX_RETAINED_EVENTS) {
            let now = Timestamp::now();
            let mut guard = self.inner.write().await;
            let prev_suppressions = guard.respond.suppressions.clone();
            let prev_findings = guard.findings.clone();
            let prev_attempts = guard.attempts.clone();
            let prev_receipts = guard.receipts.clone();
            let prev_retained = guard.retained.clone();
            let prev_audit = guard.audit.clone();
            let mut known: BTreeSet<String> = guard.attempts.iter().map(|a| a.id.clone()).collect();
            let mut sessions = session::replay_session_states(&guard.attempts, &guard.receipts);
            let mut taken = 0_usize;
            for raw in group {
                let attempt = namespaced(source_id, raw);
                if !known.insert(attempt.id.clone()) {
                    continue;
                }
                let org_id =
                    guard.org_for_record(&attempt.session_id, &attempt.device_id, server_org);
                if org_id != server_org {
                    guard.respond.suppressions = prev_suppressions;
                    guard.findings = prev_findings;
                    guard.attempts = prev_attempts;
                    guard.receipts = prev_receipts;
                    guard.retained = prev_retained;
                    guard.audit = prev_audit;
                    return Err(CodedError::new(
                        grdr_ports::CODE_TENANT_SCOPE_MISMATCH,
                        "Observed attempt belongs to a different organisation.",
                        "Ingest attempts only into the owning organisation's store.",
                    ));
                }
                let org_id = org_id.to_owned();
                let mut state = sessions
                    .remove(&attempt.session_id)
                    .unwrap_or_else(|| session::SessionRuleState::new(attempt.session_id.clone()));
                let judged = {
                    state.tuned_rules = tuned_session_rules(&guard, &org_id, &attempt.device_id);
                    let packs = guard.packs_for(&org_id).to_vec();
                    let kill_switch = guard.kill_switch_for(&org_id).clone();
                    policy::evaluate_with_session(
                        &attempt,
                        &packs,
                        &mut [],
                        &kill_switch,
                        &mut state,
                        now,
                    )
                };
                sessions.insert(attempt.session_id.clone(), state);
                if let Some(finding) = detect::finding_from_receipt(&judged, &attempt.device_name)
                    && !guard.findings.iter().any(|f| f.id == finding.id)
                    && !finding_is_suppressed(&mut guard, &org_id, &finding, now)
                {
                    let mut finding = finding;
                    finding.title = format!("{OBSERVED_TITLE_PREFIX}{}", finding.title);
                    guard.findings.insert(0, finding);
                }
                let mut receipt = judged;
                keep_as_observed(&mut receipt);
                if let Err(err) = self.signing_key.sign_receipt(&mut receipt) {
                    guard.respond.suppressions = prev_suppressions;
                    guard.findings = prev_findings;
                    guard.attempts = prev_attempts;
                    guard.receipts = prev_receipts;
                    guard.retained = prev_retained;
                    guard.audit = prev_audit;
                    return Err(CodedError::new(
                        grdr_model::error::CODE_STORE_IO,
                        format!("Signing an observed-activity receipt failed: {err}"),
                        "Check the server signing key.",
                    ));
                }
                guard.attempts.push(attempt);
                guard.receipts.push(receipt);
                taken = taken.saturating_add(1);
            }
            if taken > 0 {
                trim_retained(&mut guard);
                if let Err(err) = self.persist_store(&mut guard) {
                    guard.respond.suppressions = prev_suppressions;
                    guard.findings = prev_findings;
                    guard.attempts = prev_attempts;
                    guard.receipts = prev_receipts;
                    guard.retained = prev_retained;
                    guard.audit = prev_audit;
                    return Err(err);
                }
            }
            recorded = recorded.saturating_add(taken);
        }
        Ok(recorded)
    }

    /// Shows a polled source's health on its connector record, when the console lists one.
    pub(crate) async fn report_connector_poll(
        &self,
        organisation_id: &str,
        source_id: &str,
        circuit: &str,
        records_added: usize,
        last_error: Option<&str>,
    ) {
        if organisation_id != self.org_id().as_str() {
            return;
        }
        let mut guard = self.inner.write().await;
        let Some(conn) = guard
            .compliance_mut(organisation_id)
            .and_then(|comp| comp.connectors.iter_mut().find(|c| c.id == source_id))
        else {
            return;
        };
        conn.circuit_state = circuit.to_owned();
        conn.delivered_items = conn
            .delivered_items
            .saturating_add(u32::try_from(records_added).unwrap_or(u32::MAX));
        if records_added > 0 {
            conn.last_delivery_at = Some(Timestamp::now().to_string());
        }
        if let Some(error) = last_error {
            conn.summary = redact_untrusted_text(error, RedactionPolicy::StrictP8);
        }
    }

    /// Records a feed sync that changed what the server knows, so the change appears in the audit
    /// trail and in every audit export.
    pub(crate) async fn record_feed_audit(
        &self,
        org_id: &str,
        kind: &str,
        source_id: &str,
        summary: String,
    ) -> Result<(), CodedError> {
        let mut guard = self.inner.write().await;
        push_compliance_audit(
            &mut guard,
            org_id,
            Timestamp::now(),
            kind,
            source_id.to_owned(),
            summary,
            source_id.to_owned(),
        );
        self.persist_store(&mut guard)
    }
}

fn namespaced(source_id: &str, attempt: &ActionAttempt) -> ActionAttempt {
    let mut owned = attempt.clone();
    owned.id = format!("{source_id}:{}", attempt.id);
    owned.session_id = format!("{source_id}:{}", attempt.session_id);
    owned
}

fn keep_as_observed(receipt: &mut DecisionReceipt) {
    if receipt.verdict != Verdict::Allow {
        receipt.would_be = Some(receipt.verdict);
        receipt.verdict = Verdict::Allow;
    }
    receipt.mode_applied = Some(Mode::Watch);
}
