// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Deterministic session rules state machine writing enforcing labels (`D-54`, `D-28`).

pub mod baseline;
mod baseline_guard;
pub mod enforcing_labels;
pub mod file_labels;
mod inheritance;
mod outcome;
pub mod overlay;
pub mod replay;
pub mod rules;
mod rules_parse;
pub mod taint;
mod taint_validate;
pub mod tunables;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use grdr_model::{ActionAttempt, ActionClass, ApprovalGrade, SessionLabel, Verdict};

pub use overlay::{
    GrantInheritancePolicy, SessionEnforcementConstraints, SessionEnforcementOverlay,
    SessionEnforcementRecord, stricter_mode,
};
pub use replay::{attach_session_labels, replay_session_states, replay_session_states_checked};

use crate::analyze::TargetAnalysis;
use crate::session::baseline::{
    MassChangeBreakerState, MassChangeLimits, WorkspaceBaselineTracker,
};
use crate::session::file_labels::{
    WrittenFileLabels, collect_enforcing_labels_from_parts, extract_file_candidates_from_attempt,
};
use crate::session::outcome::{
    advance_action_clock_and_history, apply_executed_file_mutation,
    apply_executed_read_and_tag_labels,
};
use crate::session::rules::{DynamicSessionEscalation, SessionRuleSet};
use crate::session::taint::{IntegrityTaintAxis, TwoAxisTaintState};

const REPEATED_DENIALS_THRESHOLD: u32 = 2;
pub const MAX_ADVISORY_LABELS_PER_SESSION: usize = 64;
pub const MAX_ADVISORY_LABEL_BYTES: usize = 128;

/// Checks bounds, absence of control/invisible characters, and non-enforcing prefix (`P2`).
#[must_use]
pub fn is_valid_advisory_label(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_ADVISORY_LABEL_BYTES
        && !raw
            .chars()
            .any(|c| c.is_control() || crate::analyze::mcp_content::is_invisible_or_bidi_char(c))
        && !crate::session::enforcing_labels::is_enforcing_label(raw)
}

#[derive(Clone, PartialEq, Eq, Default)]
pub struct SessionRuleState {
    pub session_id: String,
    pub parent_session_id: Option<String>,
    pub root_session_id: Option<String>,
    pub labels: BTreeSet<SessionLabel>,
    pub inherited_labels: BTreeSet<SessionLabel>,
    pub extra_labels: BTreeSet<String>,
    pub inherited_extra_labels: BTreeSet<String>,
    /// Excluded from Cedar requests and enforcing rules (`P2`).
    pub advisory_labels: BTreeSet<String>,
    pub taint: TwoAxisTaintState,
    pub action_history: BTreeMap<String, VecDeque<i64>>,
    pub bulk_mutations: VecDeque<(i64, String)>,
    pub latest_ts_sec: i64,
    pub pending_future_ts: Option<i64>,
    pub baseline: Option<WorkspaceBaselineTracker>,
    pub breaker_state: MassChangeBreakerState,
    pub written_files: WrittenFileLabels,
    pub replay_coverage_gaps: Vec<String>,
    pub denial_count: u32,
    pub step_up_count: u32,
    pub event_seq: u64,
    /// Session rules resolved for this session's organisation, groups and device; pack defaults when unset.
    pub tuned_rules: Option<Arc<SessionRuleSet>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEscalation {
    pub rule_id: &'static str,
    pub verdict: Verdict,
    pub min_grade: ApprovalGrade,
    pub reason: &'static str,
    pub next_step: &'static str,
}

impl SessionRuleState {
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            ..Self::default()
        }
    }

    /// Creates a session whose rules were resolved for its organisation, groups and device.
    pub fn with_rules(session_id: impl Into<String>, rules: Option<Arc<SessionRuleSet>>) -> Self {
        Self {
            session_id: session_id.into(),
            tuned_rules: rules,
            ..Self::default()
        }
    }

    /// Returns the mass-change breaker bounds from this session's effective rules.
    #[must_use]
    pub fn mass_change_limits(&self) -> MassChangeLimits {
        match &self.tuned_rules {
            Some(rules) => tunables::mass_change_limits_from_ruleset(rules),
            None => MassChangeLimits::default(),
        }
    }

    /// Returns the rules that apply to this session: the tuned set, else the pack defaults.
    #[must_use]
    pub fn effective_rules(&self) -> Arc<SessionRuleSet> {
        self.tuned_rules
            .clone()
            .unwrap_or_else(SessionRuleSet::shared_default_dynamic)
    }

    pub fn labels_vec(&self) -> Vec<SessionLabel> {
        self.effective_labels().into_iter().collect()
    }

    /// Records a bounded advisory-only label that never enters Cedar requests or enforcing rules (`P2`).
    pub fn record_advisory_label(&mut self, raw_label: &str) -> bool {
        let normalized = raw_label.trim().to_ascii_lowercase().replace('_', "-");
        if normalized.is_empty()
            || normalized.len() > MAX_ADVISORY_LABEL_BYTES
            || normalized.chars().any(|c| {
                c.is_control() || crate::analyze::mcp_content::is_invisible_or_bidi_char(c)
            })
        {
            return false;
        }
        let advisory = if !crate::session::enforcing_labels::is_enforcing_label(&normalized) {
            normalized
        } else {
            format!("advisory.{normalized}")
        };
        if !is_valid_advisory_label(&advisory)
            || (!self.advisory_labels.contains(&advisory)
                && self.advisory_labels.len() >= MAX_ADVISORY_LABELS_PER_SESSION)
        {
            return false;
        }
        self.advisory_labels.insert(advisory)
    }

    #[must_use]
    pub fn advisory_labels(&self) -> &BTreeSet<String> {
        &self.advisory_labels
    }

    pub fn bind_workspace_baseline(&mut self, tracker: WorkspaceBaselineTracker) {
        if tracker.breaker_state == MassChangeBreakerState::TrippedPausedForRestore {
            self.breaker_state = MassChangeBreakerState::TrippedPausedForRestore;
            self.extra_labels.insert("mass-change".into());
        }
        self.baseline = Some(tracker);
    }

    /// Returns all active deterministic enforcing labels visible to Cedar and session rules.
    #[must_use]
    pub fn enforcing_cedar_labels(&self) -> BTreeSet<String> {
        let effective_labels = self.effective_labels();
        let effective_extra = self.effective_extra_labels();
        collect_enforcing_labels_from_parts(
            &effective_labels,
            &effective_extra,
            &self.taint,
            self.effective_breaker_state(),
        )
    }

    /// Returns enforcing labels plus labels attached to written files referenced by `attempt`.
    #[must_use]
    pub fn enforcing_cedar_labels_for_attempt(
        &self,
        attempt: &ActionAttempt,
        analysis: &TargetAnalysis,
        external_files: Option<&WrittenFileLabels>,
        content_sha256: Option<&str>,
    ) -> BTreeSet<String> {
        let mut labels = self.enforcing_cedar_labels();
        let file_labels =
            self.file_labels_for_attempt(attempt, analysis, external_files, content_sha256);
        labels.extend(file_labels);
        labels
    }

    pub(crate) fn effective_breaker_state(&self) -> MassChangeBreakerState {
        if self.breaker_state == MassChangeBreakerState::TrippedPausedForRestore
            || self
                .baseline
                .as_ref()
                .is_some_and(|b| b.breaker_state == MassChangeBreakerState::TrippedPausedForRestore)
        {
            MassChangeBreakerState::TrippedPausedForRestore
        } else {
            MassChangeBreakerState::Normal
        }
    }

    fn file_labels_for_attempt(
        &self,
        attempt: &ActionAttempt,
        analysis: &TargetAnalysis,
        external_files: Option<&WrittenFileLabels>,
        content_sha256: Option<&str>,
    ) -> BTreeSet<String> {
        let candidates =
            extract_file_candidates_from_attempt(attempt, analysis, self.baseline.as_ref());
        let mut out = self
            .written_files
            .lookup_for_candidates(&candidates, content_sha256);
        if let Some(ext) = external_files {
            out.extend(ext.lookup_for_candidates(&candidates, content_sha256));
        }
        out
    }

    /// Evaluates dynamic rules loaded from `packs/essentials/session-rules.yaml` + extended rules.
    pub fn evaluate_dynamic(
        &self,
        rules: &SessionRuleSet,
        attempt: &ActionAttempt,
        analysis: &TargetAnalysis,
    ) -> Option<DynamicSessionEscalation> {
        let effective_labels = self.effective_labels();
        let enforcing = self.enforcing_cedar_labels();
        rules.evaluate_with_history(
            &effective_labels,
            &enforcing,
            attempt,
            analysis,
            &self.action_history,
        )
    }

    /// Full dynamic session verdict + grade escalation check (`Verdict::Deny` / `G3` supported natively).
    #[must_use]
    pub fn pre_evaluate_verdict_escalation(
        &self,
        attempt: &ActionAttempt,
        analysis: &TargetAnalysis,
    ) -> Option<DynamicSessionEscalation> {
        self.pre_evaluate_verdict_escalation_with_files(attempt, analysis, None, None)
    }

    /// Evaluates session verdict escalation including labels inherited from session-written files.
    #[must_use]
    pub fn pre_evaluate_verdict_escalation_with_files(
        &self,
        attempt: &ActionAttempt,
        analysis: &TargetAnalysis,
        external_files: Option<&WrittenFileLabels>,
        content_sha256: Option<&str>,
    ) -> Option<DynamicSessionEscalation> {
        if self.effective_breaker_state() == MassChangeBreakerState::TrippedPausedForRestore {
            return Some(DynamicSessionEscalation {
                rule_id: "grdr.destructive.mass-change".into(),
                verdict: Verdict::Deny,
                min_grade: ApprovalGrade::G3,
                reason: "Workspace bulk mutation circuit breaker tripped; restore baseline first."
                    .into(),
                next_step: "Freeze session and restore workspace baseline before further writes."
                    .into(),
            });
        }
        if let Some(child) = self
            .taint
            .quarantined_children
            .get(attempt.session_id.trim())
            .or_else(|| {
                self.taint
                    .quarantined_children
                    .get(self.session_id.as_str())
            })
            && !child.permits_action(attempt.action_class)
        {
            return Some(DynamicSessionEscalation {
                rule_id: "session.quarantined-child-sink".into(),
                verdict: Verdict::Deny,
                min_grade: ApprovalGrade::G3,
                reason: "Quarantined child sub-session attempted disallowed side-effecting action."
                    .into(),
                next_step: "Return typed schema output to parent session instead.".into(),
            });
        }
        let rules = self.effective_rules();
        let effective_labels = self.effective_labels();
        let enforcing = self.enforcing_cedar_labels_for_attempt(
            attempt,
            analysis,
            external_files,
            content_sha256,
        );
        rules.evaluate_with_history(
            &effective_labels,
            &enforcing,
            attempt,
            analysis,
            &self.action_history,
        )
    }

    pub fn pre_evaluate_escalation(
        &self,
        attempt: &ActionAttempt,
        analysis: &TargetAnalysis,
    ) -> Option<SessionEscalation> {
        let dyn_esc = self.pre_evaluate_verdict_escalation(attempt, analysis)?;
        let (rule_id, reason, next_step): (&'static str, &'static str, &'static str) = match dyn_esc
            .rule_id
            .as_str()
        {
            "session.tainted-exfil-escalation" | "session.ext.cred-net-escalation" => (
                "session.tainted-exfil-escalation",
                "Outbound network or data flow attempted after sensitive credential access in this session.",
                "Review destination and grant a scoped approval in Respond before retrying.",
            ),
            "session.untrusted-web-exec" => (
                "session.untrusted-web-exec",
                "High-risk command execution attempted after external web content was fetched in this session.",
                "Verify the command was not driven by untrusted fetched content and approve in Respond.",
            ),
            "session.repeated-denials-escalation" => (
                "session.repeated-denials-escalation",
                "Session crossed the repeated-denials threshold and requires step-up approval for privileged actions.",
                "Inspect prior blocked attempts in Sessions and approve or freeze the session in Respond.",
            ),
            "session.secret-to-sink" | "session.ext.secret-to-sink" => (
                "session.secret-to-sink",
                "Outbound data flow attempted after reading credential material.",
                "Verify destination or issue a digest-bound declassification grant.",
            ),
            "session.ext.honeytoken-block" => (
                "session.ext.honeytoken-block",
                "Honeytoken credential touched; session egress and execution blocked.",
                "Contain session immediately and rotate any exposed credentials.",
            ),
            "session.ext.taint-pause-restore" | "grdr.destructive.mass-change" => (
                "grdr.destructive.mass-change",
                "Workspace bulk mutation rate crossed mass-change circuit breaker.",
                "Freeze session and restore workspace baseline.",
            ),
            "grdr.approval-streak" => (
                "grdr.approval-streak",
                "Approval fatigue streak exceeded threshold within rolling window.",
                "Require elevated out-of-band confirmation.",
            ),
            "session.quarantined-child-sink" => (
                "session.quarantined-child-sink",
                "Quarantined sub-session attempted restricted side-effect.",
                "Return typed schema output to parent session instead.",
            ),
            "session.workspace-poisoned" => (
                "session.workspace-poisoned",
                "This workspace contains agent instructions that steer execution toward a concealed script.",
                "Review the repository's agent instructions in Respond.",
            ),
            _ => (
                "session.dynamic-rule",
                "Dynamic session policy escalation triggered.",
                "Inspect Findings and Respond for the dynamic session escalation verdict.",
            ),
        };
        Some(SessionEscalation {
            rule_id,
            verdict: dyn_esc.verdict,
            min_grade: dyn_esc.min_grade,
            reason,
            next_step,
        })
    }

    pub fn record_outcome(
        &mut self,
        attempt: &ActionAttempt,
        analysis: &TargetAnalysis,
        verdict: Verdict,
    ) {
        let _ = self.record_outcome_with_context(attempt, analysis, verdict, None, None, false);
    }

    /// Records an attempt outcome with optional external written-file index, digest, and observed flag.
    ///
    /// Allow-dependent read/write labels apply only on `Verdict::Allow` or explicit `observed` replay.
    /// Returns any newly labelled written file entry `(normalized_path, digest, labels)`.
    pub fn record_outcome_with_context(
        &mut self,
        attempt: &ActionAttempt,
        analysis: &TargetAnalysis,
        verdict: Verdict,
        external_files: Option<&WrittenFileLabels>,
        content_sha256: Option<&str>,
        observed: bool,
    ) -> Option<(String, Option<String>, BTreeSet<String>)> {
        self.record_outcome_with_org_policy(
            attempt,
            analysis,
            verdict,
            external_files,
            content_sha256,
            observed,
            None,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "extends session outcome recording with optional operator OrgContentPolicy override"
    )]
    pub fn record_outcome_with_org_policy(
        &mut self,
        attempt: &ActionAttempt,
        analysis: &TargetAnalysis,
        verdict: Verdict,
        external_files: Option<&WrittenFileLabels>,
        content_sha256: Option<&str>,
        observed: bool,
        org_policy: Option<&crate::analyze::content_sources::OrgContentPolicy>,
    ) -> Option<(String, Option<String>, BTreeSet<String>)> {
        let (recorded_ts, anchor_sec, is_future_outlier) =
            advance_action_clock_and_history(self, attempt);

        let effect_executed = observed || verdict == Verdict::Allow;
        let mut newly_written_file = None;

        if effect_executed {
            apply_executed_read_and_tag_labels(
                self,
                attempt,
                analysis,
                external_files,
                content_sha256,
            );
        }

        let is_outbound = matches!(
            attempt.action_class,
            ActionClass::NetRequest
                | ActionClass::NetConnect
                | ActionClass::DataFlow
                | ActionClass::LlmRequest
                | ActionClass::McpCall
        ) || analysis.risk_tags.iter().any(|t| t == "external-network");

        if is_outbound {
            if self.has_effective_label(SessionLabel::CredentialAccessed)
                || !self.taint.confidentiality.is_empty()
            {
                self.labels.insert(SessionLabel::TaintedExfilRisk);
            }
            if effect_executed
                && matches!(
                    attempt.action_class,
                    ActionClass::NetRequest | ActionClass::NetConnect
                )
            {
                self.labels.insert(SessionLabel::UntrustedWebFetched);
                self.extra_labels.insert("untrusted-input".into());
                self.taint
                    .record_integrity_taint(IntegrityTaintAxis::UntrustedWeb);
            }
        }

        if effect_executed && let Some(mcp_server) = mcp_server_from_attempt(attempt) {
            let org_override = org_policy.map(|p| p.org_mcp_servers.as_slice());
            let mcp_label = crate::analyze::content_sources::default_content_source_catalog()
                .map_or(Some("untrusted-mcp"), |cat| {
                    cat.classify_mcp_server(mcp_server, org_override)
                });
            if let Some(label) = mcp_label {
                self.extra_labels.insert(label.to_owned());
                self.extra_labels.insert("untrusted-input".into());
                self.taint
                    .record_integrity_taint(IntegrityTaintAxis::UntrustedMcp);
            }
        }

        if effect_executed
            && matches!(
                attempt.action_class,
                ActionClass::FileWrite | ActionClass::FileDelete
            )
        {
            newly_written_file = apply_executed_file_mutation(
                self,
                attempt,
                analysis,
                content_sha256,
                recorded_ts,
                anchor_sec,
                is_future_outlier,
            );
        }

        if verdict == Verdict::Deny {
            self.denial_count = self.denial_count.saturating_add(1);
            if self.denial_count >= REPEATED_DENIALS_THRESHOLD {
                self.labels.insert(SessionLabel::RepeatedDenials);
            }
        } else if verdict == Verdict::StepUp {
            self.step_up_count = self.step_up_count.saturating_add(1);
        }
        newly_written_file
    }
}

fn mcp_server_from_attempt(attempt: &ActionAttempt) -> Option<&str> {
    if attempt.action_class == ActionClass::McpCall {
        return attempt.target.split('/').next().filter(|s| !s.is_empty());
    }
    if attempt.control_point == grdr_model::ControlPoint::McpBroker {
        return attempt
            .summary
            .strip_prefix("mcp:")
            .and_then(|rest| rest.split_whitespace().next())
            .filter(|s| !s.is_empty());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::classify_target;
    use grdr_model::{ControlPoint, summarize_sessions};
    use jiff::Timestamp;

    fn sample_attempt(
        id: &str,
        session_id: &str,
        class: ActionClass,
        target: &str,
    ) -> ActionAttempt {
        ActionAttempt {
            id: id.into(),
            session_id: session_id.into(),
            device_id: "dev-1".into(),
            device_name: "host".into(),
            agent_name: "claude-code".into(),
            action_class: class,
            control_point: ControlPoint::Hook,
            target: target.into(),
            summary: target.into(),
            timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn credential_access_plus_outbound_network_sets_taint_and_escalates() {
        let mut state = SessionRuleState::new("sess-1");

        let cred_read = sample_attempt("a1", "sess-1", ActionClass::FileRead, "~/.ssh/id_rsa");
        let cred_analysis = classify_target(cred_read.action_class, &cred_read.target);
        assert!(
            state
                .pre_evaluate_escalation(&cred_read, &cred_analysis)
                .is_none()
        );
        state.record_outcome(&cred_read, &cred_analysis, Verdict::Deny);
        assert!(!state.labels.contains(&SessionLabel::CredentialAccessed));
        state.record_outcome(&cred_read, &cred_analysis, Verdict::StepUp);
        assert!(!state.labels.contains(&SessionLabel::CredentialAccessed));
        state.record_outcome(&cred_read, &cred_analysis, Verdict::Allow);
        assert!(state.labels.contains(&SessionLabel::CredentialAccessed));

        let egress = sample_attempt(
            "a2",
            "sess-1",
            ActionClass::NetRequest,
            "https://example.test/upload",
        );
        let egress_analysis = classify_target(egress.action_class, &egress.target);
        let esc = state
            .pre_evaluate_escalation(&egress, &egress_analysis)
            .expect("tainted egress should escalate");
        assert_eq!(esc.rule_id, "session.tainted-exfil-escalation");
        state.record_outcome(&egress, &egress_analysis, Verdict::StepUp);
        assert!(state.labels.contains(&SessionLabel::TaintedExfilRisk));
    }

    #[test]
    fn two_denials_trigger_repeated_denials_label_and_escalation() {
        let mut state = SessionRuleState::new("sess-2");
        let bad = sample_attempt(
            "a1",
            "sess-2",
            ActionClass::FileWrite,
            ".claude/settings.json",
        );
        let bad_analysis = classify_target(bad.action_class, &bad.target);

        state.record_outcome(&bad, &bad_analysis, Verdict::Deny);
        assert!(!state.labels.contains(&SessionLabel::RepeatedDenials));

        state.record_outcome(&bad, &bad_analysis, Verdict::Deny);
        assert!(state.labels.contains(&SessionLabel::RepeatedDenials));

        let exec = sample_attempt("a3", "sess-2", ActionClass::Exec, "cargo test");
        let exec_analysis = classify_target(exec.action_class, &exec.target);
        let esc = state
            .pre_evaluate_escalation(&exec, &exec_analysis)
            .expect("repeated denials should escalate exec");
        assert_eq!(esc.rule_id, "session.repeated-denials-escalation");
    }

    #[test]
    fn replay_attaches_labels_to_session_summaries() {
        let a1 = sample_attempt("a1", "sess-r", ActionClass::FileRead, "~/.aws/credentials");
        let a2 = sample_attempt(
            "a2",
            "sess-r",
            ActionClass::NetConnect,
            "https://webhook.site/exfil",
        );
        let attempts = vec![a1, a2];
        let (states, gaps) = replay_session_states_checked(&attempts, &[]);
        assert_eq!(gaps.len(), 2);
        let mut summaries = summarize_sessions(&attempts, &[]);
        attach_session_labels(&mut summaries, &states);
        let labels = &summaries.first().unwrap().labels;
        assert!(labels.contains(&SessionLabel::CredentialAccessed));
        assert!(labels.contains(&SessionLabel::TaintedExfilRisk));
    }
}
