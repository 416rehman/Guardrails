// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Table-free reference evaluator over PolicyPack, Grant, ContainmentRecord, and ActionAttempt.

use std::cmp::Reverse;
use std::collections::BTreeSet;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_model::{
    ActionAttempt, ActionClass, CommandParseStatus, ContainmentRecord, Grant, Mode, PolicyPack,
    PolicyRule, SessionLabel, Verdict, blocking_for,
};

use crate::cedar_stub::{
    grant_satisfies_rule_ref, rule_approver, rule_effective_min_grade, rule_effective_mode,
    rule_is_final, validate_inline_cedar_stub,
};
use crate::eval_match::{
    consume_matching_grants, evaluate_synthetic_step_up_ref, rule_matches_attempt,
};
use crate::normalize::{TargetSignals, analyze_attempt_signals, normalize_target_for_match};

const REPEATED_DENIALS_THRESHOLD: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceDecision {
    pub verdict: Verdict,
    pub would_be: Option<Verdict>,
    pub rule_id: Option<String>,
    pub pack_id: Option<String>,
    pub mode_applied: Option<Mode>,
    pub grant_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefSessionState {
    pub session_id: String,
    pub labels: BTreeSet<SessionLabel>,
    pub denial_count: u32,
    pub step_up_count: u32,
    pub event_seq: u64,
}

struct RuleMatchCandidate<'a> {
    pack_id: &'a str,
    rule: &'a PolicyRule,
}

impl RefSessionState {
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            labels: BTreeSet::new(),
            denial_count: 0,
            step_up_count: 0,
            event_seq: 0,
        }
    }

    fn pre_evaluate_escalation(
        &self,
        attempt: &ActionAttempt,
        signals: &TargetSignals,
    ) -> Option<(&'static str, &'static str)> {
        let is_outbound = matches!(
            attempt.action_class,
            ActionClass::NetRequest | ActionClass::NetConnect | ActionClass::DataFlow
        ) || signals.external_network;

        if self.labels.contains(&SessionLabel::CredentialAccessed) && is_outbound {
            return Some((
                "session.ext.cred-net-escalation",
                "Outbound network connection attempted after sensitive credential access in this session.",
            ));
        }
        if self.labels.contains(&SessionLabel::UntrustedWebFetched)
            && matches!(
                attempt.action_class,
                ActionClass::Exec | ActionClass::Elevate
            )
            && signals.risk_score >= 45
        {
            return Some((
                "session.untrusted-web-exec",
                "High-risk command execution attempted after external web content was fetched in this session.",
            ));
        }
        if self.labels.contains(&SessionLabel::RepeatedDenials)
            && matches!(
                attempt.action_class,
                ActionClass::Exec | ActionClass::Elevate | ActionClass::FileDelete
            )
        {
            return Some((
                "session.repeated-denials-escalation",
                "Session crossed the repeated-denials threshold and requires step-up approval for privileged actions.",
            ));
        }
        None
    }

    fn record_outcome(
        &mut self,
        attempt: &ActionAttempt,
        signals: &TargetSignals,
        verdict: Verdict,
    ) {
        self.event_seq = self.event_seq.saturating_add(1);

        if verdict == Verdict::Allow
            && (attempt.action_class == ActionClass::CredUse || signals.sensitive_credential)
        {
            self.labels.insert(SessionLabel::CredentialAccessed);
        }

        let is_outbound = matches!(
            attempt.action_class,
            ActionClass::NetRequest | ActionClass::NetConnect | ActionClass::DataFlow
        ) || signals.external_network;

        if is_outbound {
            if self.labels.contains(&SessionLabel::CredentialAccessed) {
                self.labels.insert(SessionLabel::TaintedExfilRisk);
            }
            if verdict == Verdict::Allow
                && matches!(
                    attempt.action_class,
                    ActionClass::NetRequest | ActionClass::NetConnect
                )
            {
                self.labels.insert(SessionLabel::UntrustedWebFetched);
            }
        }

        if verdict == Verdict::Deny {
            self.denial_count = self.denial_count.saturating_add(1);
            if self.denial_count >= REPEATED_DENIALS_THRESHOLD {
                self.labels.insert(SessionLabel::RepeatedDenials);
            }
        } else if verdict == Verdict::StepUp {
            self.step_up_count = self.step_up_count.saturating_add(1);
        }
    }
}

pub fn evaluate_ref(
    attempt: &ActionAttempt,
    packs: &[PolicyPack],
    grants: &[Grant],
    containments: &[ContainmentRecord],
    now: Timestamp,
) -> ReferenceDecision {
    evaluate_ref_with_lifted(attempt, packs, grants, containments, now).0
}

fn evaluate_ref_with_lifted(
    attempt: &ActionAttempt,
    packs: &[PolicyPack],
    grants: &[Grant],
    containments: &[ContainmentRecord],
    now: Timestamp,
) -> (ReferenceDecision, Vec<String>) {
    for pack in packs {
        for rule in &pack.rules {
            if rule.enabled
                && let Some(cedar) = rule.cedar.as_deref()
                && !cedar.trim().is_empty()
                && !validate_inline_cedar_stub(cedar)
            {
                return (
                    ReferenceDecision {
                        verdict: Verdict::Deny,
                        would_be: None,
                        rule_id: Some("policy.compile-error".into()),
                        pack_id: Some("system".into()),
                        mode_applied: Some(Mode::Block),
                        grant_id: None,
                        reason: format!(
                            "Policy rule `{}` failed inline Cedar syntax validation.",
                            rule.id
                        ),
                    },
                    Vec::new(),
                );
            }
        }
    }

    if blocking_for(containments, &attempt.session_id, &attempt.device_id, now).is_some() {
        return (
            ReferenceDecision {
                verdict: Verdict::Deny,
                would_be: None,
                rule_id: Some("system.kill-switch".into()),
                pack_id: Some("system".into()),
                mode_applied: Some(Mode::Block),
                grant_id: None,
                reason: "Kill switch or freeze active for session/device.".into(),
            },
            Vec::new(),
        );
    }

    let mut enforced_hits: Vec<(Mode, RuleMatchCandidate<'_>)> = Vec::new();
    let mut watch_hits: Vec<RuleMatchCandidate<'_>> = Vec::new();

    for pack in packs {
        for rule in &pack.rules {
            let eff_mode = rule_effective_mode(rule);
            if !rule.enabled || eff_mode == Mode::Off || !rule_matches_attempt(rule, attempt) {
                continue;
            }
            match eff_mode {
                Mode::Watch => watch_hits.push(RuleMatchCandidate {
                    pack_id: &pack.id,
                    rule,
                }),
                Mode::Ask | Mode::Block => enforced_hits.push((
                    eff_mode,
                    RuleMatchCandidate {
                        pack_id: &pack.id,
                        rule,
                    },
                )),
                Mode::Off => {}
            }
        }
    }

    let mut match_attempt = attempt.clone();
    if !matches!(
        attempt.action_class,
        ActionClass::FileRead
            | ActionClass::FileWrite
            | ActionClass::FileDelete
            | ActionClass::ConfigChange
    ) {
        let (norm_target, _) = normalize_target_for_match(attempt.action_class, &attempt.target);
        if !norm_target.is_empty() {
            match_attempt.target = norm_target;
        }
    }

    let mut blocking_hits: Vec<(Mode, RuleMatchCandidate<'_>)> = Vec::new();
    let mut lifted_hits: Vec<(Mode, RuleMatchCandidate<'_>, &Grant)> = Vec::new();

    for (eff_mode, cand) in enforced_hits {
        let is_final = rule_is_final(cand.rule);
        let eff_grade = rule_effective_min_grade(cand.rule);
        let approver = rule_approver(cand.rule);
        let liftable = !is_final && (eff_mode == Mode::Ask || eff_mode == Mode::Block);
        let matching_grant = if liftable {
            grants.iter().find(|g| {
                g.rule_id == cand.rule.id
                    && grant_satisfies_rule_ref(eff_mode, eff_grade, is_final, &approver, g)
                    && g.matches(&match_attempt, now)
            })
        } else {
            None
        };
        if let Some(grant) = matching_grant {
            lifted_hits.push((eff_mode, cand, grant));
        } else {
            blocking_hits.push((eff_mode, cand));
        }
    }

    blocking_hits.sort_by(|(ma, ca), (mb, cb)| {
        Reverse(*ma)
            .cmp(&Reverse(*mb))
            .then_with(|| ca.rule.id.cmp(&cb.rule.id))
    });
    if let Some((eff_mode, top)) = blocking_hits.first() {
        let verdict = if *eff_mode == Mode::Block {
            Verdict::Deny
        } else {
            Verdict::StepUp
        };
        return (
            ReferenceDecision {
                verdict,
                would_be: None,
                rule_id: Some(top.rule.id.clone()),
                pack_id: Some(top.pack_id.to_owned()),
                mode_applied: Some(*eff_mode),
                grant_id: None,
                reason: top.rule.reason_template.clone(),
            },
            Vec::new(),
        );
    }

    lifted_hits.sort_by(|(ma, ca, _), (mb, cb, _)| {
        Reverse(*ma)
            .cmp(&Reverse(*mb))
            .then_with(|| ca.rule.id.cmp(&cb.rule.id))
    });
    if let Some((eff_mode, top, grant)) = lifted_hits.first() {
        let mut consumed = Vec::new();
        for (_, _, g) in &lifted_hits {
            if !consumed.contains(&g.grant_id) {
                consumed.push(g.grant_id.clone());
            }
        }
        return (
            ReferenceDecision {
                verdict: Verdict::Allow,
                would_be: Some(Verdict::StepUp),
                rule_id: Some(top.rule.id.clone()),
                pack_id: Some(top.pack_id.to_owned()),
                mode_applied: Some(*eff_mode),
                grant_id: Some(grant.grant_id.clone()),
                reason: format!("Allowed by active approval grant {}.", grant.grant_id),
            },
            consumed,
        );
    }

    watch_hits.sort_by(|a, b| a.rule.id.cmp(&b.rule.id));
    if let Some(watch) = watch_hits.first() {
        return (
            ReferenceDecision {
                verdict: Verdict::Allow,
                would_be: Some(Verdict::StepUp),
                rule_id: Some(watch.rule.id.clone()),
                pack_id: Some(watch.pack_id.to_owned()),
                mode_applied: Some(Mode::Watch),
                grant_id: None,
                reason: watch.rule.reason_template.clone(),
            },
            Vec::new(),
        );
    }

    (
        ReferenceDecision {
            verdict: Verdict::Allow,
            would_be: None,
            rule_id: None,
            pack_id: None,
            mode_applied: None,
            grant_id: None,
            reason: "No policy rule restricted this action.".into(),
        },
        Vec::new(),
    )
}

pub fn evaluate_ref_mut(
    attempt: &ActionAttempt,
    packs: &[PolicyPack],
    grants: &mut [Grant],
    containments: &[ContainmentRecord],
    now: Timestamp,
) -> ReferenceDecision {
    let (decision, consumed) = evaluate_ref_with_lifted(attempt, packs, grants, containments, now);
    consume_matching_grants(&consumed, grants);
    decision
}

pub fn evaluate_ref_with_session(
    attempt: &ActionAttempt,
    packs: &[PolicyPack],
    grants: &mut [Grant],
    containments: &[ContainmentRecord],
    session_state: &mut RefSessionState,
    now: Timestamp,
) -> ReferenceDecision {
    let signals = analyze_attempt_signals(attempt);
    if signals.command_status == CommandParseStatus::Malformed {
        let decision = ReferenceDecision {
            verdict: Verdict::Deny,
            would_be: None,
            rule_id: Some("session.malformed-command".into()),
            pack_id: Some("session".into()),
            mode_applied: Some(Mode::Block),
            grant_id: None,
            reason:
                "Malformed command syntax (unclosed quote or trailing escape) blocked by normalizer."
                    .into(),
        };
        session_state.record_outcome(attempt, &signals, decision.verdict);
        return decision;
    }

    let (mut decision, consumed) =
        evaluate_ref_with_lifted(attempt, packs, grants, containments, now);
    consume_matching_grants(&consumed, grants);

    if decision.verdict == Verdict::Allow {
        let (norm_synthetic, _) = normalize_target_for_match(attempt.action_class, &attempt.target);
        let mut synth_attempt = attempt.clone();
        if !matches!(
            attempt.action_class,
            ActionClass::FileRead
                | ActionClass::FileWrite
                | ActionClass::FileDelete
                | ActionClass::ConfigChange
        ) && !norm_synthetic.is_empty()
        {
            synth_attempt.target = norm_synthetic;
        }
        if signals.command_status == CommandParseStatus::Unresolved {
            decision = evaluate_synthetic_step_up_ref(
                &synth_attempt,
                grants,
                "session.opaque-command",
                "Opaque shell construct (subshell, backtick, or encoded command) requires approval.",
                now,
            );
        } else if let Some((rule_id, reason)) =
            session_state.pre_evaluate_escalation(attempt, &signals)
        {
            decision = evaluate_synthetic_step_up_ref(&synth_attempt, grants, rule_id, reason, now);
        }
    }

    session_state.record_outcome(attempt, &signals, decision.verdict);
    decision
}
