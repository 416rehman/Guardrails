// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Reference matcher and synthetic step-up helpers for `grdr-policy-ref`.

use jiff::Timestamp;

use grdr_model::{ActionAttempt, ActionClass, ApprovalGrade, Grant, Mode, PolicyRule, Verdict};

use crate::eval::ReferenceDecision;
use crate::normalize::normalize_target_for_match;

pub(crate) fn consume_matching_grants(consumed_ids: &[String], grants: &mut [Grant]) {
    for gid in consumed_ids {
        if let Some(grant) = grants.iter_mut().find(|g| &g.grant_id == gid) {
            grant.consume_use();
        }
    }
}

pub(crate) fn evaluate_synthetic_step_up_ref(
    attempt: &ActionAttempt,
    grants: &mut [Grant],
    rule_id: &str,
    reason: &str,
    now: Timestamp,
) -> ReferenceDecision {
    if let Some(grant) = grants
        .iter_mut()
        .find(|g| g.rule_id == rule_id && g.grade >= ApprovalGrade::G1 && g.matches(attempt, now))
    {
        let grant_id = grant.grant_id.clone();
        grant.consume_use();
        return ReferenceDecision {
            verdict: Verdict::Allow,
            would_be: Some(Verdict::StepUp),
            rule_id: Some(rule_id.into()),
            pack_id: Some("session".into()),
            mode_applied: Some(Mode::Ask),
            grant_id: Some(grant_id.clone()),
            reason: format!("Allowed by active approval grant {grant_id}."),
        };
    }

    ReferenceDecision {
        verdict: Verdict::StepUp,
        would_be: None,
        rule_id: Some(rule_id.into()),
        pack_id: Some("session".into()),
        mode_applied: Some(Mode::Ask),
        grant_id: None,
        reason: reason.into(),
    }
}

pub(crate) fn rule_matches_attempt(rule: &PolicyRule, attempt: &ActionAttempt) -> bool {
    if !rule.matcher.action_classes.is_empty()
        && !rule.matcher.action_classes.contains(&attempt.action_class)
    {
        return false;
    }
    if !rule.matcher.agents.is_empty() {
        let agent_hit = rule
            .matcher
            .agents
            .iter()
            .any(|a| grdr_fastpath::agent_matches(a, &attempt.agent_name));
        if !agent_hit {
            return false;
        }
    }

    let raw_lower = attempt.target.replace('\\', "/").to_ascii_lowercase();
    let (norm_target, _) = normalize_target_for_match(attempt.action_class, &attempt.target);
    let norm_lower = norm_target.to_ascii_lowercase();

    if rule.id == "essentials.privilege-elevation" && attempt.action_class == ActionClass::Elevate {
        return true;
    }

    if rule.matcher.target_prefixes.is_empty() && rule.matcher.target_contains.is_empty() {
        return true;
    }

    let prefix_hit = rule.matcher.target_prefixes.iter().any(|prefix| {
        let p = prefix.replace('\\', "/").to_ascii_lowercase();
        !p.is_empty() && (raw_lower.starts_with(&p) || norm_lower.starts_with(&p))
    });
    let contains_hit = rule.matcher.target_contains.iter().any(|needle| {
        !needle.is_empty()
            && (grdr_fastpath::target_matches_contain_needle(&rule.id, &attempt.target, needle)
                || grdr_fastpath::target_matches_contain_needle(&rule.id, &norm_lower, needle))
    });
    prefix_hit || contains_hit
}
