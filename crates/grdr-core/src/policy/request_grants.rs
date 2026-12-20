// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Grant matching and skill-attribute test helpers for `policy::request`.

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::{ActionAttempt, ActionClass, ApprovalGrade, Grant, Mode};
use jiff::Timestamp;

use super::compiler::CompiledRuleMeta;
use crate::analyze::normalize_attempt_target;

pub(super) fn collect_matching_grants(
    attempt: &ActionAttempt,
    active_rules: &[CompiledRuleMeta],
    grants: &[Grant],
    eligible_grant_ids: Option<&BTreeSet<String>>,
    now: Timestamp,
) -> (BTreeSet<String>, BTreeMap<String, String>) {
    let normalized_target = if matches!(
        attempt.action_class,
        ActionClass::FileRead
            | ActionClass::FileWrite
            | ActionClass::FileDelete
            | ActionClass::ConfigChange
    ) {
        String::new()
    } else {
        normalize_attempt_target(attempt.action_class, &attempt.target).0
    };
    let match_target = if normalized_target.is_empty() {
        &attempt.target
    } else {
        &normalized_target
    };

    let mut granted_rule_ids = BTreeSet::new();
    let mut lifted = BTreeMap::new();
    for rule_meta in active_rules {
        if !matches!(rule_meta.mode, Mode::Ask | Mode::Block) {
            continue;
        }
        if let Some(grant) = grants.iter().find(|g| {
            g.rule_id == rule_meta.rule_id
                && eligible_grant_ids.is_none_or(|ids| ids.contains(&g.grant_id))
                && grant_satisfies_rule(rule_meta, g)
                && g.matches_with_normalized_target(attempt, match_target, now)
        }) {
            granted_rule_ids.insert(rule_meta.rule_id.clone());
            lifted.insert(rule_meta.rule_id.clone(), grant.grant_id.clone());
        }
    }
    (granted_rule_ids, lifted)
}

fn grant_satisfies_rule(rule: &CompiledRuleMeta, grant: &Grant) -> bool {
    if rule.is_final || grant.grade < rule.min_grade {
        return false;
    }
    if rule.mode == Mode::Block
        && (grant.grade < ApprovalGrade::G1 || !grant.has_exception_approver())
    {
        return false;
    }
    rule.approver == "self"
        || grant
            .approver_kind()
            .is_some_and(|kind| kind.eq_ignore_ascii_case(&rule.approver))
}

#[cfg(test)]
mod tests {
    use super::super::request::SkillRequestMeta;
    use super::*;
    use grdr_model::{ArtifactEntry, ArtifactKind, ArtifactRiskFlag, ArtifactScope};

    #[test]
    fn scan_incomplete_artifact_is_treated_as_unpinned() {
        let entry = ArtifactEntry {
            id: "skl_test".into(),
            name: "big".into(),
            kind: ArtifactKind::Skill,
            kind_other: None,
            scope: ArtifactScope::User,
            source_agent: "Claude Code".into(),
            source_agents: vec!["Claude Code".into()],
            path: "/home/u/.claude/skills/big".into(),
            content_digest: "deadbeef".into(),
            file_count: 10,
            total_bytes: 1024,
            usage_count: 0,
            pinned: true,
            risk_flags: vec![ArtifactRiskFlag::ScanIncomplete],
            device_id: "dev-1".into(),
            device_name: "host-1".into(),
            user_id: None,
            parent_id: None,
            version: None,
            source_marketplace: None,
            enabled: None,
            link_target: None,
            detected_at: Timestamp::UNIX_EPOCH,
        };
        let meta = SkillRequestMeta::from_artifact(&entry);
        assert!(!meta.digest_pinned);
        assert!(meta.classes.contains("scan-incomplete"));
    }
}
