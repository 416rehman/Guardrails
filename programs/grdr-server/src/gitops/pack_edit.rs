// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Edits to a candidate copy of the policy packs, one operation at a time.

use std::collections::BTreeMap;

use grdr_core::policy::declared_read_paths_for_cedar;
use grdr_model::{Mode, PolicyPack, PolicyRule};

pub(super) fn index_pack_rules(
    packs: &[PolicyPack],
    pack_id: &str,
) -> BTreeMap<String, PolicyRule> {
    let mut map = BTreeMap::new();
    for pack in packs {
        if pack.id == pack_id {
            for rule in &pack.rules {
                map.insert(rule.id.clone(), rule.clone());
            }
        }
    }
    map
}

pub(super) fn upsert_rule_into_packs(packs: &mut Vec<PolicyPack>, pack_id: &str, rule: PolicyRule) {
    if let Some(pack) = packs.iter_mut().find(|p| p.id == pack_id) {
        if let Some(slot) = pack.rules.iter_mut().find(|r| r.id == rule.id) {
            *slot = rule;
        } else {
            pack.rules.push(rule);
        }
        return;
    }
    let declared_reads = rule
        .cedar
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|cedar| declared_read_paths_for_cedar(pack_id, &rule.id, cedar).ok())
        .unwrap_or_default();
    packs.push(PolicyPack {
        id: pack_id.to_owned(),
        name: pack_id.to_owned(),
        description: "GitOps managed policy pack".into(),
        version: "1.0.0".into(),
        channel: "gitops".into(),
        rules: vec![rule],
        declared_reads,
        key_id: None,
        signature: None,
    });
}

pub(super) fn set_rule_mode(packs: &mut [PolicyPack], rule_id: &str, mode: Mode) {
    for pack in packs {
        for rule in &mut pack.rules {
            if rule.id == rule_id {
                rule.mode = mode;
            }
        }
    }
}

pub(super) fn delete_rule_from_packs(packs: &mut [PolicyPack], rule_id: &str) {
    for pack in packs {
        pack.rules.retain(|r| r.id != rule_id);
    }
}

pub(super) fn replace_pack(packs: &mut Vec<PolicyPack>, replacement: PolicyPack) {
    if let Some(slot) = packs.iter_mut().find(|p| p.id == replacement.id) {
        *slot = replacement;
    } else {
        packs.push(replacement);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_core::policy::{CompileOptions, compile_packs_with_options};
    use grdr_model::{ApprovalGrade, KillSwitchState, RuleMatch};
    use jiff::Timestamp;
    use std::collections::BTreeSet;

    const CEDAR_READING_CLASSES: &str = r#"forbid(principal, action == Grdr::Action::"file.read", resource) when { resource.classes.contains("secret") };"#;

    fn sample_rule(cedar: Option<&str>) -> PolicyRule {
        PolicyRule {
            id: "rule-secret-read".into(),
            title: "Secret read".into(),
            description: "Block secret reads".into(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G1,
            enabled: true,
            locked: false,
            matcher: RuleMatch {
                action_classes: Vec::new(),
                target_prefixes: Vec::new(),
                target_contains: Vec::new(),
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "blocked".into(),
            cedar: cedar.map(str::to_owned),
        }
    }

    #[test]
    fn upsert_rule_derives_declared_reads_for_new_pack_and_compiles() {
        let mut packs = Vec::new();
        upsert_rule_into_packs(
            &mut packs,
            "org-new",
            sample_rule(Some(CEDAR_READING_CLASSES)),
        );
        assert_eq!(packs.len(), 1);
        assert_eq!(
            packs[0].declared_reads,
            BTreeSet::from(["resource.classes".to_owned()])
        );
        compile_packs_with_options(
            &packs,
            &KillSwitchState::Inactive,
            "sess-1",
            "dev-1",
            &CompileOptions::default(),
            Timestamp::UNIX_EPOCH,
        )
        .expect("new gitops pack should compile with derived declared_reads");
    }

    #[test]
    fn upsert_rule_never_expands_existing_pack_declared_reads() {
        let mut packs = vec![PolicyPack {
            id: "org-existing".into(),
            name: "Existing".into(),
            description: "Existing pack".into(),
            version: "1.0.0".into(),
            channel: "org".into(),
            rules: Vec::new(),
            declared_reads: BTreeSet::new(),
            key_id: None,
            signature: None,
        }];
        upsert_rule_into_packs(
            &mut packs,
            "org-existing",
            sample_rule(Some(CEDAR_READING_CLASSES)),
        );
        assert!(packs[0].declared_reads.is_empty());
        let err = compile_packs_with_options(
            &packs,
            &KillSwitchState::Inactive,
            "sess-1",
            "dev-1",
            &CompileOptions::default(),
            Timestamp::UNIX_EPOCH,
        )
        .expect_err("existing pack without declared_reads must fail closed");
        assert!(err.to_string().contains("GRDR-POL-0004"), "{err}");
    }

    #[test]
    fn upsert_rule_with_invalid_cedar_sets_empty_declared_reads() {
        let mut packs = Vec::new();
        upsert_rule_into_packs(
            &mut packs,
            "org-bad",
            sample_rule(Some("permit(principal, action, resource);")),
        );
        assert!(packs[0].declared_reads.is_empty());
    }
}
