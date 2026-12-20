// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The floor patterns a policy rule lowers to, read by every floor compiler (`docs/design/12`).

use crate::policy::PolicyRule;

/// One floor row's match on a target, borrowed from the rule that declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorPattern<'a> {
    Contains(&'a str),
    Prefix(&'a str),
    Any,
}

impl PolicyRule {
    /// The patterns this rule's floor rows match: its non-blank substrings, then its non-blank
    /// prefixes. A rule with neither covers its whole action class unless a Cedar body decides
    /// it, and then no floor row stands in for the engine.
    #[must_use]
    pub fn floor_patterns(&self) -> Vec<FloorPattern<'_>> {
        let contains = non_blank(&self.matcher.target_contains).map(FloorPattern::Contains);
        let prefixes = non_blank(&self.matcher.target_prefixes).map(FloorPattern::Prefix);
        let mut patterns: Vec<FloorPattern<'_>> = contains.chain(prefixes).collect();
        let cedar_backed = self.cedar.as_deref().is_some_and(|c| !c.trim().is_empty());
        if patterns.is_empty() && !cedar_backed {
            patterns.push(FloorPattern::Any);
        }
        patterns
    }
}

fn non_blank(patterns: &[String]) -> impl Iterator<Item = &str> {
    patterns
        .iter()
        .map(String::as_str)
        .filter(|pattern| !pattern.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ActionClass, ApprovalGrade, Mode};
    use crate::policy::RuleMatch;

    fn rule(contains: &[&str], prefixes: &[&str], cedar: Option<&str>) -> PolicyRule {
        PolicyRule {
            id: "r".into(),
            title: String::new(),
            description: String::new(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G1,
            enabled: true,
            locked: true,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::Exec],
                target_prefixes: prefixes.iter().map(|p| (*p).to_owned()).collect(),
                target_contains: contains.iter().map(|p| (*p).to_owned()).collect(),
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: String::new(),
            cedar: cedar.map(str::to_owned),
        }
    }

    #[test]
    fn patterns_list_substrings_then_prefixes_and_skip_blanks() {
        assert_eq!(
            rule(&["a", " ", "b"], &["", "/p"], None).floor_patterns(),
            [
                FloorPattern::Contains("a"),
                FloorPattern::Contains("b"),
                FloorPattern::Prefix("/p"),
            ]
        );
    }

    #[test]
    fn a_matcher_rule_without_patterns_covers_its_class() {
        assert_eq!(
            rule(&[" "], &[], None).floor_patterns(),
            [FloorPattern::Any]
        );
    }

    #[test]
    fn a_cedar_rule_without_patterns_has_no_floor_row() {
        assert!(
            rule(&[], &[], Some("forbid (principal, action, resource);"))
                .floor_patterns()
                .is_empty()
        );
        assert_eq!(
            rule(&[], &[], Some("  ")).floor_patterns(),
            [FloorPattern::Any]
        );
    }
}
