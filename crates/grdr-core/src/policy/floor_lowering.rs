// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Lowers the class vocabulary of a `@final` forbid rule to the paths and flags of the pack lists
//! (`packs/*/lists/*.yaml`), so the floor tables and the compile-down fragments read the same
//! static patterns as the rule's Cedar body (`docs/design/12`, `D-02`, `D-12`, `P14`).
//!
//! Only a condition made of list terms lowers. A conjunction, a session fact or a term no list
//! defines lowers to nothing, and the engine alone decides it.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::str::FromStr;

use cedar_policy::{Effect, PolicySet};
use grdr_model::{FloorPattern, PolicyRule, RuleMatch};

use super::compile_down_render::parse_when_unless_bodies;
use super::lint_scan::cedar_body_slice;
use crate::analyze::pack_lists::{
    ProtectedPathCatalog, SignalPatternCatalog, default_protected_path_catalog,
    default_signal_pattern_catalog,
};

const CLASS_SUBJECT: &str = "resource.classes";
const FACT_SUBJECT: &str = "context.facts";
const COMMAND_CLASS_SUBJECT: &str = "context.command.classes";

/// One list term a Cedar condition tests: `resource.classes.contains("agent-control")`.
#[derive(Debug, PartialEq, Eq)]
struct ListTerm<'a> {
    subject: &'a str,
    term: &'a str,
}

struct Vocabulary<'a> {
    paths: &'a ProtectedPathCatalog,
    signals: &'a SignalPatternCatalog,
}

/// The substring patterns the `when` condition of a `@final` forbid rule lowers to; empty when the
/// rule is not a plain final forbid or none of its disjuncts is a list term.
pub(super) fn lower_final_rule_patterns(cedar: &str) -> Vec<String> {
    let (Ok(paths), Ok(signals)) = (
        default_protected_path_catalog(),
        default_signal_pattern_catalog(),
    ) else {
        return Vec::new();
    };
    let Some(when) = final_forbid_when_condition(cedar) else {
        return Vec::new();
    };
    let vocabulary = Vocabulary { paths, signals };
    let mut seen = BTreeSet::new();
    split_disjuncts(&when)
        .into_iter()
        .filter_map(parse_list_terms)
        .flatten()
        .flat_map(|term| vocabulary.patterns(&term))
        .filter(|pattern| seen.insert(pattern.clone()))
        .collect()
}

/// `rule` with the patterns of its Cedar list terms when it declares none itself, so a floor table
/// or a native fragment built from it reads the pack lists. The pack keeps its declared matcher.
pub(crate) fn with_lowered_patterns(rule: &PolicyRule) -> Cow<'_, PolicyRule> {
    let declares_patterns = rule
        .floor_patterns()
        .iter()
        .any(|pattern| !matches!(pattern, FloorPattern::Any));
    let Some(cedar) = rule.cedar.as_deref().filter(|_| !declares_patterns) else {
        return Cow::Borrowed(rule);
    };
    let patterns = lower_final_rule_patterns(cedar);
    if patterns.is_empty() {
        return Cow::Borrowed(rule);
    }
    let mut lowered = rule.clone();
    lowered.matcher.target_contains = patterns;
    Cow::Owned(lowered)
}

/// Whether some disjunct of `when` is a list term, so the rule has static patterns to lower.
pub(super) fn has_lowerable_term(when: &str) -> bool {
    split_disjuncts(when)
        .into_iter()
        .any(|disjunct| parse_list_terms(disjunct).is_some())
}

/// Whether every pattern of `matcher` is one this module lowers from `cedar`, so the matcher states
/// no more than the Cedar body does.
pub(super) fn patterns_follow_cedar(cedar: &str, matcher: &RuleMatch) -> bool {
    let lowered = lower_final_rule_patterns(cedar);
    matcher.target_prefixes.is_empty()
        && matcher
            .target_contains
            .iter()
            .all(|pattern| lowered.contains(pattern))
}

fn final_forbid_when_condition(cedar: &str) -> Option<String> {
    let set = PolicySet::from_str(cedar).ok()?;
    let mut policies = set.policies();
    let (Some(policy), None) = (policies.next(), policies.next()) else {
        return None;
    };
    if policy.effect() != Effect::Forbid
        || policy.annotation("final") != Some("true")
        || policy.annotation("remedy").is_some()
        || policy.annotation("obligation") == Some("snapshot")
    {
        return None;
    }
    let canonical = policy.to_string();
    let (when, unless) = parse_when_unless_bodies(cedar_body_slice(&canonical))?;
    if unless.is_some() {
        return None;
    }
    when
}

/// Splits `a || b` at the top level, outside brackets and string literals.
fn split_disjuncts(expr: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0_usize, 0_usize);
    let (mut in_string, mut escaped) = (false, false);
    let bytes = expr.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        if in_string {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'(' | b'[' => depth = depth.saturating_add(1),
            b')' | b']' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 && bytes.get(index.saturating_add(1)) == Some(&b'|') => {
                parts.push(expr.get(start..index).unwrap_or(""));
                start = index.saturating_add(2);
            }
            _ => {}
        }
    }
    parts.push(expr.get(start..).unwrap_or(""));
    parts
}

/// `subject.contains("x")` or `subject.containsAny(["x", "y"])`, nothing else.
fn parse_list_terms(disjunct: &str) -> Option<Vec<ListTerm<'_>>> {
    let text = disjunct.trim();
    let (subject, call) = text
        .split_once(".containsAny(")
        .map(|(subject, rest)| (subject, (rest, true)))
        .or_else(|| {
            text.split_once(".contains(")
                .map(|(subject, rest)| (subject, (rest, false)))
        })?;
    let (rest, many) = call;
    let args = rest.strip_suffix(')')?.trim();
    let literals = if many {
        args.strip_prefix('[')?.strip_suffix(']')?
    } else {
        args
    };
    if !is_list_subject(subject) || literals.contains('\\') {
        return None;
    }
    let terms: Vec<ListTerm<'_>> = literals
        .split(',')
        .map(|literal| {
            let quoted = literal.trim().strip_prefix('"')?.strip_suffix('"')?;
            (!quoted.contains('"')).then_some(quoted)
        })
        .map(|term| term.map(|term| ListTerm { subject, term }))
        .collect::<Option<_>>()?;
    (!terms.is_empty() && (many || terms.len() == 1)).then_some(terms)
}

fn is_list_subject(subject: &str) -> bool {
    matches!(
        subject,
        CLASS_SUBJECT | FACT_SUBJECT | COMMAND_CLASS_SUBJECT
    )
}

impl Vocabulary<'_> {
    fn patterns(&self, term: &ListTerm<'_>) -> Vec<String> {
        let flags =
            |list: &[String]| -> Vec<String> { list.iter().map(|f| f.trim().to_owned()).collect() };
        match (term.subject, term.term) {
            (CLASS_SUBJECT, "agent-control") => {
                let list = &self.paths.agent_control;
                path_needles(&list.contains, &list.segments)
            }
            (CLASS_SUBJECT, "grdr-control") => {
                let list = &self.paths.grdr_control;
                path_needles(&list.contains, &list.segments)
            }
            (CLASS_SUBJECT, "monitoring-config") => {
                let list = &self.paths.monitoring_config;
                path_needles(&list.contains, &list.segments)
            }
            (FACT_SUBJECT | COMMAND_CLASS_SUBJECT, "flag.bypass-permissions") => {
                flags(&self.signals.bypass_permission_flags)
            }
            (FACT_SUBJECT | COMMAND_CLASS_SUBJECT, "flag.no-sandbox") => {
                flags(&self.signals.no_sandbox_flags)
            }
            (FACT_SUBJECT, "flag.hooks-disabled") => flags(&self.signals.hooks_disabled_flags),
            (FACT_SUBJECT, "grdr.disable") => flags(&self.signals.grdr_disable_flags),
            _ => Vec::new(),
        }
    }
}

/// Path items as substring patterns: a path or folder of `contains` as listed, and a bare file or
/// folder name of `segments` anchored to a path separator so `AGENTS.md` does not match inside
/// `MYAGENTS.md`. A segment with a separator repeats a folder that `contains` already lists.
fn path_needles(contains: &[String], segments: &[String]) -> Vec<String> {
    let bare_segments = segments.iter().filter(|item| !item.contains('/'));
    contains
        .iter()
        .chain(bare_segments)
        .map(|item| item.trim())
        .filter(|item| !item.is_empty() && !item.contains('*'))
        .map(|item| {
            if item.contains('/') {
                item.to_owned()
            } else {
                format!("/{item}")
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forbid(annotations: &str, condition: &str) -> String {
        format!(
            "@id(\"t.rule\")\n{annotations}\nforbid (principal, action, resource)\n{condition};"
        )
    }

    fn lowered(annotations: &str, condition: &str) -> Vec<String> {
        lower_final_rule_patterns(&forbid(annotations, condition))
    }

    const FINAL: &str = "@final(\"true\")";

    #[test]
    fn a_class_term_lowers_to_the_paths_of_its_list() {
        let patterns = lowered(
            FINAL,
            "when { resource.classes.contains(\"agent-control\") }",
        );
        assert!(patterns.iter().any(|p| p == ".claude/settings.json"));
        assert!(patterns.iter().any(|p| p == "/agents.md"), "{patterns:?}");
        assert!(patterns.iter().all(|p| !p.contains('*') && !p.is_empty()));
    }

    #[test]
    fn a_flag_term_lowers_to_the_flags_of_its_list_and_repeats_once() {
        let patterns = lowered(
            FINAL,
            "when { context.facts.containsAny([\"flag.no-sandbox\"]) || context.command.classes.contains(\"flag.no-sandbox\") }",
        );
        assert_eq!(
            patterns.iter().filter(|p| *p == "--no-sandbox").count(),
            1,
            "{patterns:?}"
        );
    }

    #[test]
    fn only_a_plain_final_forbid_lowers() {
        let term = "when { resource.classes.contains(\"agent-control\") }";
        assert!(lowered("", term).is_empty(), "not @final");
        assert!(lowered("@final(\"true\")\n@remedy(\"r\")", term).is_empty());
        let unless =
            "when { resource.classes.contains(\"agent-control\") } unless { context.recursive }";
        assert!(lowered(FINAL, unless).is_empty());
        let permit = "@id(\"t.rule\")\n@final(\"true\")\npermit (principal, action, resource)\nwhen { resource.classes.contains(\"agent-control\") };";
        assert!(lower_final_rule_patterns(permit).is_empty());
        assert!(lowered(FINAL, "").is_empty(), "no condition names no list");
    }

    #[test]
    fn a_conjunction_a_session_condition_or_an_unknown_term_lowers_to_nothing() {
        for condition in [
            "when { resource.classes.contains(\"agent-control\") && resource.in_workspace }",
            "when { context.session.labels.contains(\"x\") }",
            "when { resource.classes.contains(\"honeytoken\") }",
            "when { resource.classes.containsAny([\"honeytoken\", \"unknown\"]) }",
            "when { context.facts.contains(\"flag.unknown\") }",
        ] {
            assert!(lowered(FINAL, condition).is_empty(), "{condition}");
        }
    }

    #[test]
    fn a_disjunction_lowers_the_terms_it_can_and_drops_the_rest() {
        let patterns = lowered(
            FINAL,
            "when { resource.classes.contains(\"honeytoken\") || resource.classes.contains(\"grdr-control\") || (resource.in_workspace && resource.classes.contains(\"agent-control\")) }",
        );
        assert!(patterns.iter().any(|p| p == "/etc/grdr/"), "{patterns:?}");
        assert!(
            patterns.iter().all(|p| p != ".claude/settings.json"),
            "the conjunction must not lower: {patterns:?}"
        );
    }

    #[test]
    fn the_terms_of_a_condition_are_split_outside_strings_and_brackets() {
        assert_eq!(
            split_disjuncts("a(b || c) || \"x || y\" || d"),
            ["a(b || c) ", " \"x || y\" ", " d"]
        );
        assert!(has_lowerable_term(
            "resource.classes.contains(\"x\") || resource.in_workspace"
        ));
        assert!(!has_lowerable_term(
            "resource.classes.contains(\"x\") && resource.in_workspace"
        ));
    }

    #[test]
    fn a_matcher_follows_its_cedar_only_when_it_holds_lowered_patterns() {
        let cedar = forbid(
            FINAL,
            "when { resource.classes.contains(\"agent-control\") }",
        );
        let mut matcher = RuleMatch {
            action_classes: Vec::new(),
            target_prefixes: Vec::new(),
            target_contains: vec![".claude/settings.json".to_owned()],
            agents: Vec::new(),
        };
        assert!(patterns_follow_cedar(&cedar, &matcher));
        matcher.target_contains.push("AGENTS.md".to_owned());
        assert!(!patterns_follow_cedar(&cedar, &matcher));
        matcher.target_contains.truncate(1);
        matcher.target_prefixes.push("/srv".to_owned());
        assert!(!patterns_follow_cedar(&cedar, &matcher));
    }

    fn rule_with(cedar: Option<String>, contains: &[&str]) -> PolicyRule {
        PolicyRule {
            id: "t.rule".to_owned(),
            title: String::new(),
            description: String::new(),
            mode: grdr_model::Mode::Block,
            min_grade: grdr_model::ApprovalGrade::G1,
            enabled: true,
            locked: true,
            matcher: RuleMatch {
                action_classes: Vec::new(),
                target_prefixes: Vec::new(),
                target_contains: contains.iter().map(|p| (*p).to_owned()).collect(),
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: String::new(),
            cedar,
        }
    }

    #[test]
    fn a_rule_gets_list_patterns_only_when_it_declares_none() {
        let cedar = forbid(
            FINAL,
            "when { resource.classes.contains(\"agent-control\") }",
        );
        let bare = rule_with(Some(cedar.clone()), &[" "]);
        let lowered = with_lowered_patterns(&bare);
        assert!(matches!(lowered, Cow::Owned(_)));
        assert!(
            lowered
                .matcher
                .target_contains
                .iter()
                .any(|p| p == ".claude/settings.json")
        );

        let declared = rule_with(Some(cedar), &["custom/needle"]);
        assert!(matches!(with_lowered_patterns(&declared), Cow::Borrowed(_)));
        let plain = rule_with(None, &[]);
        assert!(matches!(with_lowered_patterns(&plain), Cow::Borrowed(_)));
        let dynamic = rule_with(Some(forbid("", "")), &[]);
        assert!(matches!(with_lowered_patterns(&dynamic), Cow::Borrowed(_)));
    }
}
