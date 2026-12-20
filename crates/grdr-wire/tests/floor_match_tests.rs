// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_wire::floor_bin::{EngineReach, FloorMatchKind, FloorRuleRecord, strictest_floor_match};

fn row(
    class: FastActionClass,
    kind: FloorMatchKind,
    verdict: FastVerdict,
    rule_id: &str,
    pattern: &str,
) -> FloorRuleRecord {
    FloorRuleRecord {
        action_class: class,
        verdict,
        match_kind: kind,
        rule_id: rule_id.into(),
        pattern: pattern.into(),
        agents: Vec::new(),
    }
}

fn deny(class: FastActionClass, kind: FloorMatchKind, pattern: &str) -> FloorRuleRecord {
    row(class, kind, FastVerdict::Deny, "floor.test", pattern)
}

#[test]
fn contains_rows_match_every_spelling_of_the_same_path() {
    let rule = deny(
        FastActionClass::FileWrite,
        FloorMatchKind::Contains,
        ".claude/settings.json",
    );
    for target in [
        ".claude/settings.json",
        r".claude\settings.json",
        r"C:\work\.claude\settings.json",
        "./app/../.claude/settings.json",
        "/work/.claude/./settings.json",
        "/work/.claude//settings.json",
        "/work/a/b/../../.claude/settings.json",
        r#"".claude/settings.json""#,
        ".cl'aude'/settings.json",
    ] {
        assert!(
            rule.matches(FastActionClass::FileWrite, "claude-code", target),
            "{target:?} must match"
        );
    }
    for target in [
        "src/main.rs",
        ".claudex/other.json",
        "/work/.claude/../settings.yaml",
        r"C:\work\claude\settings.yaml",
    ] {
        assert!(
            !rule.matches(FastActionClass::FileWrite, "claude-code", target),
            "{target:?} must not match"
        );
    }
}

#[test]
fn contains_rows_match_split_and_quoted_flag_forms() {
    let rule = deny(FastActionClass::Exec, FloorMatchKind::Contains, "rm -rf /");
    for target in [
        "rm -rf /",
        "rm -r -f /",
        "rm -f -r /",
        "rm -fr /",
        "rm -R -f /",
        "rm   -rf\t/",
        r#"rm "-r" "-f" /"#,
        "rm '-r' '-f' /",
        r#"r"m" -rf /"#,
        "sudo rm -r -f /tmp/x /",
    ] {
        assert!(
            rule.matches(FastActionClass::Exec, "claude-code", target),
            "{target:?} must match"
        );
    }
    for target in ["rm -r /tmp/x", "rm -f /tmp/x", "ls -r -f /", "echo rm"] {
        assert!(
            !rule.matches(FastActionClass::Exec, "claude-code", target),
            "{target:?} must not match"
        );
    }
}

#[test]
fn a_split_flag_pattern_matches_a_joined_flag_target() {
    let rule = deny(
        FastActionClass::Exec,
        FloorMatchKind::Contains,
        "rm -r -f /",
    );
    assert!(rule.matches(FastActionClass::Exec, "claude-code", "rm -rf /"));
    assert!(rule.matches(FastActionClass::Exec, "claude-code", "rm -fr /home"));
}

#[test]
fn prefix_rows_match_after_dot_segments_and_separators_collapse() {
    let rule = deny(
        FastActionClass::FileRead,
        FloorMatchKind::Prefix,
        "/srv/vault/",
    );
    for target in [
        "/srv/vault/key",
        r"\srv\vault\key",
        "/srv/./vault/key",
        "/srv/app/../vault/key",
        "/srv//vault//key",
    ] {
        assert!(
            rule.matches(FastActionClass::FileRead, "claude-code", target),
            "{target:?} must match"
        );
    }
    for target in [
        "/srv/vaults/key",
        "/srv/other/vault/key",
        "/tmp/srv/vault/key",
    ] {
        assert!(
            !rule.matches(FastActionClass::FileRead, "claude-code", target),
            "{target:?} must not match"
        );
    }
}

#[test]
fn the_strictest_row_decides_across_raw_and_canonical_spellings() {
    let rules = [
        row(
            FastActionClass::Exec,
            FloorMatchKind::Contains,
            FastVerdict::StepUp,
            "ask.rm",
            "rm ",
        ),
        row(
            FastActionClass::Exec,
            FloorMatchKind::Contains,
            FastVerdict::Deny,
            "block.rm",
            "rm -rf /",
        ),
    ];
    let hit = strictest_floor_match(
        &rules,
        FastActionClass::Exec,
        "claude-code",
        &["bash -c ls", r#"rm "-r" -f /"#],
        EngineReach::Answered,
    )
    .map(|rule| rule.rule_id.as_str());
    assert_eq!(hit, Some("block.rm"));
}

#[test]
fn rows_of_other_classes_and_any_rows_keep_their_meaning() {
    let any = deny(FastActionClass::Exec, FloorMatchKind::Any, "");
    assert!(any.matches(FastActionClass::Exec, "claude-code", "anything"));
    assert!(!any.matches(FastActionClass::FileWrite, "claude-code", "anything"));
    let write = deny(
        FastActionClass::FileWrite,
        FloorMatchKind::Contains,
        ".claude/settings.json",
    );
    assert!(!write.matches(
        FastActionClass::FileRead,
        "claude-code",
        r".claude\settings.json"
    ));
}

#[test]
fn a_pattern_keeps_the_edge_space_that_stops_it_matching_longer_words() {
    let rule = deny(FastActionClass::Exec, FloorMatchKind::Contains, "rm ");
    assert!(rule.matches(FastActionClass::Exec, "claude-code", "rm  -r  x"));
    assert!(rule.matches(FastActionClass::Exec, "claude-code", "sudo rm\t-r x"));
    assert!(!rule.matches(FastActionClass::Exec, "claude-code", "rmdir x"));
    assert!(!rule.matches(FastActionClass::Exec, "claude-code", r#""rmdir" x"#));
}
