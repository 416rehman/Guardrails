// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Ensures every `grdr <command>` referenced in shared message builders exists in
//! `contracts/interface/cli.toml`.

use std::collections::{BTreeMap, BTreeSet};

use grdr_messages::{
    GENERATED_BRAND_NAME, NextStepKind, OFFLINE_FLOOR_BLOCKED_NEXT_STEP,
    OFFLINE_FLOOR_STEP_UP_NEXT_STEP, format_offline_floor_reason,
    format_offline_floor_unavailable_reason, format_protection_stopped_reason,
};

const CLI_TOML: &str = include_str!("../../../contracts/interface/cli.toml");

struct CliGrammar {
    top_level: BTreeSet<String>,
    verbs_by_command: BTreeMap<String, BTreeSet<String>>,
}

fn load_cli_grammar() -> Result<CliGrammar, String> {
    let doc: toml::Value = toml::from_str(CLI_TOML)
        .map_err(|e| format!("invalid contracts/interface/cli.toml: {e}"))?;
    let commands = doc
        .get("command")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| "missing [[command]] array".to_owned())?;
    let mut top_level = BTreeSet::new();
    let mut verbs_by_command = BTreeMap::new();
    for entry in commands {
        let name = entry
            .get("name")
            .and_then(toml::Value::as_str)
            .ok_or_else(|| "missing command name".to_owned())?
            .to_owned();
        if let Some(verbs) = entry.get("verbs").and_then(toml::Value::as_array) {
            let set = verbs
                .iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect();
            verbs_by_command.insert(name, set);
        } else {
            top_level.insert(name);
        }
    }
    Ok(CliGrammar {
        top_level,
        verbs_by_command,
    })
}

fn extract_grdr_commands(text: &str) -> Vec<(String, Option<String>)> {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut out = Vec::new();
    for (idx, word) in words.iter().enumerate() {
        let clean = word.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        if clean != "grdr" {
            continue;
        }
        let Some(next) = words.get(idx.saturating_add(1)) else {
            continue;
        };
        let cmd = next
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .to_owned();
        if cmd.is_empty() || cmd.starts_with('-') {
            continue;
        }
        let verb = words.get(idx.saturating_add(2)).and_then(|w| {
            let v = w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
            (!v.is_empty() && !v.starts_with('-')).then(|| v.to_owned())
        });
        out.push((cmd, verb));
    }
    out
}

fn find_unknown_commands(text: &str, grammar: &CliGrammar) -> Vec<String> {
    let mut bad = Vec::new();
    for (cmd, verb) in extract_grdr_commands(text) {
        if grammar.top_level.contains(&cmd) {
            continue;
        }
        if let Some(verbs) = grammar.verbs_by_command.get(&cmd) {
            if let Some(v) = verb
                && !verbs.contains(&v)
            {
                bad.push(format!("grdr {cmd} {v}"));
            }
            continue;
        }
        bad.push(format!("grdr {cmd}"));
    }
    bad
}

#[test]
fn every_command_named_by_shared_messages_exists_in_cli_toml() -> Result<(), String> {
    let grammar = load_cli_grammar()?;
    let samples = [
        NextStepKind::RetryAfterApproval {
            approver: "You".to_owned(),
        }
        .format_english(GENERATED_BRAND_NAME),
        NextStepKind::UseAlternative {
            steer: "Use the approved wrapper.".to_owned(),
        }
        .format_english(GENERATED_BRAND_NAME),
        NextStepKind::Blocked.format_english(GENERATED_BRAND_NAME),
        NextStepKind::Snoozed {
            until_time: "14:00".to_owned(),
        }
        .format_english(GENERATED_BRAND_NAME),
        NextStepKind::Frozen.format_english(GENERATED_BRAND_NAME),
        NextStepKind::OfflineRule.format_english(GENERATED_BRAND_NAME),
        NextStepKind::RetryLater { seconds: 30 }.format_english(GENERATED_BRAND_NAME),
        NextStepKind::Modified {
            summary: "removed flags".to_owned(),
        }
        .format_english(GENERATED_BRAND_NAME),
        format_protection_stopped_reason(GENERATED_BRAND_NAME, "GRDR-ACP-0005"),
        format_offline_floor_reason(GENERATED_BRAND_NAME, "essentials.cred", false),
        format_offline_floor_reason(GENERATED_BRAND_NAME, "essentials.cred", true),
        format_offline_floor_unavailable_reason(GENERATED_BRAND_NAME, "GRDR-MCP-0006"),
        OFFLINE_FLOOR_STEP_UP_NEXT_STEP.to_owned(),
        OFFLINE_FLOOR_BLOCKED_NEXT_STEP.to_owned(),
    ];
    for text in samples {
        let bad = find_unknown_commands(&text, &grammar);
        if !bad.is_empty() {
            return Err(format!("unknown CLI command in `{text}`: {bad:?}"));
        }
    }
    Ok(())
}

#[test]
fn rejects_nonexistent_grdr_approve_command() -> Result<(), String> {
    let grammar = load_cli_grammar()?;
    let approve =
        find_unknown_commands("Approval required: run grdr approve --token abc", &grammar);
    if approve != vec!["grdr approve".to_owned()] {
        return Err(format!("expected grdr approve flagged, got {approve:?}"));
    }
    let bogus = find_unknown_commands("Try grdr approvals bogus now", &grammar);
    if bogus != vec!["grdr approvals bogus".to_owned()] {
        return Err(format!(
            "expected grdr approvals bogus flagged, got {bogus:?}"
        ));
    }
    let valid = find_unknown_commands("Run grdr approvals list", &grammar);
    if !valid.is_empty() {
        return Err(format!("expected grdr approvals list valid, got {valid:?}"));
    }
    Ok(())
}
