// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Tool deny patterns a `json-settings` compile-down target writes for a rule.

use grdr_model::{ActionClass, PolicyRule};

use super::compile_down_targets::{CompileTargetProfile, DenyTools};
use super::compiler::CompiledRuleMeta;

fn all_actions_covered_by_tools(actions: &[ActionClass], supports_exec_rules: bool) -> bool {
    let has_edit_pair =
        actions.contains(&ActionClass::FileWrite) && actions.contains(&ActionClass::FileDelete);
    let has_net_pair =
        actions.contains(&ActionClass::NetRequest) && actions.contains(&ActionClass::NetConnect);
    !actions.is_empty()
        && actions.iter().all(|a| match a {
            ActionClass::FileRead | ActionClass::McpCall | ActionClass::McpConnect => true,
            ActionClass::FileWrite | ActionClass::FileDelete => has_edit_pair,
            ActionClass::NetRequest | ActionClass::NetConnect => has_net_pair,
            ActionClass::Exec => supports_exec_rules,
            _ => false,
        })
}

fn has_unsafe_pattern_chars(raw: &str) -> bool {
    raw.contains(['(', ')', '\r', '\n', '\0'])
}

pub(super) fn json_patterns_for_rule(
    profile: &CompileTargetProfile,
    rule: &PolicyRule,
    meta: Option<&CompiledRuleMeta>,
) -> Option<Vec<String>> {
    if !all_actions_covered_by_tools(&rule.matcher.action_classes, profile.supports_exec_rules) {
        return None;
    }
    let DenyTools {
        read: read_tool,
        write: write_tool,
        exec: exec_tool,
        net: net_tool,
        exec_suffix,
    } = &profile.tools;

    let mut out = Vec::new();
    let mut seen_edit = false;
    let mut seen_net = false;
    for action in &rule.matcher.action_classes {
        if matches!(action, ActionClass::McpCall | ActionClass::McpConnect) {
            for pat in rule
                .matcher
                .target_prefixes
                .iter()
                .chain(&rule.matcher.target_contains)
                .chain(meta.into_iter().flat_map(|m| m.protect_list.iter()))
            {
                if has_unsafe_pattern_chars(pat) {
                    return None;
                }
                if let Some(mcp) = format_mcp_pattern(pat) {
                    out.push(mcp);
                }
            }
            continue;
        }
        let tool = match action {
            ActionClass::FileRead => read_tool,
            ActionClass::FileWrite | ActionClass::FileDelete => {
                if seen_edit {
                    continue;
                }
                seen_edit = true;
                write_tool
            }
            ActionClass::Exec => exec_tool,
            ActionClass::NetRequest | ActionClass::NetConnect => {
                if seen_net {
                    continue;
                }
                seen_net = true;
                net_tool
            }
            _ => return None,
        };
        let is_exec = *action == ActionClass::Exec;
        for prefix in &rule.matcher.target_prefixes {
            let p = prefix.trim();
            if p.is_empty() {
                continue;
            }
            if has_unsafe_pattern_chars(p) {
                return None;
            }
            let suffix = if is_exec { exec_suffix.as_str() } else { "*" };
            out.push(format!("{tool}({p}{suffix})"));
        }
        for contain in &rule.matcher.target_contains {
            let c = contain.trim();
            if c.is_empty() {
                continue;
            }
            if has_unsafe_pattern_chars(c) {
                return None;
            }
            out.push(format!("{tool}(*{c}*)"));
        }
        if let Some(m) = meta {
            for prot in &m.protect_list {
                let p = prot.trim();
                if p.is_empty() {
                    continue;
                }
                if has_unsafe_pattern_chars(p) {
                    return None;
                }
                if is_exec && !p.contains('*') {
                    out.push(format!("{tool}({p}{exec_suffix})"));
                } else {
                    out.push(format!("{tool}({p})"));
                }
            }
        }
    }
    Some(out)
}

pub(super) fn format_mcp_pattern(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_unsafe_pattern_chars(trimmed) {
        return None;
    }
    if trimmed.starts_with("mcp__") {
        return Some(trimmed.to_string());
    }
    let clean = trimmed
        .split("://")
        .last()
        .unwrap_or(trimmed)
        .trim_matches(['/', '*']);
    if clean.is_empty() {
        return None;
    }
    if let Some((srv, tool)) = clean.split_once('.')
        && !srv.is_empty()
        && !tool.is_empty()
    {
        return Some(format!("mcp__{srv}__{tool}"));
    }
    Some(format!("mcp__{clean}__*"))
}
