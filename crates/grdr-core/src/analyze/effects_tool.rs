// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Tool-call effect extraction and redirect scanning helpers for `analyze::effects`.

use grdr_model::{ActionAttempt, ActionClass, SecondaryAction};
use serde_json::Value;

use crate::analyze::arg_roles::{
    ArgumentRoleCatalog, CodePattern, FlagSpelling, OperandSelector, default_argument_role_catalog,
};
use crate::analyze::cmd_cwd::{CwdState, resolve_against_cwds};
use crate::analyze::effects::{Effect, EffectAnalysis, EffectOverflow, EffectSet, is_flag};
use crate::analyze::path::canonicalize_path_lex;

/// Effects of a tool-server call: path arguments become targets of the effects the tool name's
/// verbs imply. `input_schema` is the tool's declared argument schema, when known.
#[must_use]
pub fn tool_call_effects(
    tool_name: &str,
    arguments: &Value,
    input_schema: Option<&Value>,
) -> EffectAnalysis {
    let Ok(catalog) = default_argument_role_catalog() else {
        return EffectAnalysis {
            actions: Vec::new(),
            overflow: true,
            unresolved: false,
        };
    };
    let roles = &catalog.tool_calls;
    let words = name_words(tool_name);
    let classes: Vec<ActionClass> = roles
        .verbs
        .iter()
        .filter(|(_, verbs)| verbs.iter().any(|v| words.iter().any(|w| w == v)))
        .map(|(class, _)| *class)
        .collect();
    let mut set = EffectSet::default();
    let Some(args) = arguments.as_object() else {
        return set.finish();
    };
    for (name, value) in args {
        let declared_format = input_schema
            .and_then(|s| s.get("properties"))
            .and_then(|p| p.get(name))
            .and_then(|p| p.get("format"))
            .and_then(Value::as_str);
        if !(roles.is_path_argument(name)
            || declared_format.is_some_and(|f| roles.is_path_format(f)))
        {
            continue;
        }
        for target in string_values(value) {
            for class in &classes {
                set.push(Effect {
                    class: *class,
                    target: target.to_owned(),
                    program: tool_name.to_owned(),
                    recursive: false,
                });
            }
        }
    }
    set.finish()
}

/// Records the effects of a tool call on its attempt, so the engine judges them as native actions.
pub fn attach_tool_effects(
    attempt: &mut ActionAttempt,
    tool_name: &str,
    arguments: &Value,
    input_schema: Option<&Value>,
) -> Result<(), EffectOverflow> {
    let analysis = tool_call_effects(tool_name, arguments, input_schema);
    if analysis.overflow {
        return Err(EffectOverflow);
    }
    attempt.secondary_actions = analysis.actions;
    Ok(())
}

/// True when the effect command text marks a whole-tree operation.
#[must_use]
pub fn is_recursive_effect(action: &SecondaryAction) -> bool {
    action.command.ends_with("--recursive")
}

/// True when the effect sends data to, or connects to, another host.
#[must_use]
pub fn is_network_effect(action: &SecondaryAction) -> bool {
    is_network_class(action.action_class)
}

pub(crate) fn is_network_class(class: ActionClass) -> bool {
    matches!(
        class,
        ActionClass::NetConnect | ActionClass::NetRequest | ActionClass::DataFlow
    )
}

pub(crate) fn destinations(ops: &[&str], args: &[String], bare_hosts: bool) -> Vec<String> {
    let attached = args
        .iter()
        .filter(|a| a.starts_with('-'))
        .filter_map(|a| a.split_once('=').map(|(_, rhs)| rhs))
        .filter(|rhs| is_url(rhs));
    ops.iter()
        .copied()
        .chain(attached)
        .filter(|s| is_url(s) || (bare_hosts && is_bare_host(s)))
        .map(str::to_owned)
        .collect()
}

pub(crate) fn is_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    (lower.contains("://") && !lower.starts_with("file://"))
        || (text.contains('@') && text.contains(':') && !text.starts_with(['/', '.', '~']))
}

fn is_bare_host(text: &str) -> bool {
    !text.starts_with(['/', '.', '~', '$', '@', '+'])
        && !text.contains(['\\', '='])
        && text.contains(['.', ':'])
}

pub(crate) fn flag_values(
    catalog: &ArgumentRoleCatalog,
    flags: &[FlagSpelling],
    args: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut iter = args.iter().peekable();
    while let Some(arg) = iter.next() {
        if !flags.iter().any(|f| f.matches(arg)) {
            continue;
        }
        let attached = arg.split_once(['=', ':']).map(|(_, v)| v.to_owned());
        match attached.filter(|v| !v.is_empty()) {
            Some(value) => out.push(value),
            None => out.extend(iter.next_if(|next| !is_flag(catalog, next)).cloned()),
        }
    }
    out
}

pub(crate) fn keyed_values(keys: &[String], ops: &[&str]) -> Vec<String> {
    ops.iter()
        .filter_map(|op| op.split_once('='))
        .filter(|&(key, value)| !value.is_empty() && keys.iter().any(|k| k == key))
        .map(|(_, value)| value.to_owned())
        .collect()
}

pub(crate) fn inline_code_of<'a>(args: &'a [String], flags: &[FlagSpelling]) -> Option<&'a str> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if flags.iter().any(|f| f.matches(arg)) {
            return iter.next().map(String::as_str);
        }
    }
    None
}

pub(crate) fn code_effects(
    patterns: &[CodePattern],
    program: &str,
    code: &str,
    set: &mut EffectSet,
) {
    let mut network_with_target = false;
    for pattern in patterns.iter().filter(|p| !p.fallback) {
        for caps in pattern.regex.captures_iter(code) {
            let Some(target) = caps.get(1).map(|m| m.as_str()) else {
                continue;
            };
            network_with_target |= pattern.effect == ActionClass::DataFlow;
            set.push(Effect {
                class: pattern.effect,
                target: target.to_owned(),
                program: program.to_owned(),
                recursive: pattern.recursive,
            });
        }
    }
    if network_with_target {
        return;
    }
    for pattern in patterns.iter().filter(|p| p.fallback) {
        if pattern.regex.is_match(code) {
            set.push(Effect {
                class: pattern.effect,
                target: String::new(),
                program: program.to_owned(),
                recursive: pattern.recursive,
            });
        }
    }
}

pub(crate) fn select_operands(
    selector: OperandSelector,
    ops: &[&str],
    args: &[String],
    has_flag_target: bool,
) -> Vec<String> {
    let owned = |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_owned()).collect() };
    match selector {
        OperandSelector::None => Vec::new(),
        OperandSelector::First => ops
            .first()
            .map(|s| vec![(*s).to_owned()])
            .unwrap_or_default(),
        OperandSelector::Last => ops
            .last()
            .map(|s| vec![(*s).to_owned()])
            .unwrap_or_default(),
        OperandSelector::BeforeLast => {
            if has_flag_target {
                owned(ops)
            } else if ops.len() >= 2 {
                ops.get(..ops.len().saturating_sub(1))
                    .map(owned)
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        }
        OperandSelector::All => owned(ops),
        OperandSelector::AfterFirst => ops.get(1..).map(owned).unwrap_or_default(),
        OperandSelector::Urls => destinations(ops, args, false),
        OperandSelector::Hosts => destinations(ops, args, true),
    }
}

pub(crate) fn redirect_targets(raw: &str, operators: &[String]) -> Vec<String> {
    let mut ordered: Vec<&str> = operators.iter().map(String::as_str).collect();
    ordered.sort_by_key(|op| std::cmp::Reverse(op.len()));
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(rest) = raw.get(at..) {
        let Some(op) = ordered.iter().find(|op| rest.starts_with(**op)) else {
            at = at.saturating_add(rest.chars().next().map_or(1, char::len_utf8));
            continue;
        };
        at = at.saturating_add(op.len());
        let after = raw.get(at..).unwrap_or("");
        let word: String = after
            .trim_start_matches([' ', '\t', '"', '\''])
            .chars()
            .take_while(|c| {
                !c.is_whitespace() && !matches!(c, ';' | '|' | ')' | '"' | '\'' | '`' | '<' | '>')
            })
            .collect();
        if !word.is_empty() && !word.starts_with(['&', '(']) {
            out.push(word);
        }
    }
    out
}

fn string_values(value: &Value) -> Vec<&str> {
    match value {
        Value::String(s) if !s.is_empty() => vec![s.as_str()],
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn push_resolved_file_effect(
    class: ActionClass,
    raw_target: &str,
    program: &str,
    recursive: bool,
    cwds: &CwdState,
    set: &mut EffectSet,
) {
    match resolve_against_cwds(cwds, raw_target) {
        CwdState::Known(dirs) => {
            for target in dirs {
                set.push(Effect {
                    class,
                    target,
                    program: program.to_owned(),
                    recursive,
                });
            }
        }
        CwdState::Unknown => set.mark_unresolved(),
        CwdState::Unspecified => {
            set.push(Effect {
                class,
                target: canonicalize_path_lex(raw_target),
                program: program.to_owned(),
                recursive,
            });
        }
    }
}

fn name_words(tool_name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for ch in tool_name.chars() {
        let boundary = !ch.is_ascii_alphanumeric() || (ch.is_ascii_uppercase() && prev_lower);
        if boundary && !current.is_empty() {
            words.push(std::mem::take(&mut current).to_ascii_lowercase());
        }
        if ch.is_ascii_alphanumeric() {
            current.push(ch);
        }
        prev_lower = ch.is_ascii_lowercase();
    }
    if !current.is_empty() {
        words.push(current.to_ascii_lowercase());
    }
    words
}
