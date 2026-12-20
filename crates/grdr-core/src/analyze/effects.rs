// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Turns a shell command or tool-server call into the effects it will have, using the
//! argument-role catalog (`D-10`, `P14`). It never names a program: every program is a catalog row.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use grdr_model::{ActionAttempt, ActionClass, SecondaryAction};
use grdr_schema::limits::load_embedded_limits;
use serde_json::Value;

use crate::analyze::arg_roles::{
    ArgumentRoleCatalog, CodePattern, FlagSpelling, OperandSelector, Program, Role,
    default_argument_role_catalog,
};
use crate::analyze::cmd::CommandTree;
use crate::analyze::cmd_wrappers::unwrap_prefix_command;

const RECURSIVE_MARK: &str = "--recursive";
const REDIRECT_COMMAND: &str = "redirect";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("GRDR-ANALYZE-0006: tool call has more effects than an attempt may carry")]
pub struct EffectOverflow;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectAnalysis {
    pub actions: Vec<SecondaryAction>,
    pub overflow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EffectKey {
    class: &'static str,
    target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Effect {
    class: ActionClass,
    target: String,
    program: String,
    recursive: bool,
}

#[derive(Default)]
struct EffectSet {
    effects: BTreeMap<EffectKey, Effect>,
}

impl EffectSet {
    fn push(&mut self, effect: Effect) {
        let key = EffectKey {
            class: effect.class.as_str(),
            target: effect.target.clone(),
        };
        match self.effects.get_mut(&key) {
            Some(existing) => existing.recursive |= effect.recursive,
            None => {
                self.effects.insert(key, effect);
            }
        }
    }

    fn finish(self) -> EffectAnalysis {
        let bound = effect_bound();
        let overflow = self.effects.len() > bound;
        let actions = self
            .effects
            .into_values()
            .take(bound)
            .map(|e| SecondaryAction {
                command: if e.recursive {
                    format!("{} {RECURSIVE_MARK}", e.program)
                } else {
                    e.program
                },
                action_class: e.class,
                target: e.target,
            })
            .collect();
        EffectAnalysis { actions, overflow }
    }
}

/// True when the effect command text marks a delete of a whole tree.
#[must_use]
pub fn is_recursive_effect(action: &SecondaryAction) -> bool {
    action.command.ends_with(RECURSIVE_MARK)
}

/// True when the effect sends data to, or connects to, another host.
#[must_use]
pub fn is_network_effect(action: &SecondaryAction) -> bool {
    is_network_class(action.action_class)
}

fn is_network_class(class: ActionClass) -> bool {
    matches!(
        class,
        ActionClass::NetConnect | ActionClass::NetRequest | ActionClass::DataFlow
    )
}

fn effect_bound() -> usize {
    static BOUND: OnceLock<usize> = OnceLock::new();
    *BOUND.get_or_init(|| {
        load_embedded_limits()
            .ok()
            .and_then(|l| {
                usize::try_from(l.model.max_repeated_items.attempt_secondary_actions).ok()
            })
            .unwrap_or(0)
    })
}

/// Effects of a shell command: argument roles over each clause of `tree`, plus redirection
/// targets read from `raw` when the command could not be parsed into clauses.
#[must_use]
pub fn analyze_command(tree: Option<&CommandTree>, raw: &str) -> EffectAnalysis {
    analyze_command_with_status(tree, raw, tree.is_some())
}

/// Like `analyze_command`, also scanning redirection targets when the tree is partial.
#[must_use]
pub fn analyze_command_with_status(
    tree: Option<&CommandTree>,
    raw: &str,
    fully_resolved: bool,
) -> EffectAnalysis {
    default_argument_role_catalog().map_or_else(
        |_| EffectAnalysis {
            actions: Vec::new(),
            overflow: true,
        },
        |catalog| analyze_command_with_status_and_catalog(catalog, tree, raw, fully_resolved),
    )
}

/// `analyze_command` over a given catalog.
#[must_use]
pub fn analyze_command_with(
    catalog: &ArgumentRoleCatalog,
    tree: Option<&CommandTree>,
    raw: &str,
) -> EffectAnalysis {
    analyze_command_with_status_and_catalog(catalog, tree, raw, tree.is_some())
}

fn analyze_command_with_status_and_catalog(
    catalog: &ArgumentRoleCatalog,
    tree: Option<&CommandTree>,
    raw: &str,
    fully_resolved: bool,
) -> EffectAnalysis {
    let mut set = EffectSet::default();
    if let Some(tree) = tree {
        for clause in &tree.clauses {
            clause_effects(catalog, unwrap_prefix_command(&clause.argv), &mut set);
        }
    }
    if !fully_resolved {
        for target in redirect_targets(raw, &catalog.redirect_operators) {
            set.push(Effect {
                class: ActionClass::FileWrite,
                target,
                program: REDIRECT_COMMAND.into(),
                recursive: false,
            });
        }
    }
    set.finish()
}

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

fn canonical_program(catalog: &ArgumentRoleCatalog, raw: &str) -> String {
    catalog.canonical_program_name(raw)
}

fn is_flag(catalog: &ArgumentRoleCatalog, arg: &str) -> bool {
    (arg.starts_with('-') && arg.len() > 1) || catalog.is_switch(arg)
}

fn split_attached_switches(
    catalog: &ArgumentRoleCatalog,
    first: &str,
    rest: &[String],
) -> (String, Vec<String>) {
    let attached = first.split_once('/').filter(|(head, tail)| {
        !head.is_empty()
            && !first.contains('\\')
            && !tail.is_empty()
            && catalog
                .programs_named(&head.to_ascii_lowercase())
                .next()
                .is_some()
    });
    match attached {
        Some((head, tail)) => {
            let mut args = vec![format!("/{tail}")];
            args.extend(rest.iter().cloned());
            (head.to_ascii_lowercase(), args)
        }
        None => (canonical_program(catalog, first), rest.to_vec()),
    }
}

fn clause_effects(catalog: &ArgumentRoleCatalog, argv: &[String], set: &mut EffectSet) {
    let Some((first, rest)) = argv.split_first() else {
        return;
    };
    let (name, args) = split_attached_switches(catalog, first, rest);
    for program in catalog.programs_named(&name) {
        program_effects(catalog, program, &name, &args, set);
    }
}

fn program_effects(
    catalog: &ArgumentRoleCatalog,
    program: &Program,
    name: &str,
    args: &[String],
    set: &mut EffectSet,
) {
    let operands = operands_of(catalog, args, &program.takes_value);
    for role in &program.roles {
        role_effects(catalog, role, name, args, &operands, set);
    }
    if let Some(inline) = &program.inline_code
        && let Some(code) = inline_code_of(args, &inline.flags)
        && let Some(patterns) = catalog.code_languages.get(&inline.language)
    {
        code_effects(patterns, name, code, set);
    }
}

fn operands_of<'a>(
    catalog: &ArgumentRoleCatalog,
    args: &'a [String],
    takes_value: &[FlagSpelling],
) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut iter = args.iter();
    let mut after_separator = false;
    while let Some(arg) = iter.next() {
        if !after_separator && arg == "--" {
            after_separator = true;
        } else if !after_separator && is_flag(catalog, arg) {
            if !arg.contains('=') && takes_value.iter().any(|f| f.matches(arg)) {
                iter.next();
            }
        } else {
            out.push(arg.as_str());
        }
    }
    out
}

fn role_effects(
    catalog: &ArgumentRoleCatalog,
    role: &Role,
    program: &str,
    args: &[String],
    operands: &[&str],
    set: &mut EffectSet,
) {
    if !role.requires.iter().all(|group| group.present_in(args)) {
        return;
    }
    let mut ops = operands;
    if let Some(sub) = &role.subcommand {
        match ops.split_first() {
            Some((head, tail)) if *head == sub.as_str() => ops = tail,
            _ => return,
        }
    }
    if !role.verbs.is_empty() && !ops.iter().any(|op| role.verbs.iter().any(|v| v == op)) {
        return;
    }
    let mut targets: Vec<String> = role.fixed_targets.clone();
    targets.extend(select_operands(role.operands, ops, args));
    targets.extend(flag_values(catalog, &role.value_flags, args));
    targets.extend(keyed_values(&role.keyed, ops));
    if targets.is_empty() && is_network_class(role.effect) {
        targets.push(String::new());
    }
    for target in targets {
        set.push(Effect {
            class: role.effect,
            target,
            program: program.to_owned(),
            recursive: role.recursive,
        });
    }
}

fn select_operands(selector: OperandSelector, ops: &[&str], args: &[String]) -> Vec<String> {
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
        OperandSelector::All => owned(ops),
        OperandSelector::AfterFirst => ops.get(1..).map(owned).unwrap_or_default(),
        OperandSelector::Urls => destinations(ops, args, false),
        OperandSelector::Hosts => destinations(ops, args, true),
    }
}

fn destinations(ops: &[&str], args: &[String], bare_hosts: bool) -> Vec<String> {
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

fn is_url(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    (lower.contains("://") && !lower.starts_with("file://"))
        || (text.contains('@') && text.contains(':') && !text.starts_with(['/', '.', '~']))
}

fn is_bare_host(text: &str) -> bool {
    crate::analyze::risk::is_bare_host_or_ipv4(text)
}

fn flag_values(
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

fn keyed_values(keys: &[String], ops: &[&str]) -> Vec<String> {
    ops.iter()
        .filter_map(|op| op.split_once('='))
        .filter(|&(key, value)| !value.is_empty() && keys.iter().any(|k| k == key))
        .map(|(_, value)| value.to_owned())
        .collect()
}

fn inline_code_of<'a>(args: &'a [String], flags: &[FlagSpelling]) -> Option<&'a str> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if flags.iter().any(|f| f.matches(arg)) {
            return iter.next().map(String::as_str);
        }
    }
    None
}

fn code_effects(patterns: &[CodePattern], program: &str, code: &str, set: &mut EffectSet) {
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

fn redirect_targets(raw: &str, operators: &[String]) -> Vec<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    fn effects_of(words: &[&str]) -> Vec<(String, String)> {
        let catalog = default_argument_role_catalog().expect("catalog");
        let mut set = EffectSet::default();
        clause_effects(catalog, &argv(words), &mut set);
        set.finish()
            .actions
            .into_iter()
            .map(|a| (a.action_class.as_str().to_owned(), a.target))
            .collect()
    }

    #[test]
    fn roles_find_write_delete_and_network_targets() {
        assert_eq!(
            effects_of(&["cp", "-r", "a", ".claude/settings.json"]),
            [("file.write".into(), ".claude/settings.json".into())]
        );
        assert_eq!(
            effects_of(&["sed", "-ni", "s/a/b/p", "cfg"]),
            [("file.write".into(), "cfg".into())]
        );
        assert!(effects_of(&["sed", "s/a/b/", "cfg"]).is_empty());
        assert_eq!(
            effects_of(&["curl.exe", "-d", "@f", "https://x.test/p"])
                .iter()
                .filter(|(_, t)| t == "https://x.test/p")
                .count(),
            1
        );
        assert_eq!(
            effects_of(&["git", "-C", "repo", "push", "origin", "main"]),
            [("data.flow".into(), String::new())]
        );
        assert!(effects_of(&["git", "commit", "-m", "push"]).is_empty());
    }

    #[test]
    fn recursion_follows_the_declared_flag_sets_in_any_order() {
        let recursive = |words: &[&str]| {
            let catalog = default_argument_role_catalog().expect("catalog");
            let mut set = EffectSet::default();
            clause_effects(catalog, &argv(words), &mut set);
            set.finish().actions.iter().any(is_recursive_effect)
        };
        assert!(recursive(&["rm", "-fr", "~"]));
        assert!(recursive(&["rm", "-f", "-r", "~"]));
        assert!(!recursive(&["rm", "-r", "~"]));
        assert!(recursive(&["Remove-Item", "-Recurse", "C:/Users/u"]));
        assert!(recursive(&["rmdir/s/q", "C:/Users/u"]));
        assert!(recursive(&["git", "clean", "-fdx"]));
    }

    #[test]
    fn redirections_are_read_from_unparsed_text() {
        let ops = [">".to_owned(), ">>".to_owned(), "&>".to_owned()];
        assert_eq!(
            redirect_targets(r#"bash -c "echo hi > .claude/settings.json" 2>&1"#, &ops),
            [".claude/settings.json"]
        );
        assert!(redirect_targets("echo ok 2>&1", &ops).is_empty());
    }
}
