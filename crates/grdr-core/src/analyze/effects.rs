// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Turns a shell command or tool-server call into the effects it will have, using the
//! argument-role catalog (`D-10`, `P14`). It never names a program: every program is a catalog row.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use grdr_model::{ActionClass, SecondaryAction};
use grdr_schema::limits::load_embedded_limits;

use crate::analyze::arg_roles::{
    ArgumentRoleCatalog, FlagSpelling, OperandSelector, Program, Role,
    default_argument_role_catalog,
};
use crate::analyze::cmd::CommandTree;
use crate::analyze::cmd_cwd::{
    CwdState, extract_prefix_chdirs, is_absolute_or_home, is_path_like_arg, track_command_cwds,
};
use crate::analyze::cmd_wrappers::{extract_wrapper_invocations, unwrap_prefix_command};
use crate::analyze::effects_tool::{
    code_effects, flag_values, inline_code_of, is_network_class, is_url, keyed_values,
    push_resolved_file_effect, redirect_targets, select_operands,
};
use crate::analyze::pack_lists::default_protected_path_catalog;
use crate::analyze::search_scope::{
    SearchExtractOutcome, analyze_search_scope, extract_clause_search_scopes,
};

pub use crate::analyze::effects_tool::{
    attach_tool_effects, is_network_effect, is_recursive_effect, tool_call_effects,
};

const RECURSIVE_MARK: &str = "--recursive";
const REDIRECT_COMMAND: &str = "redirect";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("GRDR-ANALYZE-0006: tool call has more effects than an attempt may carry")]
pub struct EffectOverflow;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectAnalysis {
    pub actions: Vec<SecondaryAction>,
    pub overflow: bool,
    pub unresolved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EffectKey {
    class: &'static str,
    target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Effect {
    pub(crate) class: ActionClass,
    pub(crate) target: String,
    pub(crate) program: String,
    pub(crate) recursive: bool,
}

#[derive(Default)]
pub(crate) struct EffectSet {
    effects: BTreeMap<EffectKey, Effect>,
    unresolved: bool,
}

impl EffectSet {
    pub(crate) fn push(&mut self, effect: Effect) {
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

    pub(crate) fn mark_unresolved(&mut self) {
        self.unresolved = true;
    }

    pub(crate) fn finish(self) -> EffectAnalysis {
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
        EffectAnalysis {
            actions,
            overflow,
            unresolved: self.unresolved,
        }
    }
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

/// Effects of a shell command without a starting working directory.
#[must_use]
pub fn analyze_command(tree: Option<&CommandTree>, raw: &str) -> EffectAnalysis {
    analyze_command_with_cwd_and_status(tree, raw, None, tree.is_some())
}

/// Effects of a shell command tracked from `start_cwd` through `cd` and wrapper chdirs.
#[must_use]
pub fn analyze_command_with_cwd(
    tree: Option<&CommandTree>,
    raw: &str,
    start_cwd: Option<&str>,
) -> EffectAnalysis {
    analyze_command_with_cwd_and_status(tree, raw, start_cwd, tree.is_some())
}

/// Like `analyze_command`, also scanning redirection targets when the tree is partial.
#[must_use]
pub fn analyze_command_with_status(
    tree: Option<&CommandTree>,
    raw: &str,
    fully_resolved: bool,
) -> EffectAnalysis {
    analyze_command_with_cwd_and_status(tree, raw, None, fully_resolved)
}

/// Effects of a shell command with `start_cwd` tracking and partial-tree redirection scanning.
#[must_use]
pub fn analyze_command_with_cwd_and_status(
    tree: Option<&CommandTree>,
    raw: &str,
    start_cwd: Option<&str>,
    fully_resolved: bool,
) -> EffectAnalysis {
    default_argument_role_catalog().map_or_else(
        |_| EffectAnalysis {
            actions: Vec::new(),
            overflow: true,
            unresolved: false,
        },
        |catalog| {
            analyze_command_with_catalog_cwd_status(catalog, tree, raw, start_cwd, fully_resolved)
        },
    )
}

/// `analyze_command` over a given catalog.
#[must_use]
pub fn analyze_command_with(
    catalog: &ArgumentRoleCatalog,
    tree: Option<&CommandTree>,
    raw: &str,
) -> EffectAnalysis {
    analyze_command_with_catalog_cwd_status(catalog, tree, raw, None, tree.is_some())
}

fn analyze_command_with_catalog_cwd_status(
    catalog: &ArgumentRoleCatalog,
    tree: Option<&CommandTree>,
    raw: &str,
    start_cwd: Option<&str>,
    fully_resolved: bool,
) -> EffectAnalysis {
    let mut set = EffectSet::default();
    if let Some(tree) = tree {
        for (clause, cwds) in track_command_cwds(catalog, &tree.clauses, start_cwd) {
            let unwrapped = unwrap_prefix_command(&clause.argv);
            clause_effects_with_cwd(catalog, unwrapped, &cwds, &mut set);
            let (prefix_chdirs, _) = extract_prefix_chdirs(catalog, &clause.argv);
            let has_chdir = !prefix_chdirs.is_empty();
            if has_chdir {
                match &cwds {
                    CwdState::Unknown => set.mark_unresolved(),
                    CwdState::Known(dirs) => {
                        for (_, inner) in extract_wrapper_invocations(&clause.argv) {
                            for dir in dirs {
                                let limits = crate::analyze::types::ShellLimits::from_schema();
                                let sub = crate::analyze::cmd::canonicalise_shell_plausible(
                                    inner.as_bytes(),
                                    &BTreeMap::new(),
                                    &limits,
                                );
                                if let crate::analyze::types::Resolution::Resolved(sub_tree) = sub {
                                    for (sub_clause, sub_cwds) in track_command_cwds(
                                        catalog,
                                        &sub_tree.clauses,
                                        Some(dir.as_str()),
                                    ) {
                                        clause_effects_with_cwd(
                                            catalog,
                                            unwrap_prefix_command(&sub_clause.argv),
                                            &sub_cwds,
                                            &mut set,
                                        );
                                    }
                                } else {
                                    set.mark_unresolved();
                                }
                            }
                        }
                    }
                    CwdState::Unspecified => {}
                }
            }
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

fn canonical_program(catalog: &ArgumentRoleCatalog, raw: &str) -> String {
    catalog.canonical_program_name(raw)
}

pub(crate) fn is_flag(catalog: &ArgumentRoleCatalog, arg: &str) -> bool {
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

fn clause_effects_with_cwd(
    catalog: &ArgumentRoleCatalog,
    argv: &[String],
    cwds: &CwdState,
    set: &mut EffectSet,
) {
    let Some((first, rest)) = argv.split_first() else {
        return;
    };
    let (name, args) = split_attached_switches(catalog, first, rest);
    let mut handled_search = false;
    match extract_clause_search_scopes(catalog, &name, &args, cwds) {
        SearchExtractOutcome::NotSearch => {}
        SearchExtractOutcome::Unresolved => {
            handled_search = true;
            set.mark_unresolved();
        }
        SearchExtractOutcome::Scopes {
            scopes,
            extra_reads,
        } => {
            handled_search = true;
            for raw_read in extra_reads {
                push_resolved_file_effect(
                    ActionClass::FileRead,
                    &raw_read,
                    &name,
                    false,
                    cwds,
                    set,
                );
            }
            if let Ok(protected) = default_protected_path_catalog() {
                for scope in &scopes {
                    for probe in analyze_search_scope(scope, protected) {
                        set.push(Effect {
                            class: probe.action_class,
                            target: probe.target,
                            program: name.clone(),
                            recursive: scope.recursive,
                        });
                    }
                }
            } else {
                set.mark_unresolved();
            }
        }
    }

    let mut covered_all_reads = false;
    for program in catalog.programs_named(&name) {
        covered_all_reads |= program_effects(catalog, program, &name, &args, cwds, set);
    }

    if !handled_search && !covered_all_reads && !catalog.is_non_reading_program(&name) {
        generic_read_effects(catalog, &name, &args, cwds, set);
    }
}

fn generic_read_effects(
    catalog: &ArgumentRoleCatalog,
    name: &str,
    args: &[String],
    cwds: &CwdState,
    set: &mut EffectSet,
) {
    let operands = operands_of(catalog, args, &[], &[]);
    for op in operands {
        if *cwds == CwdState::Unknown && !is_url(op) && !is_absolute_or_home(op) {
            set.mark_unresolved();
            continue;
        }
        if !is_path_like_arg(op) {
            continue;
        }
        push_resolved_file_effect(ActionClass::FileRead, op, name, false, cwds, set);
    }
}

fn program_effects(
    catalog: &ArgumentRoleCatalog,
    program: &Program,
    name: &str,
    args: &[String],
    cwds: &CwdState,
    set: &mut EffectSet,
) -> bool {
    let operands = operands_of(
        catalog,
        args,
        &program.takes_value,
        &program.bundle_value_flags,
    );
    let mut had_file = false;
    for role in &program.roles {
        if role_effects(catalog, role, name, args, &operands, cwds, set) {
            had_file = true;
        }
    }
    if let Some(inline) = &program.inline_code
        && let Some(code) = inline_code_of(args, &inline.flags)
        && let Some(patterns) = catalog.code_languages.get(&inline.language)
    {
        code_effects(patterns, name, code, set);
    }
    had_file
}

fn operands_of<'a>(
    catalog: &ArgumentRoleCatalog,
    args: &'a [String],
    takes_value: &[FlagSpelling],
    bundle_value_flags: &[char],
) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut iter = args.iter();
    let mut after_separator = false;
    let mut saw_first = false;
    while let Some(arg) = iter.next() {
        if !after_separator && arg == "--" {
            after_separator = true;
        } else if !after_separator && is_flag(catalog, arg) {
            if !arg.contains('=') && takes_value.iter().any(|f| f.matches(arg)) {
                let _ = iter.next();
            }
        } else if !saw_first
            && !bundle_value_flags.is_empty()
            && !arg.is_empty()
            && arg.bytes().all(|b| b.is_ascii_alphabetic())
        {
            saw_first = true;
            for ch in arg.chars() {
                if bundle_value_flags.contains(&ch) {
                    let _ = iter.next();
                }
            }
        } else {
            saw_first = true;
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
    cwds: &CwdState,
    set: &mut EffectSet,
) -> bool {
    if !role.requires.iter().all(|group| group.present_in(args)) {
        return false;
    }
    if role
        .requires_none
        .iter()
        .any(|group| group.present_in(args))
    {
        return false;
    }
    let mut ops = operands;
    if let Some(sub) = &role.subcommand {
        match ops.split_first() {
            Some((head, tail)) if *head == sub.as_str() => ops = tail,
            _ => return false,
        }
    }
    if !role.verbs.is_empty() && !ops.iter().any(|op| role.verbs.iter().any(|v| v == op)) {
        return false;
    }
    let from_flags = flag_values(catalog, &role.value_flags, args);
    let mut targets: Vec<String> = role.fixed_targets.clone();
    targets.extend(select_operands(
        role.operands,
        ops,
        args,
        !from_flags.is_empty(),
    ));
    targets.extend(from_flags);
    targets.extend(keyed_values(&role.keyed, ops));
    if targets.is_empty() && is_network_class(role.effect) {
        targets.push(String::new());
    }
    let is_file = matches!(
        role.effect,
        ActionClass::FileRead | ActionClass::FileWrite | ActionClass::FileDelete
    );
    for target in targets {
        if is_file && !target.trim().is_empty() && !is_url(&target) {
            push_resolved_file_effect(role.effect, &target, program, role.recursive, cwds, set);
        } else {
            set.push(Effect {
                class: role.effect,
                target,
                program: program.to_owned(),
                recursive: role.recursive,
            });
        }
    }
    role.effect == ActionClass::FileRead
        || (is_file && matches!(role.operands, OperandSelector::All | OperandSelector::Last))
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
        clause_effects_with_cwd(catalog, &argv(words), &CwdState::Unspecified, &mut set);
        set.finish()
            .actions
            .into_iter()
            .map(|a| (a.action_class.as_str().to_owned(), a.target))
            .collect()
    }

    #[test]
    fn roles_find_write_delete_read_and_network_targets() {
        assert_eq!(
            effects_of(&["cp", "-r", "a", ".claude/settings.json"]),
            [
                ("file.read".into(), "a".into()),
                ("file.write".into(), ".claude/settings.json".into()),
            ]
        );
        assert_eq!(
            effects_of(&["sed", "-ni", "s/a/b/p", "cfg"]),
            [
                ("file.read".into(), "cfg".into()),
                ("file.write".into(), "cfg".into()),
            ]
        );
        assert_eq!(
            effects_of(&["sed", "s/a/b/", "cfg"]),
            [("file.read".into(), "cfg".into())]
        );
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
            clause_effects_with_cwd(catalog, &argv(words), &CwdState::Unspecified, &mut set);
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
