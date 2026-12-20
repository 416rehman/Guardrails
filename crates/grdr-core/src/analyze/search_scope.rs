// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Static reachability check for recursive search scopes against the protected-path catalogue.

use std::collections::BTreeSet;

use grdr_model::{ActionClass, SecondaryAction};

use crate::analyze::arg_roles::{ArgumentRoleCatalog, FlagSpelling};
use crate::analyze::cmd_cwd::{CwdState, resolve_against_cwds};
use crate::analyze::pack_lists::{ProtectedPathCatalog, default_protected_path_catalog};
use crate::analyze::path::canonicalize_path_lex;
use crate::analyze::path_rules::ProtectedPathClass;
use crate::analyze::search_glob::{GlobEvalContext, SearchGlobRule, first_reachable_probe};
use crate::analyze::search_profiles::{SearchProfile, ShortBundleValue};

const RECURSIVE_MARK: &str = "--recursive";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchScope {
    pub program: String,
    pub root: String,
    pub rules: Vec<SearchGlobRule>,
    pub include_hidden: bool,
    pub recursive: bool,
    pub last_match_wins: bool,
    pub case_sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SearchExtractOutcome {
    NotSearch,
    Unresolved,
    Scopes {
        scopes: Vec<SearchScope>,
        extra_reads: Vec<String>,
    },
}

fn os_default_case_sensitive() -> bool {
    !cfg!(any(windows, target_os = "macos"))
}

/// Decodes ordered wire search rules (`"+"` include, `"-"` exclude) into `SearchGlobRule`.
#[must_use]
pub fn decode_ordered_search_rules(raw: &[String]) -> Vec<SearchGlobRule> {
    raw.iter()
        .filter_map(|entry| {
            if let Some(neg) = entry.strip_prefix('-') {
                (!neg.is_empty()).then(|| SearchGlobRule::Exclude(neg.to_owned()))
            } else if let Some(pos) = entry.strip_prefix('+') {
                if let Some(neg) = pos.strip_prefix('!') {
                    (!neg.is_empty()).then(|| SearchGlobRule::Exclude(neg.to_owned()))
                } else {
                    (!pos.is_empty()).then(|| SearchGlobRule::Include(pos.to_owned()))
                }
            } else if let Some(neg) = entry.strip_prefix('!') {
                (!neg.is_empty()).then(|| SearchGlobRule::Exclude(neg.to_owned()))
            } else {
                (!entry.is_empty()).then(|| SearchGlobRule::Include(entry.clone()))
            }
        })
        .collect()
}

/// Evaluates an agent search tool call (`Grep`, `Glob`, `LS`) against the protected-path catalogue.
#[must_use]
pub fn analyze_search_tool_scope(
    tool_name: &str,
    root: &str,
    globs: &[String],
    excludes: &[String],
    include_hidden: bool,
    cwd: Option<&str>,
) -> (Vec<SecondaryAction>, bool) {
    let mut rules = Vec::new();
    for raw in globs {
        if let Some(neg) = raw.strip_prefix('!') {
            rules.push(SearchGlobRule::Exclude(neg.to_owned()));
        } else {
            rules.push(SearchGlobRule::Include(raw.clone()));
        }
    }
    for ex in excludes {
        rules.push(SearchGlobRule::Exclude(ex.clone()));
    }
    analyze_search_tool_scope_with_rules(tool_name, root, &rules, include_hidden, cwd)
}

/// Evaluates an agent search tool call using rules in exact JSON appearance order.
#[must_use]
pub fn analyze_search_tool_scope_with_rules(
    tool_name: &str,
    root: &str,
    rules: &[SearchGlobRule],
    include_hidden: bool,
    cwd: Option<&str>,
) -> (Vec<SecondaryAction>, bool) {
    let Ok(protected) = default_protected_path_catalog() else {
        return (Vec::new(), true);
    };
    let cwds = CwdState::from_start(cwd);
    let trimmed_root = root.trim();
    let resolved = if trimmed_root.is_empty() {
        cwds
    } else {
        resolve_against_cwds(&cwds, trimmed_root)
    };
    let case_sensitive = os_default_case_sensitive();
    match resolved {
        CwdState::Unknown => (Vec::new(), true),
        CwdState::Unspecified => {
            if trimmed_root.is_empty() {
                (Vec::new(), true)
            } else {
                let scope = SearchScope {
                    program: tool_name.to_owned(),
                    root: strip_trailing_wildcard(trimmed_root),
                    rules: rules.to_vec(),
                    include_hidden,
                    recursive: true,
                    last_match_wins: true,
                    case_sensitive,
                };
                (analyze_search_scope(&scope, protected), false)
            }
        }
        CwdState::Known(roots) => {
            let mut out = Vec::new();
            for r in roots {
                let scope = SearchScope {
                    program: tool_name.to_owned(),
                    root: strip_trailing_wildcard(&r),
                    rules: rules.to_vec(),
                    include_hidden,
                    recursive: true,
                    last_match_wins: true,
                    case_sensitive,
                };
                out.extend(analyze_search_scope(&scope, protected));
            }
            (out, false)
        }
    }
}

pub(crate) fn extract_clause_search_scopes(
    catalog: &ArgumentRoleCatalog,
    name: &str,
    args: &[String],
    cwds: &CwdState,
) -> SearchExtractOutcome {
    let Some(profile) = catalog.search_profiles_named(name).find(|p| {
        p.subcommand
            .as_deref()
            .is_none_or(|sub| first_operand_of(catalog, p, args).as_deref() == Some(sub))
    }) else {
        return SearchExtractOutcome::NotSearch;
    };
    let recursive = profile.recursive_by_default
        || has_flag_in_scan(catalog, profile, args, |p| &p.recursive_flags, false);
    if !recursive {
        return SearchExtractOutcome::NotSearch;
    }

    let has_ignore_flag = has_flag_in_scan(catalog, profile, args, |p| &p.ignore_when_flags, true);
    let has_exec_action = has_flag_in_scan(catalog, profile, args, |p| &p.exec_action_flags, true);
    if has_ignore_flag && !has_exec_action {
        return SearchExtractOutcome::NotSearch;
    }

    let include_hidden = profile.hidden_by_default
        || has_flag_in_scan(catalog, profile, args, |p| &p.hidden_flags, false);
    let has_pattern_flag = has_flag_in_scan(catalog, profile, args, |p| &p.pattern_flags, false);
    let has_files_flag = has_flag_in_scan(catalog, profile, args, |p| &p.files_flags, true);
    let has_deref = has_flag_in_scan(catalog, profile, args, |p| &p.dereference_flags, false);
    let ignore_case = profile.case_insensitive
        || has_flag_in_scan(catalog, profile, args, |p| &p.ignore_case_flags, false);

    let mut rules = Vec::new();
    let mut explicit_roots = Vec::new();
    let mut extra_reads = Vec::new();
    let mut operands = Vec::new();
    let mut after_sep = false;

    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if !after_sep && arg == "--" {
            after_sep = true;
            i = i.saturating_add(1);
            continue;
        }
        if !after_sep && is_flag_token(catalog, arg) {
            if let Some((flag_part, val)) = split_attached_value(arg) {
                classify_flag_value(
                    profile,
                    flag_part,
                    val,
                    &mut rules,
                    &mut explicit_roots,
                    &mut extra_reads,
                );
                i = i.saturating_add(1);
                continue;
            }
            if let Some(bundle) = profile.short_bundle_value(arg) {
                let (flag_ch, val, step) = match bundle {
                    ShortBundleValue::Attached { flag, value } => (flag, Some(value), 1),
                    ShortBundleValue::NextArg { flag } => {
                        (flag, args.get(i.saturating_add(1)).map(String::as_str), 2)
                    }
                };
                if let Some(v) = val {
                    let flag_str = format!("-{flag_ch}");
                    classify_flag_value(
                        profile,
                        &flag_str,
                        v,
                        &mut rules,
                        &mut explicit_roots,
                        &mut extra_reads,
                    );
                }
                i = i.saturating_add(step);
                continue;
            }
            if profile.takes_value_flag(arg) {
                if let Some(val) = args.get(i.saturating_add(1)) {
                    classify_flag_value(
                        profile,
                        arg,
                        val,
                        &mut rules,
                        &mut explicit_roots,
                        &mut extra_reads,
                    );
                }
                i = i.saturating_add(2);
                continue;
            }
            i = i.saturating_add(1);
            continue;
        }
        operands.push(arg.clone());
        i = i.saturating_add(1);
    }

    if let Some(sub) = profile.subcommand.as_deref()
        && operands.first().map(String::as_str) == Some(sub)
    {
        operands.remove(0);
    }
    let drop_pattern_operand = (!has_files_flag
        && profile.skip_first_operand_if_no_pattern_flag
        && !has_pattern_flag
        && !operands.is_empty())
        || (profile.skip_first_when_two_or_more_operands && operands.len() >= 2);
    if drop_pattern_operand {
        operands.remove(0);
    }
    explicit_roots.extend(operands);

    if has_deref && (!rules.is_empty() || !include_hidden) {
        return SearchExtractOutcome::Unresolved;
    }

    let mut resolved_roots = BTreeSet::new();
    if explicit_roots.is_empty() {
        match cwds {
            CwdState::Known(dirs) => resolved_roots.extend(dirs.iter().cloned()),
            CwdState::Unknown => return SearchExtractOutcome::Unresolved,
            CwdState::Unspecified => {
                let _ = resolved_roots.insert(".".to_owned());
            }
        }
    } else {
        for raw_root in explicit_roots {
            let cleaned = strip_trailing_wildcard(&raw_root);
            if cleaned.is_empty() {
                continue;
            }
            match resolve_against_cwds(cwds, &cleaned) {
                CwdState::Known(dirs) => resolved_roots.extend(dirs),
                CwdState::Unknown => return SearchExtractOutcome::Unresolved,
                CwdState::Unspecified => {
                    let _ = resolved_roots.insert(canonicalize_path_lex(&cleaned));
                }
            }
        }
    }

    let case_sensitive = !ignore_case && os_default_case_sensitive();
    let scopes = resolved_roots
        .into_iter()
        .map(|root| SearchScope {
            program: name.to_owned(),
            root,
            rules: rules.clone(),
            include_hidden,
            recursive: true,
            last_match_wins: profile.last_match_wins,
            case_sensitive,
        })
        .collect();
    SearchExtractOutcome::Scopes {
        scopes,
        extra_reads,
    }
}

/// Returns at most one collapsed `file.read` probe per reachable protected-path class.
#[must_use]
pub fn analyze_search_scope(
    scope: &SearchScope,
    catalog: &ProtectedPathCatalog,
) -> Vec<SecondaryAction> {
    let root = canonicalize_path_lex(&scope.root);
    let direct_classes: Vec<ProtectedPathClass> = catalog
        .classify(&root)
        .into_iter()
        .filter(|c| *c != ProtectedPathClass::SessionTmp)
        .collect();
    let command = if scope.recursive {
        format!("{} {RECURSIVE_MARK}", scope.program)
    } else {
        scope.program.clone()
    };
    if !direct_classes.is_empty() {
        return vec![SecondaryAction {
            command,
            action_class: ActionClass::FileRead,
            target: root,
        }];
    }
    if !scope.recursive {
        return Vec::new();
    }

    let ctx = GlobEvalContext {
        include_hidden: scope.include_hidden,
        last_match_wins: scope.last_match_wins,
        case_sensitive: scope.case_sensitive,
        extension_suffixes: &catalog.extension_suffixes,
        rules: &scope.rules,
    };
    let groups = [
        (ProtectedPathClass::CredStore, &catalog.cred_store),
        (ProtectedPathClass::PrivateKey, &catalog.private_key),
        (ProtectedPathClass::AgentControl, &catalog.agent_control),
        (ProtectedPathClass::GrdrControl, &catalog.grdr_control),
        (
            ProtectedPathClass::MonitoringConfig,
            &catalog.monitoring_config,
        ),
        (ProtectedPathClass::AgentStore, &catalog.agent_store),
        (ProtectedPathClass::BrowserStore, &catalog.browser_store),
        (ProtectedPathClass::Autorun, &catalog.autorun),
    ];
    let mut probes = Vec::new();
    for (class, rules) in groups {
        if let Some(rep) = first_reachable_probe(&root, rules, &ctx)
            && catalog.classify(&rep).contains(&class)
        {
            probes.push(SecondaryAction {
                command: command.clone(),
                action_class: ActionClass::FileRead,
                target: rep,
            });
        }
    }
    probes
}

fn has_flag_in_scan(
    catalog: &ArgumentRoleCatalog,
    profile: &SearchProfile,
    args: &[String],
    pick: impl Fn(&SearchProfile) -> &[FlagSpelling],
    exact: bool,
) -> bool {
    let target_flags = pick(profile);
    if target_flags.is_empty() {
        return false;
    }
    let mut i = 0usize;
    let mut in_exec = false;
    while let Some(arg) = args.get(i) {
        if in_exec {
            if arg == ";" || arg == "+" {
                in_exec = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        if arg == "--" {
            break;
        }
        if is_flag_token(catalog, arg) {
            let hit = target_flags.iter().any(|f| {
                if exact {
                    f.matches_exact(arg)
                } else {
                    f.matches(arg)
                }
            });
            if hit {
                return true;
            }
            if matches!(arg.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                in_exec = true;
                i = i.saturating_add(1);
                continue;
            }
            if consumes_next_arg(profile, arg) {
                i = i.saturating_add(2);
                continue;
            }
        }
        i = i.saturating_add(1);
    }
    false
}

fn classify_flag_value(
    profile: &SearchProfile,
    flag: &str,
    val: &str,
    rules: &mut Vec<SearchGlobRule>,
    roots: &mut Vec<String>,
    extra_reads: &mut Vec<String>,
) {
    if profile.glob_flags.iter().any(|f| f.matches_exact(flag)) {
        if let Some(neg) = val.strip_prefix('!') {
            rules.push(SearchGlobRule::Exclude(neg.to_owned()));
        } else {
            rules.push(SearchGlobRule::Include(val.to_owned()));
        }
    } else if profile
        .exclude_dir_flags
        .iter()
        .any(|f| f.matches_exact(flag))
    {
        rules.push(SearchGlobRule::ExcludeDir(val.to_owned()));
    } else if profile
        .exclude_file_flags
        .iter()
        .any(|f| f.matches_exact(flag))
    {
        rules.push(SearchGlobRule::ExcludeFile(val.to_owned()));
    } else if profile.exclude_flags.iter().any(|f| f.matches_exact(flag)) {
        rules.push(SearchGlobRule::Exclude(val.to_owned()));
    } else if profile.root_flags.iter().any(|f| f.matches_exact(flag)) {
        roots.push(val.to_owned());
    }
    if profile.file_flags.iter().any(|f| f.matches_exact(flag)) {
        extra_reads.push(val.to_owned());
    }
}

fn strip_trailing_wildcard(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(prefix) = s.strip_suffix("/*").or_else(|| s.strip_suffix("/**")) {
        s = prefix.to_owned();
    }
    s
}

fn consumes_next_arg(profile: &SearchProfile, arg: &str) -> bool {
    if split_attached_value(arg).is_some() {
        return false;
    }
    match profile.short_bundle_value(arg) {
        Some(ShortBundleValue::Attached { .. }) => false,
        Some(ShortBundleValue::NextArg { .. }) => true,
        None => profile.takes_value_flag(arg),
    }
}

fn split_attached_value(arg: &str) -> Option<(&str, &str)> {
    let (flag, val) = arg.split_once(['=', ':'])?;
    (!flag.is_empty() && !val.is_empty()).then_some((flag, val))
}

fn is_flag_token(catalog: &ArgumentRoleCatalog, arg: &str) -> bool {
    (arg.starts_with('-') && arg.len() > 1) || catalog.is_switch(arg)
}

fn first_operand_of(
    catalog: &ArgumentRoleCatalog,
    profile: &SearchProfile,
    args: &[String],
) -> Option<String> {
    let mut i = 0usize;
    let mut after_sep = false;
    while let Some(arg) = args.get(i) {
        if !after_sep && arg == "--" {
            after_sep = true;
            i = i.saturating_add(1);
            continue;
        }
        if !after_sep && is_flag_token(catalog, arg) {
            if consumes_next_arg(profile, arg) {
                i = i.saturating_add(2);
            } else {
                i = i.saturating_add(1);
            }
            continue;
        }
        return Some(arg.to_ascii_lowercase());
    }
    None
}
