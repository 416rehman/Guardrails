// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Tracks working directories across shell clauses, wrapper chdirs, subshells, and `cd X || ...`.

use std::collections::BTreeSet;

use crate::analyze::arg_roles::ArgumentRoleCatalog;
use crate::analyze::cmd::CanonicalClause;
use crate::analyze::path::{canonicalize_path_lex, has_unresolved_path_syntax};
use crate::analyze::path_rules::{is_tilde_user_path, is_windows_drive_head};
use crate::analyze::search_profiles::{ChdirWrapper, CwdRules};

const MAX_TRACKED_CWDS: usize = 16;
const MAX_DIR_STACK: usize = 32;
const MAX_WRAPPER_HOPS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CwdState {
    Known(BTreeSet<String>),
    /// Working directory cannot be resolved, such as after `cd $UNKNOWN`, `cd -`, or empty `popd`.
    Unknown,
    /// Caller supplied no starting directory and no `cd` failed to resolve.
    Unspecified,
}

#[derive(Clone)]
struct TrackState {
    current: CwdState,
    pending_or: Option<(CwdState, CwdState)>,
    pending_and: Option<(CwdState, CwdState)>,
    dir_stack: Vec<CwdState>,
}

impl CwdState {
    pub(crate) fn from_start(start_cwd: Option<&str>) -> Self {
        match start_cwd.map(str::trim).filter(|s| !s.is_empty()) {
            Some(dir) if is_unresolved_dir_token(dir) => Self::Unknown,
            Some(dir) => Self::Known(BTreeSet::from([canonicalize_path_lex(dir)])),
            None => Self::Unspecified,
        }
    }

    pub(crate) fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Known(mut a), Self::Known(b)) => {
                for dir in b {
                    if a.len() >= MAX_TRACKED_CWDS {
                        return Self::Unknown;
                    }
                    a.insert(dir);
                }
                Self::Known(a)
            }
            (Self::Known(a), Self::Unspecified) | (Self::Unspecified, Self::Known(a)) => {
                Self::Known(a)
            }
            (Self::Unspecified, Self::Unspecified) => Self::Unspecified,
        }
    }
}

impl TrackState {
    fn new(start: CwdState) -> Self {
        Self {
            current: start,
            pending_or: None,
            pending_and: None,
            dir_stack: Vec::new(),
        }
    }
}

/// Returns `(clause, effective_cwds)` for each clause, isolating wrapper subtrees and subshells.
pub(crate) fn track_command_cwds<'a>(
    catalog: &ArgumentRoleCatalog,
    clauses: &'a [CanonicalClause],
    start_cwd: Option<&str>,
) -> Vec<(&'a CanonicalClause, CwdState)> {
    let initial = CwdState::from_start(start_cwd);
    let mut outer = TrackState::new(initial.clone());
    let mut wrapper = TrackState::new(initial.clone());
    let mut scope_stack: Vec<TrackState> = Vec::new();
    let mut wrapper_stack: Vec<TrackState> = Vec::new();
    let mut out = Vec::with_capacity(clauses.len());

    for clause in clauses {
        let (state, stack) = if clause.from_wrapper {
            (&mut wrapper, &mut wrapper_stack)
        } else {
            (&mut outer, &mut scope_stack)
        };
        let target_depth = usize::try_from(clause.subshell_depth).unwrap_or(0);
        while stack.len() < target_depth {
            stack.push(state.clone());
        }
        while stack.len() > target_depth {
            if let Some(prev) = stack.pop() {
                *state = prev;
            }
        }

        let base_cwd = state.current.clone();
        let chdirs = extract_prefix_chdirs(catalog, &clause.argv);
        let effective = if chdirs.is_empty() {
            base_cwd
        } else {
            let mut acc: Option<CwdState> = None;
            let mut last = base_cwd.clone();
            for dir in &chdirs {
                let next = resolve_against_cwds(&base_cwd, dir);
                last = next.clone();
                acc = Some(acc.map_or(next.clone(), |prev| prev.union(next)));
            }
            if chdirs.len() > 1 {
                acc.unwrap_or(last)
            } else {
                last
            }
        };
        out.push((clause, effective));
        advance_state(&catalog.cwd_rules, state, clause, &initial);
    }
    out
}

fn advance_state(
    rules: &CwdRules,
    state: &mut TrackState,
    clause: &CanonicalClause,
    initial: &CwdState,
) {
    let sep = clause.separator.as_str();
    let head = head_cmd(&clause.argv);
    let is_cd = head
        .as_deref()
        .is_some_and(|h| rules.cd_commands.contains(h));
    let is_pushd = head.as_deref() == Some("pushd");
    let is_popd = head
        .as_deref()
        .is_some_and(|h| rules.popd_commands.contains(h));
    let is_term = head
        .as_deref()
        .is_some_and(|h| rules.terminator_commands.contains(h));

    if let Some((prev, target)) = state.pending_or.take() {
        if is_cd || is_popd {
            let next = if is_popd {
                popd_target_state(state)
            } else {
                cd_target_state(rules, &prev, &clause.argv)
            };
            match sep {
                "and" => {
                    state.pending_and = Some((prev.union(target), next.clone()));
                    state.current = next;
                }
                "or" => {
                    state.pending_or = Some((prev.union(target), next));
                }
                "end" => {
                    state.current = initial.clone();
                }
                _ => {
                    state.current = target.union(next);
                }
            }
            return;
        }
        state.current = if is_term { target } else { prev.union(target) };
        if sep == "end" {
            state.current = initial.clone();
            state.pending_and = None;
        }
        return;
    }

    if let Some((prev, target)) = state.pending_and.take() {
        if is_cd || is_popd {
            let next = if is_popd {
                popd_target_state(state)
            } else {
                cd_target_state(rules, &target, &clause.argv)
            };
            state.current = match sep {
                "and" => {
                    state.pending_and = Some((prev, next.clone()));
                    next
                }
                "or" => {
                    state.pending_or = Some((prev.union(target), next));
                    state.current.clone()
                }
                "end" => initial.clone(),
                _ => prev.union(next),
            };
            return;
        }
        state.current = match sep {
            "and" => {
                state.pending_and = Some((prev, target.clone()));
                target
            }
            "or" => {
                state.pending_or = Some((prev, target));
                state.current.clone()
            }
            "end" => initial.clone(),
            _ => prev.union(target),
        };
        return;
    }

    if is_cd {
        if is_pushd && state.dir_stack.len() < MAX_DIR_STACK {
            state.dir_stack.push(state.current.clone());
        }
        let target = cd_target_state(rules, &state.current, &clause.argv);
        match sep {
            "or" => state.pending_or = Some((state.current.clone(), target)),
            "and" => {
                state.pending_and = Some((state.current.clone(), target.clone()));
                state.current = target;
            }
            "end" => state.current = initial.clone(),
            _ => state.current = target,
        }
    } else if is_popd {
        let target = popd_target_state(state);
        match sep {
            "or" => state.pending_or = Some((state.current.clone(), target)),
            "and" => {
                state.pending_and = Some((state.current.clone(), target.clone()));
                state.current = target;
            }
            "end" => state.current = initial.clone(),
            _ => state.current = target,
        }
    } else if clause.from_wrapper && sep == "end" {
        *state = TrackState::new(initial.clone());
    }
}

fn popd_target_state(state: &mut TrackState) -> CwdState {
    state.dir_stack.pop().unwrap_or(CwdState::Unknown)
}

/// Extracts directory overrides declared in `cwd_rules.chdir_wrappers`.
pub(crate) fn extract_prefix_chdirs(catalog: &ArgumentRoleCatalog, argv: &[String]) -> Vec<String> {
    let rules = &catalog.cwd_rules;
    let mut cur = argv;
    let mut chosen = Vec::new();
    for _ in 0..MAX_WRAPPER_HOPS {
        let Some((first, rest)) = cur.split_first() else {
            break;
        };
        let bin = normalize_bin(catalog, first);
        if rules.passthrough_wrappers.contains(&bin) {
            cur = rest;
            continue;
        }
        let Some(wrapper) = rules.chdir_wrappers.iter().find(|w| w.names.contains(&bin)) else {
            break;
        };
        let (dirs, next) = scan_wrapper_chdirs(rest, wrapper);
        if !dirs.is_empty() {
            chosen.extend(dirs);
        }
        if wrapper.allow_mid_command || next.is_empty() {
            break;
        }
        cur = next;
    }
    chosen
}

fn scan_wrapper_chdirs<'a>(
    args: &'a [String],
    wrapper: &ChdirWrapper,
) -> (Vec<String>, &'a [String]) {
    let mut found = Vec::new();
    let mut i = 0usize;
    let mut saw_first = false;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            return (found, args.get(i.saturating_add(1)..).unwrap_or(&[]));
        }
        if let Some((flag, val)) = arg.split_once('=')
            && wrapper.chdir_flags.iter().any(|f| f.matches_exact(flag))
            && !val.is_empty()
        {
            found.push(val.to_owned());
            i = i.saturating_add(1);
            continue;
        }
        if let Some(val) = match_attached_short_value(&wrapper.chdir_flags, arg) {
            found.push(val.to_owned());
            i = i.saturating_add(1);
            continue;
        }
        if wrapper.chdir_flags.iter().any(|f| f.matches_exact(arg)) {
            if let Some(val) = args.get(i.saturating_add(1)) {
                found.push(val.clone());
            }
            i = i.saturating_add(2);
            continue;
        }
        if match_attached_short_value(&wrapper.value_flags, arg).is_some() {
            i = i.saturating_add(1);
            continue;
        }
        if wrapper.value_flags.iter().any(|f| f.matches_exact(arg)) {
            i = i.saturating_add(2);
            continue;
        }
        if !saw_first
            && !wrapper.bundle_value_flags.is_empty()
            && !arg.is_empty()
            && arg.bytes().all(|b| b.is_ascii_alphabetic())
        {
            saw_first = true;
            let mut offset = 1usize;
            for ch in arg.chars() {
                if wrapper.bundle_value_flags.contains(&ch) {
                    if ch == 'C'
                        && let Some(val) = args.get(i.saturating_add(offset))
                    {
                        found.push(val.clone());
                    }
                    offset = offset.saturating_add(1);
                }
            }
            i = i.saturating_add(offset);
            continue;
        }
        if arg.contains('=') && !arg.starts_with('-') {
            i = i.saturating_add(1);
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            i = i.saturating_add(1);
            continue;
        }
        if !wrapper.allow_mid_command {
            return (found, args.get(i..).unwrap_or(&[]));
        }
        saw_first = true;
        i = i.saturating_add(1);
    }
    (found, &[][..])
}

fn match_attached_short_value<'a>(
    flags: &[crate::analyze::arg_roles::FlagSpelling],
    arg: &'a str,
) -> Option<&'a str> {
    let rest = arg.strip_prefix('-')?;
    if rest.starts_with('-') || rest.len() < 2 {
        return None;
    }
    let ch = rest.chars().next()?;
    let is_short = flags.iter().any(
        |f| matches!(f, crate::analyze::arg_roles::FlagSpelling::Short(letter) if *letter == ch),
    );
    if !is_short {
        return None;
    }
    let tail = rest.get(ch.len_utf8()..)?;
    (!tail.is_empty()).then_some(tail)
}

fn normalize_bin(catalog: &ArgumentRoleCatalog, raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase();
    catalog
        .executable_suffixes
        .iter()
        .find_map(|suffix| base.strip_suffix(suffix.as_str()))
        .map_or(base.clone(), str::to_owned)
}

fn head_cmd(argv: &[String]) -> Option<String> {
    argv.first().map(|s| s.to_ascii_lowercase())
}

pub(crate) fn resolve_against_cwds(cwds: &CwdState, word: &str) -> CwdState {
    let trimmed = word.trim();
    if trimmed.is_empty() || is_unresolved_dir_token(trimmed) {
        return CwdState::Unknown;
    }
    if is_absolute_or_home(trimmed) {
        let canon = canonicalize_path_lex(trimmed);
        return if has_unresolved_path_syntax(&canon) {
            CwdState::Unknown
        } else {
            CwdState::Known(BTreeSet::from([canon]))
        };
    }
    match cwds {
        CwdState::Known(dirs) => {
            let mut out = BTreeSet::new();
            for base in dirs {
                let joined = join_path(base, trimmed);
                if has_unresolved_path_syntax(&joined) {
                    return CwdState::Unknown;
                }
                out.insert(joined);
                if out.len() > MAX_TRACKED_CWDS {
                    return CwdState::Unknown;
                }
            }
            CwdState::Known(out)
        }
        CwdState::Unknown => CwdState::Unknown,
        CwdState::Unspecified => CwdState::Known(BTreeSet::from([canonicalize_path_lex(trimmed)])),
    }
}

pub(crate) fn is_absolute_or_home(path: &str) -> bool {
    let clean = path.replace('\\', "/");
    clean.starts_with('/')
        || clean == "~"
        || clean.starts_with("~/")
        || is_windows_drive_head(&clean)
}

pub(crate) fn is_path_like_arg(arg: &str) -> bool {
    let trimmed = arg.trim();
    if trimmed.is_empty() || trimmed == "-" || trimmed.contains("://") {
        return false;
    }
    trimmed.starts_with(['/', '\\', '~', '.'])
        || trimmed.contains(['/', '\\'])
        || is_windows_drive_head(trimmed)
}

fn is_unresolved_dir_token(word: &str) -> bool {
    let clean = word.trim();
    clean == "-"
        || clean.contains('$')
        || clean.contains('`')
        || is_tilde_user_path(clean)
        || has_unresolved_path_syntax(clean)
}

fn cd_target_state(rules: &CwdRules, current: &CwdState, argv: &[String]) -> CwdState {
    let mut args = argv.iter().skip(1).peekable();
    while let Some(arg) = args.peek() {
        let low = arg.to_ascii_lowercase();
        if *arg == "--" {
            let _ = args.next();
            break;
        }
        if rules.cd_ignore_switches.contains(&low) {
            let _ = args.next();
            continue;
        }
        if let Some((flag, val)) = arg.split_once(':')
            && rules.cd_value_flags.iter().any(|f| f.matches(flag))
            && !val.is_empty()
        {
            return resolve_against_cwds(current, val);
        }
        if rules.cd_value_flags.iter().any(|f| f.matches(arg)) {
            let _ = args.next();
            return match args.next() {
                Some(val) => resolve_against_cwds(current, val),
                None => CwdState::Unknown,
            };
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let _ = args.next();
            continue;
        }
        break;
    }
    match args.next() {
        None => CwdState::Known(BTreeSet::from(["~".to_owned()])),
        Some(dir) => resolve_against_cwds(current, dir),
    }
}

fn join_path(base: &str, rel: &str) -> String {
    let base_trim = base.trim_end_matches('/');
    let rel_clean = rel.trim_start_matches("./");
    let joined = if base_trim.is_empty() {
        format!("/{rel_clean}")
    } else {
        format!("{base_trim}/{rel}")
    };
    canonicalize_path_lex(&joined)
}
