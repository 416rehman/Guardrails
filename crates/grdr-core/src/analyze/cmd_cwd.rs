// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Tracks working directories across shell clauses, wrapper chdirs, and `cd X || ...` branches.

use std::collections::BTreeSet;

use crate::analyze::cmd::CanonicalClause;
use crate::analyze::path::{canonicalize_path_lex, has_unresolved_path_syntax};
use crate::analyze::path_rules::{is_tilde_user_path, is_windows_drive_head};

const MAX_TRACKED_CWDS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CwdState {
    Known(BTreeSet<String>),
    /// Working directory cannot be resolved, such as after `cd $UNKNOWN` or `cd -`.
    Unknown,
    /// Caller supplied no starting directory and no `cd` failed to resolve.
    Unspecified,
}

impl CwdState {
    pub(crate) fn from_start(start_cwd: Option<&str>) -> Self {
        match start_cwd.map(str::trim).filter(|s| !s.is_empty()) {
            Some(dir) if is_unresolved_dir_token(dir) => Self::Unknown,
            Some(dir) => Self::Known(BTreeSet::from([canonicalize_path_lex(dir)])),
            None => Self::Unspecified,
        }
    }

    fn union(self, other: Self) -> Self {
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

/// Returns `(clause, effective_cwds)` for each clause, advancing `cd` and `|| exit` / `|| true`.
pub(crate) fn track_command_cwds<'a>(
    clauses: &'a [CanonicalClause],
    start_cwd: Option<&str>,
) -> Vec<(&'a CanonicalClause, CwdState)> {
    let initial = CwdState::from_start(start_cwd);
    let mut current = initial.clone();
    let mut pending_or: Option<(CwdState, CwdState)> = None;
    let mut pending_and: Option<(CwdState, CwdState)> = None;
    let mut out = Vec::with_capacity(clauses.len());

    for clause in clauses {
        let base_cwd = current.clone();
        if let Some(chdir) = extract_prefix_chdir(&clause.argv) {
            let effective = resolve_against_cwds(&base_cwd, &chdir);
            out.push((clause, effective));
        } else {
            out.push((clause, base_cwd.clone()));
        }

        let sep = clause.separator.as_str();
        if let Some((prev, target)) = pending_or.take() {
            current = if is_terminating_clause(&clause.argv) {
                target
            } else {
                prev.union(target)
            };
            if sep == "end" {
                current = initial.clone();
                pending_and = None;
            }
            continue;
        }

        if let Some((prev, target)) = pending_and.take() {
            if is_cd_clause(&clause.argv) {
                let next = cd_target_state(&target, &clause.argv);
                current = match sep {
                    "and" => {
                        pending_and = Some((prev, next.clone()));
                        next
                    }
                    "or" => {
                        pending_or = Some((prev.union(target), next));
                        current
                    }
                    "end" => {
                        current = initial.clone();
                        continue;
                    }
                    _ => prev.union(next),
                };
                continue;
            }
            current = match sep {
                "and" => {
                    pending_and = Some((prev, target.clone()));
                    target
                }
                "end" => initial.clone(),
                _ => prev.union(target),
            };
            continue;
        }

        if is_cd_clause(&clause.argv) {
            let target = cd_target_state(&current, &clause.argv);
            match sep {
                "or" => pending_or = Some((current.clone(), target)),
                "and" => {
                    pending_and = Some((current.clone(), target.clone()));
                    current = target;
                }
                "end" => current = initial.clone(),
                _ => current = target,
            }
        } else if sep == "end" {
            // `canonicalise_inner` emits sub-shell/wrapper trees terminated with `end` before
            // continuing sibling clauses, so reset to the caller's start directory here.
            current = initial.clone();
        }
    }
    out
}

/// Extracts `-C`, `-D`, `--chdir`, or `--directory` from `env`, `sudo`, `git`, or `tar`.
pub(crate) fn extract_prefix_chdir(argv: &[String]) -> Option<String> {
    let mut cur = argv;
    let mut chosen = None;
    for _ in 0..8 {
        let Some((first, rest)) = cur.split_first() else {
            break;
        };
        let bin = first
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(first)
            .to_ascii_lowercase();
        match bin.as_str() {
            "env" => {
                if let Some((dir, next)) = scan_wrapper_chdir(
                    rest,
                    &["-C", "--chdir"],
                    &["-u", "-a", "--unset", "--argv0"],
                    false,
                ) {
                    chosen = Some(dir);
                    cur = next;
                } else {
                    break;
                }
            }
            "sudo" => {
                if let Some((dir, next)) = scan_wrapper_chdir(
                    rest,
                    &["-D", "--chdir"],
                    &[
                        "-u",
                        "-g",
                        "-C",
                        "-R",
                        "-T",
                        "-h",
                        "-p",
                        "-r",
                        "-t",
                        "-U",
                        "--user",
                        "--group",
                        "--host",
                        "--close-from",
                        "--chroot",
                        "--command-timeout",
                        "--prompt",
                        "--role",
                        "--type",
                        "--other-user",
                    ],
                    false,
                ) {
                    chosen = Some(dir);
                    cur = next;
                } else {
                    break;
                }
            }
            "git" => {
                if let Some((dir, _)) = scan_wrapper_chdir(
                    rest,
                    &["-C"],
                    &[
                        "-c",
                        "--git-dir",
                        "--work-tree",
                        "--namespace",
                        "--super-prefix",
                    ],
                    false,
                ) {
                    return Some(dir);
                }
                break;
            }
            "tar" => {
                if let Some((dir, _)) = scan_wrapper_chdir(
                    rest,
                    &["-C", "--directory"],
                    &["-f", "--file", "-T", "--files-from", "-X", "--exclude-from"],
                    true,
                ) {
                    return Some(dir);
                }
                break;
            }
            "nohup" | "time" | "setsid" | "command" | "exec" => {
                cur = rest;
            }
            _ => break,
        }
    }
    chosen
}

fn scan_wrapper_chdir<'a>(
    args: &'a [String],
    chdir_flags: &[&str],
    other_value_flags: &[&str],
    allow_mid_command: bool,
) -> Option<(String, &'a [String])> {
    let mut found = None;
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            return found.map(|d| (d, args.get(i.saturating_add(1)..).unwrap_or(&[])));
        }
        if let Some((flag, val)) = arg.split_once('=')
            && chdir_flags.contains(&flag)
            && !val.is_empty()
        {
            found = Some(val.to_owned());
            i = i.saturating_add(1);
            continue;
        }
        if chdir_flags.contains(&arg.as_str()) {
            let val = args.get(i.saturating_add(1))?;
            found = Some(val.clone());
            i = i.saturating_add(2);
            continue;
        }
        if other_value_flags.contains(&arg.as_str()) {
            i = i.saturating_add(2);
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
        if !allow_mid_command {
            return found.map(|d| (d, args.get(i..).unwrap_or(&[])));
        }
        i = i.saturating_add(1);
    }
    found.map(|d| (d, &[][..]))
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

fn is_cd_clause(argv: &[String]) -> bool {
    matches!(
        argv.first().map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("cd" | "pushd" | "set-location" | "sl" | "chdir")
    )
}

fn is_terminating_clause(argv: &[String]) -> bool {
    matches!(
        argv.first().map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("exit" | "return")
    )
}

fn cd_target_state(current: &CwdState, argv: &[String]) -> CwdState {
    let mut args = argv.iter().skip(1).peekable();
    while let Some(arg) = args.peek() {
        if *arg == "--" {
            let _ = args.next();
            break;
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
