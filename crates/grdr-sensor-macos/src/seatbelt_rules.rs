// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The file rules of a generated Seatbelt profile: what the contained process may read, which
//! credential stores it may never touch, and which hook files it may never rewrite. macOS volumes
//! are case-insensitive by default, so every deny matches its path in any letter case.

use grdr_fastpath::manifest::{EMBEDDED_ESSENTIALS_LISTS_YAML, EMBEDDED_SECRET_PATHS_YAML};

use crate::MacOsSensorError;
use crate::catalogue::HarnessCatalogue;

/// System locations a process needs to load and run: the OS, its libraries and frameworks,
/// system configuration, device nodes, and the usual install roots for developer tools.
const SYSTEM_READ_ROOTS: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library",
    "/Applications",
    "/opt",
    "/private/etc",
    "/private/var/db/timezone",
    "/dev",
];
/// The pack lists that name credential stores, as paths relative to the home directory.
const CREDENTIAL_LISTS: &[(&str, &str)] = &[
    (EMBEDDED_SECRET_PATHS_YAML, "credential_stores"),
    (EMBEDDED_ESSENTIALS_LISTS_YAML, "credential_stores"),
];
/// Path characters that stand for themselves inside a bracket expression.
const BRACKETED_PUNCTUATION: &str = " .-_~@+,=%:#!&'()";

/// The directories the profile lets the process read, besides its writable ones.
pub(crate) fn read_allow_rules(home: Option<&str>, extra_roots: &[&str]) -> Vec<String> {
    SYSTEM_READ_ROOTS
        .iter()
        .copied()
        .chain(home)
        .chain(extra_roots.iter().copied())
        .map(|root| format!("(allow file-read* (subpath \"{root}\"))"))
        .collect()
}

/// Denies reads and writes of every credential store the packs name under `home`, and of each
/// `protected` path. The packs are compiled in, so the default set is never empty.
pub(crate) fn protected_deny_rules(
    home: Option<&str>,
    protected: &[String],
) -> Result<Vec<String>, MacOsSensorError> {
    let mut paths: Vec<String> = protected.to_vec();
    if let Some(home) = home {
        let stores = default_credential_stores();
        if stores.is_empty() {
            return Err(MacOsSensorError::Seatbelt(
                "the credential store lists in the packs are empty".into(),
            ));
        }
        for rel in stores {
            paths.push(format!("{home}/{rel}"));
        }
    }
    let mut unique: Vec<&String> = Vec::with_capacity(paths.len());
    for path in &paths {
        if !unique.contains(&path) {
            unique.push(path);
        }
    }
    unique
        .into_iter()
        .map(|path| {
            let pattern = case_insensitive_pattern(path)?;
            Ok(format!(
                "(deny file-read* file-write* (regex #\"{pattern}$\") (regex #\"{pattern}/\"))"
            ))
        })
        .collect()
}

/// Denies writes to the hook file of every agent in the catalogue, under the home directory and
/// under the workspace, so a contained process cannot rewrite the hooks that report on it.
pub(crate) fn hook_config_deny_rules(
    catalogue: &HarnessCatalogue,
    home: Option<&str>,
    workspace: &str,
) -> Result<Vec<String>, MacOsSensorError> {
    let mut rules = Vec::new();
    for rel in catalogue
        .harnesses
        .iter()
        .filter_map(|entry| entry.hook_config_rel.as_deref())
    {
        let rel = rel.trim().trim_start_matches('/');
        if rel.is_empty() || rel.split('/').any(|seg| seg.is_empty() || seg == "..") {
            continue;
        }
        for base in home.into_iter().chain([workspace]) {
            let pattern = case_insensitive_pattern(&format!("{base}/{rel}"))?;
            let rule = format!("(deny file-write* (regex #\"{pattern}$\"))");
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
    }
    Ok(rules)
}

/// Credential store paths relative to the home directory, read from the pack lists.
fn default_credential_stores() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (yaml, list) in CREDENTIAL_LISTS {
        for item in yaml_list_items(yaml, list) {
            let rel = item
                .trim_start_matches("~/")
                .trim_start_matches('/')
                .trim_end_matches('/');
            if !rel.is_empty() && !rel.starts_with('~') && !out.iter().any(|known| known == rel) {
                out.push(rel.to_string());
            }
        }
    }
    out
}

/// The items of one list of a `grdr.policy-lists.v1` document.
fn yaml_list_items<'a>(yaml: &'a str, list: &str) -> Vec<&'a str> {
    let header = format!("{list}:");
    let mut inside = false;
    let mut items = Vec::new();
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(item) = trimmed.strip_prefix("- ") {
            if inside {
                items.push(item.trim().trim_matches('"').trim_matches('\''));
            }
        } else {
            inside = trimmed == header;
        }
    }
    items
}

/// An anchored Seatbelt regex matching `path` in any letter case. Letters become two-case
/// bracket expressions and punctuation a one-character bracket expression, so the pattern needs
/// no escapes; `*` matches within one path segment.
fn case_insensitive_pattern(path: &str) -> Result<String, MacOsSensorError> {
    if !path.starts_with('/') {
        return Err(MacOsSensorError::Seatbelt(format!(
            "protected path `{path}` must be absolute"
        )));
    }
    let mut out = String::from("^");
    for ch in path.chars() {
        match ch {
            '/' => out.push('/'),
            '*' => out.push_str("[^/]*"),
            c if c.is_ascii_alphabetic() => {
                out.push('[');
                out.push(c.to_ascii_lowercase());
                out.push(c.to_ascii_uppercase());
                out.push(']');
            }
            c if c.is_ascii_digit() || (!c.is_ascii() && c.is_alphanumeric()) => out.push(c),
            c if BRACKETED_PUNCTUATION.contains(c) => {
                out.push('[');
                out.push(c);
                out.push(']');
            }
            _ => {
                return Err(MacOsSensorError::Seatbelt(format!(
                    "protected path `{path}` holds a character Seatbelt rules cannot match"
                )));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_match_any_letter_case_and_refuse_unsafe_characters() {
        assert_eq!(
            case_insensitive_pattern("/Users/a.b/.ssh").unwrap(),
            "^/[uU][sS][eE][rR][sS]/[aA][.][bB]/[.][sS][sS][hH]"
        );
        assert_eq!(
            case_insensitive_pattern("/h/id_*").unwrap(),
            "^/[hH]/[iI][dD][_][^/]*"
        );
        for bad in ["relative/path", "/a\"b", "/a\\b", "/a]b", "/a^b", "/a\nb"] {
            assert!(case_insensitive_pattern(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn credential_stores_come_from_the_packs_and_are_never_empty() {
        let stores = default_credential_stores();
        for expected in [".ssh", ".aws", ".gnupg", ".netrc", ".kube/config"] {
            assert!(stores.iter().any(|s| s == expected), "{expected}");
        }
        assert!(!stores.iter().any(|s| s == "--yolo"));
        let rules = protected_deny_rules(Some("/Users/dev"), &[]).unwrap();
        assert!(rules.len() >= stores.len());
        assert!(rules.iter().any(|r| r.contains("[.][sS][sS][hH]$")));
        assert!(
            rules
                .iter()
                .all(|r| r.starts_with("(deny file-read* file-write* "))
        );
    }

    #[test]
    fn hook_files_of_every_catalogued_agent_are_write_denied_in_home_and_workspace() {
        let rules = hook_config_deny_rules(
            HarnessCatalogue::embedded(),
            Some("/Users/dev"),
            "/Users/dev/src/app",
        )
        .unwrap();
        let claude_home = case_insensitive_pattern("/Users/dev/.claude/settings.json").unwrap();
        let claude_ws =
            case_insensitive_pattern("/Users/dev/src/app/.claude/settings.json").unwrap();
        let codex_home = case_insensitive_pattern("/Users/dev/.codex/hooks.json").unwrap();
        for pattern in [claude_home, claude_ws, codex_home] {
            assert!(
                rules.contains(&format!("(deny file-write* (regex #\"{pattern}$\"))")),
                "{pattern}"
            );
        }
    }
}
