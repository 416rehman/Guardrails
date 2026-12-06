// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! The file rules of a generated Seatbelt profile: what the contained process may read, which
//! credential stores it may never touch, and which agent control files it may never rewrite. Every
//! path comes from the packs or the agent catalogue. macOS volumes ignore letter case and Unicode
//! normalization by default, so every deny matches its path in any case and either form.

use grdr_fastpath::manifest::{
    EMBEDDED_ESSENTIALS_LISTS_YAML, EMBEDDED_SECRET_PATHS_YAML, visit_policy_list,
};
use unicode_normalization::UnicodeNormalization;

use crate::MacOsSensorError;
use crate::catalogue::HarnessCatalogue;

const MACOS_PATHS_YAML: &str = include_str!("../../../packs/lists/macos-runtime-read-paths.yaml");
/// The pack lists that name credential stores, relative to the home folder.
const CREDENTIAL_LISTS: &[(&str, &str)] = &[
    (EMBEDDED_SECRET_PATHS_YAML, "credential_stores"),
    (EMBEDDED_ESSENTIALS_LISTS_YAML, "credential_stores"),
    (MACOS_PATHS_YAML, "home_credential_stores"),
];
/// Folders of hook scripts, relative to the home folder and to the workspace.
const MONITORING_LISTS: &[(&str, &str)] = &[(EMBEDDED_ESSENTIALS_LISTS_YAML, "monitoring_config")];
/// The catalogue prefix of a path inside the workspace.
const WORKSPACE_PREFIX: &str = "$WORKSPACE/";
/// Characters that have a meaning in a Seatbelt regex and stand for themselves once escaped.
const REGEX_SPECIAL: &str = ".[]{}()*+?^$|\\";

/// One path a rule names: absolute, or relative to the home folder.
struct PackPath {
    rel: String,
    /// A bare file name such as `id_rsa`, which the rule matches at any depth.
    any_depth: bool,
}

/// The `(allow file-read* ...)` and `(allow file-read-data (literal ...))` rules: the system
/// roots, root symlinks and home runtime folders of the pack, then `extra_roots` (the workspace,
/// the writable folders and the agent's configuration files).
pub(crate) fn read_allow_rules(home: &str, extra_roots: &[&str]) -> Vec<String> {
    let mut roots: Vec<String> = Vec::new();
    visit_policy_list(MACOS_PATHS_YAML, "system_read_roots", &mut |item| {
        roots.push(item.trim_end_matches('/').to_string());
    });
    visit_policy_list(MACOS_PATHS_YAML, "home_runtime_roots", &mut |item| {
        roots.push(format!("{home}/{}", item.trim_matches('/')));
    });
    roots.extend(extra_roots.iter().map(|root| (*root).to_string()));
    let mut rules: Vec<String> = Vec::with_capacity(roots.len());
    for root in roots {
        let rule = format!("(allow file-read* (subpath \"{}\"))", sbpl_string(&root));
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    visit_policy_list(MACOS_PATHS_YAML, "system_read_data_literals", &mut |item| {
        let literal = if item == "/" {
            "/"
        } else {
            item.trim_end_matches('/')
        };
        let rule = format!(
            "(allow file-read-data (literal \"{}\"))",
            sbpl_string(literal)
        );
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    });
    rules
}

/// Denies reads and writes of every credential store the packs name under `home`, and of each
/// `protected` path. The packs are compiled in, so the set is never empty.
pub(crate) fn protected_deny_rules(
    home: &str,
    protected: &[String],
) -> Result<Vec<String>, MacOsSensorError> {
    let stores = pack_paths(CREDENTIAL_LISTS);
    if stores.is_empty() {
        return Err(MacOsSensorError::Seatbelt(
            "the credential store lists in the packs are empty".into(),
        ));
    }
    let mut patterns: Vec<String> = Vec::new();
    for store in &stores {
        push_unique(&mut patterns, pack_pattern(home, store)?);
    }
    for path in protected {
        push_unique(&mut patterns, literal_pattern(path)?);
    }
    Ok(patterns
        .into_iter()
        .map(|pattern| {
            format!("(deny file-read* file-write* (regex #\"{pattern}$\") (regex #\"{pattern}/\"))")
        })
        .collect())
}

/// Denies writes to every agent control file of the catalogue (hook files, configuration and MCP
/// server definitions) under the home folder and the workspace, and to the hook script folders the
/// essentials pack names, so a contained process cannot rewrite what reports on it.
pub(crate) fn control_file_deny_rules(
    catalogue: &HarnessCatalogue,
    home: &str,
    workspace: &str,
) -> Result<Vec<String>, MacOsSensorError> {
    let mut patterns: Vec<String> = Vec::new();
    for entry in &catalogue.harnesses {
        let files = entry
            .hook_config_rel
            .iter()
            .chain(&entry.config_paths)
            .chain(&entry.mcp_config_paths);
        for raw in files {
            let (rel, bases) = match raw.trim().strip_prefix(WORKSPACE_PREFIX) {
                Some(rel) => (rel, vec![workspace]),
                None => (raw.trim(), vec![home, workspace]),
            };
            if !is_safe_relative(rel) {
                continue;
            }
            for base in bases {
                let pattern = format!("{}/{}", literal_pattern(base)?, glob_pattern(rel)?);
                push_unique(&mut patterns, format!("{pattern}$"));
            }
        }
    }
    for folder in pack_paths(MONITORING_LISTS) {
        for base in [home, workspace] {
            let pattern = format!("{}/{}", literal_pattern(base)?, glob_pattern(&folder.rel)?);
            push_unique(&mut patterns, format!("{pattern}(/|$)"));
        }
    }
    Ok(patterns
        .into_iter()
        .map(|pattern| format!("(deny file-write* (regex #\"{pattern}\"))"))
        .collect())
}

/// An SBPL string literal holding `path`.
pub(crate) fn sbpl_string(path: &str) -> String {
    path.replace('\\', "\\\\").replace('"', "\\\"")
}

fn push_unique(items: &mut Vec<String>, item: String) {
    if !items.contains(&item) {
        items.push(item);
    }
}

fn is_safe_relative(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with(['/', '~', '$'])
        && !rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

/// The home-relative paths of the named pack lists.
fn pack_paths(lists: &[(&str, &str)]) -> Vec<PackPath> {
    let mut out: Vec<PackPath> = Vec::new();
    for (yaml, list) in lists {
        visit_policy_list(yaml, list, &mut |item| {
            let item = item.trim();
            let rel = item.trim_start_matches("~/").trim_matches('/');
            if !is_safe_relative(rel) || out.iter().any(|known| known.rel == rel) {
                return;
            }
            out.push(PackPath {
                rel: rel.to_string(),
                any_depth: !rel.contains('/') && !rel.starts_with('.') && !item.ends_with('/'),
            });
        });
    }
    out
}

/// The pattern of a pack path under `home`, without its trailing anchor.
fn pack_pattern(home: &str, path: &PackPath) -> Result<String, MacOsSensorError> {
    let base = literal_pattern(home)?;
    let rel = glob_pattern(&path.rel)?;
    Ok(if path.any_depth {
        format!("{base}/(.*/)?{rel}")
    } else {
        format!("{base}/{rel}")
    })
}

/// An anchored pattern matching the absolute `path` itself in any letter case and normalization.
pub(crate) fn literal_pattern(path: &str) -> Result<String, MacOsSensorError> {
    if !path.starts_with('/') {
        return Err(MacOsSensorError::Seatbelt(format!(
            "rule path `{path}` must be absolute"
        )));
    }
    let body = path_pattern(path.trim_end_matches('/'), false)?;
    Ok(format!("^{body}"))
}

/// A pattern for a pack's relative path, where `*` matches within one path segment.
fn glob_pattern(rel: &str) -> Result<String, MacOsSensorError> {
    path_pattern(rel, true)
}

fn path_pattern(path: &str, glob: bool) -> Result<String, MacOsSensorError> {
    let mut out = String::new();
    for ch in path.nfc() {
        match ch {
            '"' => {
                return Err(MacOsSensorError::Seatbelt(format!(
                    "rule path `{path}` holds a quote, which a Seatbelt regex cannot contain"
                )));
            }
            c if c.is_control() => {
                return Err(MacOsSensorError::Seatbelt(format!(
                    "rule path `{path}` holds a control character"
                )));
            }
            '*' if glob => out.push_str("[^/]*"),
            c if c.is_ascii_alphabetic() => {
                out.push('[');
                out.push(c.to_ascii_lowercase());
                out.push(c.to_ascii_uppercase());
                out.push(']');
            }
            c if REGEX_SPECIAL.contains(c) => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_ascii() => out.push(c),
            c => push_unicode_variants(&mut out, c),
        }
    }
    Ok(out)
}

/// A non-ASCII character as a group of its letter cases in composed and decomposed form. The
/// group uses alternation rather than a bracket, which would match single bytes of the UTF-8.
fn push_unicode_variants(out: &mut String, ch: char) {
    let mut variants: Vec<String> = Vec::new();
    let cases = [
        ch.to_string(),
        ch.to_lowercase().collect::<String>(),
        ch.to_uppercase().collect::<String>(),
    ];
    for case in cases {
        for form in [case.nfc().collect::<String>(), case.nfd().collect()] {
            if !variants.contains(&form) {
                variants.push(form);
            }
        }
    }
    if let [only] = variants.as_slice() {
        out.push_str(only);
        return;
    }
    out.push('(');
    out.push_str(&variants.join("|"));
    out.push(')');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_escape_regex_characters_and_cover_case_and_normalization() {
        assert_eq!(
            literal_pattern("/Users/a.b/x").unwrap(),
            "^/[uU][sS][eE][rR][sS]/[aA]\\.[bB]/[xX]"
        );
        assert_eq!(
            literal_pattern("/p/[1]{2}$^\\|?+(3)").unwrap(),
            "^/[pP]/\\[1\\]\\{2\\}\\$\\^\\\\\\|\\?\\+\\(3\\)"
        );
        assert_eq!(literal_pattern("/h/a*b").unwrap(), "^/[hH]/[aA]\\*[bB]");
        assert_eq!(glob_pattern("id_*").unwrap(), "[iI][dD]_[^/]*");
        let quote = literal_pattern("/Users/John\u{2019}s Mac").unwrap();
        assert!(quote.contains('\u{2019}'), "{quote}");
        let accent = literal_pattern("/Users/Ren\u{e9}").unwrap();
        for form in ["\u{e9}", "\u{c9}", "e\u{301}", "E\u{301}"] {
            assert!(accent.contains(form), "{accent} lacks {form:?}");
        }
        assert_eq!(literal_pattern("/Users/Rene\u{301}").unwrap(), accent);
        for bad in ["relative/path", "/a\"b", "/a\nb"] {
            assert!(literal_pattern(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn credential_stores_come_from_the_packs_and_bare_key_names_match_at_any_depth() {
        let stores = pack_paths(CREDENTIAL_LISTS);
        for expected in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".netrc",
            ".kube/config",
            ".git-credentials",
            ".config/gcloud",
            "Library/Keychains",
        ] {
            assert!(stores.iter().any(|s| s.rel == expected), "{expected}");
        }
        assert!(!stores.iter().any(|s| s.rel == "--yolo"));
        let rules = protected_deny_rules("/Users/dev", &[]).unwrap();
        assert!(rules.len() >= stores.len());
        let id_rsa = "^/[uU][sS][eE][rR][sS]/[dD][eE][vV]/(.*/)?[iI][dD]_[rR][sS][aA]";
        assert!(
            rules.iter().any(|r| r.contains(&format!("{id_rsa}$"))),
            "{rules:?}"
        );
        assert!(rules.iter().any(|r| r.contains("/\\.[sS][sS][hH]$")));
        assert!(
            rules
                .iter()
                .all(|r| r.starts_with("(deny file-read* file-write* "))
        );
    }

    #[test]
    fn control_files_of_every_catalogued_agent_are_write_denied_in_home_and_workspace() {
        let rules = control_file_deny_rules(
            HarnessCatalogue::embedded(),
            "/Users/dev",
            "/Users/dev/src/app",
        )
        .unwrap();
        let deny = |path: &str| {
            let pattern = literal_pattern(path).unwrap();
            format!("(deny file-write* (regex #\"{pattern}$\"))")
        };
        for path in [
            "/Users/dev/.claude/settings.json",
            "/Users/dev/src/app/.claude/settings.json",
            "/Users/dev/src/app/.claude/settings.local.json",
            "/Users/dev/.claude.json",
            "/Users/dev/.codex/config.toml",
            "/Users/dev/.codex/hooks.json",
            "/Users/dev/src/app/.mcp.json",
        ] {
            assert!(rules.contains(&deny(path)), "{path}");
        }
        assert!(!rules.contains(&deny("/Users/dev/.mcp.json")));
        let hooks = literal_pattern("/Users/dev/.claude/hooks").unwrap();
        assert!(rules.contains(&format!("(deny file-write* (regex #\"{hooks}(/|$)\"))")));
    }

    #[test]
    fn the_read_allowlist_names_system_parts_and_runtimes_but_not_the_home_folder() {
        let rules = read_allow_rules("/Users/dev", &["/Users/dev/src/app"]);
        let allow = |root: &str| format!("(allow file-read* (subpath \"{root}\"))");
        for root in [
            "/System/Library",
            "/System/Cryptexes",
            "/usr",
            "/private/var/select",
            "/Users/dev/.nvm",
            "/Users/dev/.local/bin",
            "/Users/dev/src/app",
        ] {
            assert!(rules.contains(&allow(root)), "{root}");
        }
        assert!(rules.contains(&"(allow file-read-data (literal \"/\"))".to_string()));
        assert!(rules.contains(&"(allow file-read-data (literal \"/var\"))".to_string()));
        for root in ["/System", "/Users/dev", "/"] {
            assert!(!rules.contains(&allow(root)), "{root}");
        }
    }
}
