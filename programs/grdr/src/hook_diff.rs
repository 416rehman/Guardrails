// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The unified diff a person reviews before Guardrails edits an agent's settings. It shows only
//! the changed lines of the top-level sections that change, so other sections of the file (an
//! `env` block with API keys, for example) never reach the terminal or a JSON report.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{Map, Value};

const NEW_FILE_LABEL: &str = "/dev/null";

/// The diff from `before` to `after`, or an empty string when nothing changes. `before` is empty
/// for a file that does not exist yet.
pub(crate) fn hook_change_diff(path: &Path, before: &str, after: &str) -> String {
    let (old_text, new_text) = match (json_object(before), json_object(after)) {
        (Some(old), Some(new)) => changed_sections(&old, &new),
        _ => (before.to_owned(), after.to_owned()),
    };
    let old_label = if before.trim().is_empty() {
        NEW_FILE_LABEL.to_owned()
    } else {
        format!("a/{}", path.display())
    };
    let new_label = format!("b/{}", path.display());
    render(&old_label, &new_label, &old_text, &new_text)
}

fn json_object(text: &str) -> Option<Map<String, Value>> {
    if text.trim().is_empty() {
        return Some(Map::new());
    }
    match serde_json::from_str::<Value>(text).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

fn changed_sections(old: &Map<String, Value>, new: &Map<String, Value>) -> (String, String) {
    let keys: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    let mut old_changed = Map::new();
    let mut new_changed = Map::new();
    for key in keys {
        if old.get(key) == new.get(key) {
            continue;
        }
        if let Some(value) = old.get(key) {
            old_changed.insert(key.clone(), value.clone());
        }
        if let Some(value) = new.get(key) {
            new_changed.insert(key.clone(), value.clone());
        }
    }
    (pretty(old_changed), pretty(new_changed))
}

fn pretty(map: Map<String, Value>) -> String {
    if map.is_empty() {
        return String::new();
    }
    serde_json::to_string_pretty(&Value::Object(map)).unwrap_or_default()
}

fn render(old_label: &str, new_label: &str, old_text: &str, new_text: &str) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let shared_prefix = old_lines
        .iter()
        .zip(&new_lines)
        .take_while(|(a, b)| a == b)
        .count();
    let shared_suffix = old_lines
        .iter()
        .rev()
        .zip(new_lines.iter().rev())
        .take(
            old_lines
                .len()
                .min(new_lines.len())
                .saturating_sub(shared_prefix),
        )
        .take_while(|(a, b)| a == b)
        .count();
    let removed = old_lines
        .get(shared_prefix..old_lines.len().saturating_sub(shared_suffix))
        .unwrap_or_default();
    let added = new_lines
        .get(shared_prefix..new_lines.len().saturating_sub(shared_suffix))
        .unwrap_or_default();
    if removed.is_empty() && added.is_empty() {
        return String::new();
    }
    let header = [
        format!("--- {old_label}"),
        format!("+++ {new_label}"),
        format!(
            "@@ -{} +{} @@",
            range(shared_prefix, removed.len()),
            range(shared_prefix, added.len())
        ),
    ];
    let body = removed
        .iter()
        .map(|line| format!("-{line}"))
        .chain(added.iter().map(|line| format!("+{line}")));
    let mut out = header
        .into_iter()
        .chain(body)
        .collect::<Vec<_>>()
        .join("\n");
    out.push('\n');
    out
}

/// A unified diff range counts from line 1, and an empty range names the line before it.
fn range(lines_before: usize, count: usize) -> String {
    if count == 0 {
        format!("{lines_before},0")
    } else {
        format!("{},{count}", lines_before.saturating_add(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "sk-ant-test-value";

    #[test]
    fn a_new_file_is_a_pure_addition_from_dev_null() {
        let diff = hook_change_diff(Path::new("settings.json"), "", r#"{"hooks":{"a":1}}"#);
        assert!(
            diff.starts_with("--- /dev/null\n+++ b/settings.json\n"),
            "{diff}"
        );
        assert!(diff.contains("+  \"hooks\": {"), "{diff}");
        assert!(
            !diff
                .lines()
                .any(|l| l.starts_with('-') && !l.starts_with("---")),
            "{diff}"
        );
    }

    #[test]
    fn untouched_sections_never_appear_even_in_a_one_line_file() {
        let before =
            format!(r#"{{"env":{{"ANTHROPIC_API_KEY":"{SECRET}"}},"hooks":{{"PreToolUse":[]}}}}"#);
        let after = format!(
            r#"{{"env":{{"ANTHROPIC_API_KEY":"{SECRET}"}},"hooks":{{"PreToolUse":[{{"command":"/bin/grdr-hook"}}]}}}}"#
        );
        let diff = hook_change_diff(Path::new("settings.json"), &before, &after);
        assert!(diff.contains("/bin/grdr-hook"), "{diff}");
        assert!(!diff.contains(SECRET), "{diff}");
        assert!(!diff.contains("ANTHROPIC_API_KEY"), "{diff}");
    }

    #[test]
    fn a_changed_line_is_shown_as_a_removal_and_an_addition() {
        let before = r#"{"hooks":{"PreToolUse":[{"command":"grdr-hook"}]}}"#;
        let after = r#"{"hooks":{"PreToolUse":[{"command":"/opt/grdr-hook"}]}}"#;
        let diff = hook_change_diff(Path::new("s.json"), before, after);
        assert!(
            diff.contains("-        \"command\": \"grdr-hook\""),
            "{diff}"
        );
        assert!(
            diff.contains("+        \"command\": \"/opt/grdr-hook\""),
            "{diff}"
        );
        assert!(
            diff.starts_with("--- a/s.json\n+++ b/s.json\n@@ -"),
            "{diff}"
        );
    }

    #[test]
    fn identical_content_has_no_diff() {
        let text = r#"{"hooks":{}}"#;
        assert_eq!(hook_change_diff(Path::new("s.json"), text, text), "");
    }

    #[test]
    fn a_script_that_is_not_json_is_diffed_line_by_line() {
        let diff = hook_change_diff(Path::new("hook.sh"), "echo old\nkeep\n", "echo new\nkeep\n");
        assert!(diff.contains("-echo old\n+echo new\n"), "{diff}");
        assert!(!diff.contains("keep"), "{diff}");
    }
}
