// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Declarative hook JSON entry construction, diffing, and removal helpers for the hook installer.

use std::path::{Path, PathBuf};

use grdr_ports::{LocalFsPort, RegularEntryKind, validate_safe_rel_path};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::catalogue::{AgentCatalogue, AgentManifest, HookEntryStyle, TimeoutUnit};
use crate::install_audit::{entry_matcher_matches, expected_matcher_for};
use crate::json_edit::insert_array_entries_preserving_spans;
use crate::parse::{
    discovery_json_max_depth, json_value_contains_hook_command_with_depth, runs_hook_command,
};

pub(crate) const MAX_CONFIG_BYTES: u64 = 1_048_576;
const COMMAND_KEYS: [&str; 3] = ["command", "cmd", "script"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MergeOutcome {
    Added,
    AlreadyPresent,
}

/// How one event's array holds the Guardrails entry the installer would write now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryState {
    Current,
    Missing,
    /// A Guardrails entry written by another version, such as one without `--event` or with a stale matcher.
    Stale,
}

/// A declared hook timeout the agent's config unit cannot hold exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookTimeoutRounding {
    pub declared_ms: u32,
    pub written_ms: u32,
}

pub(crate) fn validate_hook_command(cmd: &str) -> Result<(), String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(
            "GRDR-AGENTS-0001: hook_command is empty or contains control chars".to_string(),
        );
    }
    Ok(())
}

pub(crate) fn safe_join_home(home_dir: &Path, rel: &str) -> Result<PathBuf, String> {
    validate_safe_rel_path(rel, false, false, false)
        .map_err(|e| format!("GRDR-AGENTS-0001: unsafe config_rel `{rel}`: {e}"))?;
    Ok(home_dir.join(rel))
}

pub(crate) fn read_existing_regular_config(
    path: &Path,
    fs: &dyn LocalFsPort,
) -> Result<String, String> {
    match fs.inspect_nofollow(path)? {
        RegularEntryKind::Missing => {
            fs.check_no_ancestor_symlinks(path)?;
            Ok(String::new())
        }
        RegularEntryKind::File => fs.read_bounded_regular_string(path, MAX_CONFIG_BYTES),
        RegularEntryKind::Dir | RegularEntryKind::UnsafeOrOther => Err(format!(
            "GRDR-AGENTS-0002: refusing symlink or non-regular file at {}",
            path.display()
        )),
    }
}

pub(crate) fn resolve_hook_manifest<'a>(
    target_id: &str,
    catalogue: &'a AgentCatalogue,
) -> Result<&'a AgentManifest, String> {
    let manifest = catalogue.resolve(target_id).ok_or_else(|| {
        format!("GRDR-AGENTS-0001: unsupported hook install target `{target_id}`")
    })?;
    if !manifest.hook.supported
        || manifest.hook.config_rel.is_empty()
        || manifest.hook.events.is_empty()
    {
        return Err(format!(
            "GRDR-AGENTS-0001: manifest `{}` does not declare hook installation targets",
            manifest.id
        ));
    }
    validate_safe_rel_path(&manifest.hook.config_rel, false, false, false).map_err(|e| {
        format!(
            "GRDR-AGENTS-0001: unsafe hook config_rel in `{}`: {e}",
            manifest.id
        )
    })?;
    Ok(manifest)
}

pub(crate) fn hook_root_key(manifest: &AgentManifest) -> &str {
    if manifest.hook.root_key.is_empty() {
        "hooks"
    } else {
        manifest.hook.root_key.as_str()
    }
}

pub(crate) fn compute_hook_preview(
    manifest: &AgentManifest,
    existing_raw: Option<&str>,
    config_path: &Path,
    hook_command: &str,
) -> Result<(MergeOutcome, String, Vec<String>), String> {
    let root_key = hook_root_key(manifest);

    if let Some(raw) = existing_raw {
        let mut root: Value = serde_json::from_str(raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", config_path.display()))?;
        let plan = plan_event_entries(&root, manifest, root_key, hook_command)?;
        let added_events: Vec<String> = plan
            .iter()
            .filter(|(_, state)| *state != EntryState::Current)
            .map(|(event, _)| event.clone())
            .collect();
        if added_events.is_empty() {
            return Ok((MergeOutcome::AlreadyPresent, raw.to_owned(), Vec::new()));
        }
        if plan.iter().any(|(_, state)| *state == EntryState::Stale) {
            let updated =
                rewrite_event_entries(&mut root, manifest, root_key, hook_command, &plan)?;
            return Ok((MergeOutcome::Added, updated, added_events));
        }
        let pending: Vec<(&str, Value)> = added_events
            .iter()
            .map(|event| {
                (
                    event.as_str(),
                    build_entry_for_manifest(manifest, hook_command, event),
                )
            })
            .collect();
        let updated = insert_array_entries_preserving_spans(raw, root_key, &pending)?;
        return Ok((MergeOutcome::Added, updated, added_events));
    }

    let mut root = Value::Object(Map::new());
    if let Some(ver) = manifest.hook.version_field
        && let Some(obj) = root.as_object_mut()
    {
        obj.insert("version".into(), json!(ver));
    }
    let added = merge_new_hook_entries(&mut root, manifest, root_key, hook_command)?;
    let serialized = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("failed serializing merged hook config: {e}"))?;
    Ok((MergeOutcome::Added, format!("{serialized}\n"), added))
}

fn plan_event_entries(
    root: &Value,
    manifest: &AgentManifest,
    root_key: &str,
    hook_command: &str,
) -> Result<Vec<(String, EntryState)>, String> {
    let root_obj = root
        .as_object()
        .ok_or_else(|| "root hook config must be a JSON object".to_string())?;
    let hooks_obj = match root_obj.get(root_key) {
        Some(v) => Some(
            v.as_object()
                .ok_or_else(|| format!("`{root_key}` field must be a JSON object"))?,
        ),
        None => None,
    };

    let max_depth = discovery_json_max_depth().map_err(|e| e.to_string())?;
    let expected_matcher = expected_matcher_for(manifest);
    let mut plan = Vec::with_capacity(manifest.hook.events.len());
    for event_key in &manifest.hook.events {
        let items = match hooks_obj.and_then(|hooks| hooks.get(event_key.as_str())) {
            Some(val) => val
                .as_array()
                .ok_or_else(|| format!("`{root_key}.{event_key}` must be a JSON array"))?
                .as_slice(),
            None => &[],
        };
        let expected = format_hook_command(manifest, hook_command, event_key);
        let mut ours = items
            .iter()
            .filter(|item| {
                json_value_contains_hook_command_with_depth(item, hook_command, max_depth)
            })
            .peekable();
        let state = if ours.peek().is_none() {
            EntryState::Missing
        } else if ours.all(|item| {
            our_commands_are(item, hook_command, &expected)
                && entry_matcher_matches(item, expected_matcher)
        }) {
            EntryState::Current
        } else {
            EntryState::Stale
        };
        plan.push((event_key.clone(), state));
    }
    Ok(plan)
}

/// Whether every command in the entry that runs `hook_command` is exactly `expected`.
fn our_commands_are(item: &Value, hook_command: &str, expected: &str) -> bool {
    match item {
        Value::Object(map) => map.iter().all(|(key, val)| {
            if COMMAND_KEYS.contains(&key.as_str()) && runs_hook_command(val, hook_command) {
                val.as_str().is_some_and(|text| text.trim() == expected)
            } else {
                our_commands_are(val, hook_command, expected)
            }
        }),
        Value::Array(items) => items
            .iter()
            .all(|val| our_commands_are(val, hook_command, expected)),
        _ => true,
    }
}

/// Points every command in the entry that runs `hook_command` at `expected`, keeping the entry's
/// other fields and any other hooks it holds.
fn rewrite_our_commands(item: &mut Value, hook_command: &str, expected: &str) {
    match item {
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if COMMAND_KEYS.contains(&key.as_str()) && runs_hook_command(val, hook_command) {
                    *val = Value::String(expected.to_owned());
                } else {
                    rewrite_our_commands(val, hook_command, expected);
                }
            }
        }
        Value::Array(items) => {
            for val in items {
                rewrite_our_commands(val, hook_command, expected);
            }
        }
        _ => {}
    }
}

/// Whether an entry holds any command that does not run `hook_command`.
fn has_other_commands(item: &Value, hook_command: &str) -> bool {
    match item {
        Value::Object(map) => map.iter().any(|(key, val)| {
            if COMMAND_KEYS.contains(&key.as_str()) && val.is_string() {
                !runs_hook_command(val, hook_command)
            } else {
                has_other_commands(val, hook_command)
            }
        }),
        Value::Array(items) => items
            .iter()
            .any(|val| has_other_commands(val, hook_command)),
        _ => false,
    }
}

/// Drops Guardrails commands from an entry's `hooks` array, keeping sibling hooks untouched.
fn strip_our_commands(item: &mut Value, hook_command: &str, max_depth: usize) {
    let Some(hooks) = item
        .as_object_mut()
        .and_then(|obj| obj.get_mut("hooks"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    hooks.retain(|entry| {
        !json_value_contains_hook_command_with_depth(entry, hook_command, max_depth)
    });
}

/// Rewrites stale Guardrails entries in place and splits shared matcher blocks so sibling hooks
/// keep their narrower matchers.
fn rewrite_event_entries(
    root: &mut Value,
    manifest: &AgentManifest,
    root_key: &str,
    hook_command: &str,
    plan: &[(String, EntryState)],
) -> Result<String, String> {
    let hooks_obj = root
        .as_object_mut()
        .ok_or_else(|| "root hook config must be a JSON object".to_string())?
        .entry(root_key)
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| format!("`{root_key}` field must be a JSON object"))?;
    let max_depth = discovery_json_max_depth().map_err(|e| e.to_string())?;
    for (event_key, state) in plan {
        let arr = match state {
            EntryState::Current => continue,
            EntryState::Missing | EntryState::Stale => hooks_obj
                .entry(event_key.as_str())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .ok_or_else(|| format!("`{root_key}.{event_key}` must be a JSON array"))?,
        };
        if *state == EntryState::Missing {
            arr.push(build_entry_for_manifest(manifest, hook_command, event_key));
            continue;
        }
        let expected = format_hook_command(manifest, hook_command, event_key);
        let expected_matcher = expected_matcher_for(manifest);
        let mut needs_split_entry = false;
        for item in arr.iter_mut().filter(|item| {
            json_value_contains_hook_command_with_depth(item, hook_command, max_depth)
        }) {
            let matcher_stale = !entry_matcher_matches(item, expected_matcher);
            if matcher_stale && has_other_commands(item, hook_command) {
                strip_our_commands(item, hook_command, max_depth);
                needs_split_entry = true;
                continue;
            }
            rewrite_our_commands(item, hook_command, &expected);
            if let Some(matcher) = expected_matcher
                && let Some(obj) = item.as_object_mut()
            {
                obj.insert("matcher".into(), Value::String(matcher.to_owned()));
            }
        }
        if needs_split_entry {
            arr.push(build_entry_for_manifest(manifest, hook_command, event_key));
        }
    }
    let serialized = serde_json::to_string_pretty(root)
        .map_err(|e| format!("failed serializing merged hook config: {e}"))?;
    Ok(format!("{serialized}\n"))
}

fn merge_new_hook_entries(
    root: &mut Value,
    manifest: &AgentManifest,
    root_key: &str,
    hook_command: &str,
) -> Result<Vec<String>, String> {
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| "root hook config must be a JSON object".to_string())?;
    if !root_obj.contains_key(root_key) {
        root_obj.insert(root_key.into(), Value::Object(Map::new()));
    }
    let hooks_obj = root_obj
        .get_mut(root_key)
        .and_then(Value::as_object_mut)
        .ok_or_else(|| format!("`{root_key}` field must be a JSON object"))?;

    let mut added = Vec::new();
    for event_key in &manifest.hook.events {
        if !hooks_obj.contains_key(event_key.as_str()) {
            hooks_obj.insert(event_key.clone(), Value::Array(Vec::new()));
        }
        let arr = hooks_obj
            .get_mut(event_key.as_str())
            .and_then(Value::as_array_mut)
            .ok_or_else(|| format!("`{root_key}.{event_key}` must be a JSON array"))?;
        arr.push(build_entry_for_manifest(manifest, hook_command, event_key));
        added.push(event_key.clone());
    }
    Ok(added)
}

pub(crate) fn remove_grdr_entries(
    root: &mut Value,
    manifest: &AgentManifest,
    hook_command: &str,
) -> Result<bool, String> {
    let max_depth = discovery_json_max_depth().map_err(|e| e.to_string())?;
    let root_key = hook_root_key(manifest);
    let Some(hooks_obj) = root.get_mut(root_key).and_then(Value::as_object_mut) else {
        return Ok(false);
    };
    let mut changed = false;
    for key in &manifest.hook.events {
        if let Some(arr) = hooks_obj
            .get_mut(key.as_str())
            .and_then(Value::as_array_mut)
        {
            let before = arr.len();
            arr.retain(|item| {
                !json_value_contains_hook_command_with_depth(item, hook_command, max_depth)
            });
            if arr.len() != before {
                changed = true;
            }
        }
    }
    Ok(changed)
}

/// Wraps one argument in POSIX single quotes so `/bin/sh` never splits or interprets it.
pub(crate) fn posix_shell_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len().saturating_add(2));
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn is_windows_path(arg: &str) -> bool {
    let bytes = arg.as_bytes();
    let has_drive = matches!(bytes, [d, b':', b'\\' | b'/', ..] if d.is_ascii_alphabetic());
    has_drive || arg.starts_with(r"\\")
}

/// Quotes one argument for Windows `CommandLineToArgvW` command lines.
fn windows_double_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len().saturating_add(2));
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes = backslashes.saturating_add(1);
        } else if ch == '"' {
            for _ in 0..backslashes.saturating_mul(2).saturating_add(1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..backslashes.saturating_mul(2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn quote_if_needed(arg: &str) -> String {
    let safe = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '@'));
    if safe {
        arg.to_owned()
    } else if cfg!(windows) || is_windows_path(arg) {
        windows_double_quote(arg)
    } else {
        posix_shell_quote(arg)
    }
}

/// The command one hook entry runs; `--event` binds the entry's phase so the shim never has to
/// infer pre-action or post-action from the payload alone. Elements with whitespace or shell
/// metacharacters are double-quoted on Windows (or for Windows paths) and POSIX-single-quoted otherwise.
pub(crate) fn format_hook_command(
    manifest: &AgentManifest,
    hook_command: &str,
    event_key: &str,
) -> String {
    hook_command_argv(manifest, hook_command, event_key)
        .into_iter()
        .map(|arg| quote_if_needed(&arg))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The same command as separate arguments, for an agent that starts it without a shell.
pub(crate) fn hook_command_argv(
    manifest: &AgentManifest,
    hook_command: &str,
    event_key: &str,
) -> Vec<String> {
    vec![
        hook_command.to_owned(),
        "--agent".to_owned(),
        manifest.id.clone(),
        "--event".to_owned(),
        event_key.to_owned(),
    ]
}

pub(crate) fn build_entry_for_manifest(
    manifest: &AgentManifest,
    hook_command: &str,
    event_key: &str,
) -> Value {
    let command = format_hook_command(manifest, hook_command, event_key);
    match manifest.hook.entry_style {
        HookEntryStyle::CommandItem => json!({ "command": command }),
        HookEntryStyle::MatcherHooks | HookEntryStyle::TomlHook | HookEntryStyle::None => {
            let matcher = manifest.hook.matcher.as_deref().unwrap_or(".*");
            let timeout = written_timeout(manifest);
            let mut inner = Map::new();
            if let Some(name) = &manifest.hook.entry_name {
                inner.insert("name".into(), json!(name));
            }
            inner.insert("type".into(), json!("command"));
            inner.insert("command".into(), json!(command));
            inner.insert("timeout".into(), json!(timeout));
            json!({
                "matcher": matcher,
                "hooks": [Value::Object(inner)],
            })
        }
    }
}

fn written_timeout(manifest: &AgentManifest) -> u32 {
    match manifest.hook.timeout_unit {
        TimeoutUnit::Seconds => manifest.hook.timeout_ms.div_ceil(1000).max(1),
        TimeoutUnit::Milliseconds => manifest.hook.timeout_ms,
    }
}

pub(crate) fn timeout_rounding(manifest: &AgentManifest) -> Option<HookTimeoutRounding> {
    if manifest.hook.entry_style == HookEntryStyle::CommandItem {
        return None;
    }
    let written_ms = match manifest.hook.timeout_unit {
        TimeoutUnit::Seconds => written_timeout(manifest).saturating_mul(1000),
        TimeoutUnit::Milliseconds => return None,
    };
    (written_ms != manifest.hook.timeout_ms).then_some(HookTimeoutRounding {
        declared_ms: manifest.hook.timeout_ms,
        written_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOOK: &str = "/opt/grdr/grdr-hook";

    fn claude() -> AgentManifest {
        AgentCatalogue::embedded()
            .unwrap()
            .resolve("claude-code")
            .unwrap()
            .clone()
    }

    #[test]
    fn an_entry_without_the_event_binding_is_upgraded_in_place() {
        let manifest = claude();
        let installed_before = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "/opt/grdr/grdr-hook --agent claude-code", "timeout": 1 },
          { "type": "command", "command": "other-tool check" }
        ]
      }
    ],
    "Stop": [{ "hooks": [{ "type": "command", "command": "keep-me" }] }]
  }
}"#;
        let path = Path::new("settings.json");
        let (outcome, updated, added) =
            compute_hook_preview(&manifest, Some(installed_before), path, HOOK).unwrap();
        assert_eq!(outcome, MergeOutcome::Added);
        assert_eq!(added, manifest.hook.events);
        let expected = format_hook_command(&manifest, HOOK, "PreToolUse");
        assert!(expected.ends_with("--event PreToolUse"), "{expected}");
        let root: Value = serde_json::from_str(&updated).unwrap();
        let sibling_entry = &root["hooks"]["PreToolUse"][0];
        let grdr_entry = &root["hooks"]["PreToolUse"][1];
        let expected_matcher = manifest.hook.matcher.as_deref().unwrap_or(".*");
        assert_eq!(
            sibling_entry["matcher"], "Bash",
            "sibling hook keeps its narrower matcher"
        );
        assert_eq!(sibling_entry["hooks"].as_array().map(Vec::len), Some(1));
        assert_eq!(sibling_entry["hooks"][0]["command"], "other-tool check");
        assert_eq!(
            grdr_entry["matcher"], expected_matcher,
            "guardrails entry gets its own full matcher"
        );
        assert_eq!(grdr_entry["hooks"][0]["command"], expected.as_str());
        assert_eq!(root["hooks"]["Stop"][0]["hooks"][0]["command"], "keep-me");
        assert_eq!(
            root["hooks"]["PreToolUse"].as_array().map(Vec::len),
            Some(2)
        );

        let (again, unchanged, none) =
            compute_hook_preview(&manifest, Some(&updated), path, HOOK).unwrap();
        assert_eq!(again, MergeOutcome::AlreadyPresent);
        assert_eq!(unchanged, updated);
        assert!(none.is_empty());
    }

    #[test]
    fn an_entry_naming_the_agent_by_an_old_hook_name_is_rewritten_to_its_id() {
        let catalogue = AgentCatalogue::embedded().unwrap();
        let path = Path::new("settings.json");
        for (id, old_name) in [("gemini-cli", "gemini"), ("github-copilot", "copilot")] {
            let manifest = catalogue.resolve(id).unwrap();
            let (_, fresh, _) = compute_hook_preview(manifest, None, path, HOOK).unwrap();
            let current = format!("--agent {id} --event");
            assert!(fresh.contains(&current), "{fresh}");
            let installed_before = fresh.replace(&current, &format!("--agent {old_name} --event"));
            let (outcome, updated, added) =
                compute_hook_preview(manifest, Some(&installed_before), path, HOOK).unwrap();
            assert_eq!(outcome, MergeOutcome::Added, "{id}: the old entry is stale");
            assert_eq!(added, manifest.hook.events, "{id}");
            assert!(updated.contains(&current), "{updated}");
            assert!(
                !updated.contains(&format!("--agent {old_name} ")),
                "{updated}"
            );
            let (again, _, _) = compute_hook_preview(manifest, Some(&updated), path, HOOK).unwrap();
            assert_eq!(again, MergeOutcome::AlreadyPresent, "{id}");
        }
    }

    #[test]
    fn format_hook_command_quotes_spaces_and_shell_metacharacters() {
        let manifest = claude();
        assert_eq!(
            format_hook_command(&manifest, HOOK, "PreToolUse"),
            "/opt/grdr/grdr-hook --agent claude-code --event PreToolUse"
        );
        let tricky = "/opt/My Hooks/grdr's; $(id)/grdr-hook";
        let formatted = format_hook_command(&manifest, tricky, "PreToolUse");
        if cfg!(windows) {
            assert_eq!(
                formatted,
                "\"/opt/My Hooks/grdr's; $(id)/grdr-hook\" --agent claude-code --event PreToolUse"
            );
        } else {
            assert_eq!(
                formatted,
                "'/opt/My Hooks/grdr'\\''s; $(id)/grdr-hook' --agent claude-code --event PreToolUse"
            );
        }
        assert_eq!(
            posix_shell_quote(tricky),
            "'/opt/My Hooks/grdr'\\''s; $(id)/grdr-hook'"
        );
        let win_path = r"C:\Program Files\grdr\grdr-hook.exe";
        assert_eq!(
            format_hook_command(&manifest, win_path, "PreToolUse"),
            "\"C:\\Program Files\\grdr\\grdr-hook.exe\" --agent claude-code --event PreToolUse"
        );
        assert_eq!(
            windows_double_quote(r#"C:\a\"b\grdr-hook.exe"#),
            r#""C:\a\\\"b\grdr-hook.exe""#
        );
    }
}
