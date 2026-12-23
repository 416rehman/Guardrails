// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Rendering and conformance-subset verification helpers for `D-12` compile-down.

use grdr_model::{ActionAttempt, ActionClass, IdentityMode, KillSwitchState, PolicyPack, Verdict};
use jiff::Timestamp;

use super::PolicyError;
use super::caps::{DeterministicEntropy, control_point_caps_without_hold};
use super::compile_down::{JsonSettings, TomlConfig};
use super::compile_down_patterns::format_mcp_pattern;
use super::compile_down_profile::is_bare_toml_key;
use super::compile_down_render::escape_quoted_string;
use super::compile_down_targets::{DenyTools, SettingValue};
use super::compiler::{CompileOptions, compile_packs_with_options};
use super::request::{ActorKind, RequestBuildOptions, build_cedar_request_with_options};
use super::verdict::{VerdictEvalConfig, resolve_verdict};

pub fn render_json_settings(settings: &JsonSettings) -> Result<String, PolicyError> {
    if settings.deny_path.is_empty() || settings.deny_path.iter().any(|s| s.is_empty()) {
        return Err(PolicyError::ValidationFailed {
            rule_id: "compile-targets".into(),
            detail: "json-settings requires a non-empty deny_path".into(),
        });
    }
    if settings.settings.keys().any(|k| k.trim().is_empty()) {
        return Err(PolicyError::ValidationFailed {
            rule_id: "compile-targets".into(),
            detail: "json-settings setting keys must be non-empty".into(),
        });
    }
    let deny_list: Vec<String> = settings
        .deny_rules
        .iter()
        .map(|r| format!("\"{}\"", escape_quoted_string(r)))
        .collect();
    let mut entries: Vec<String> = settings
        .settings
        .iter()
        .map(|(key, value)| {
            format!(
                "  \"{}\": {}",
                escape_quoted_string(key),
                render_scalar(value)
            )
        })
        .collect();
    entries.push(nested_json_array(
        &settings.deny_path,
        &deny_list.join(", "),
        1,
    )?);
    Ok(format!("{{\n{}\n}}", entries.join(",\n")))
}

fn nested_json_array(
    path: &[String],
    array_body: &str,
    depth: usize,
) -> Result<String, PolicyError> {
    let indent = "  ".repeat(depth);
    match path.split_first() {
        Some((key, [])) => Ok(format!(
            "{indent}\"{}\": [{array_body}]",
            escape_quoted_string(key)
        )),
        Some((key, rest)) => Ok(format!(
            "{indent}\"{}\": {{\n{}\n{indent}}}",
            escape_quoted_string(key),
            nested_json_array(rest, array_body, depth.saturating_add(1))?
        )),
        None => Err(PolicyError::ValidationFailed {
            rule_id: "compile-targets".into(),
            detail: "json-settings deny_path cannot be empty".into(),
        }),
    }
}

fn render_scalar(value: &SettingValue) -> String {
    match value {
        SettingValue::Text(text) => format!("\"{}\"", escape_quoted_string(text)),
        SettingValue::Flag(flag) => flag.to_string(),
    }
}

pub fn render_toml_config(config: &TomlConfig) -> Result<String, PolicyError> {
    let Some(layout) = &config.layout else {
        return Err(PolicyError::ValidationFailed {
            rule_id: "compile-targets".into(),
            detail: "toml-config requires a declared table layout".into(),
        });
    };
    let names = config.settings.keys().map(String::as_str).chain([
        layout.exec_rules.table.as_str(),
        layout.exec_rules.decision_key.as_str(),
        layout.exec_rules.pattern_key.as_str(),
        layout.mcp_deny.table.as_str(),
        layout.mcp_deny.key.as_str(),
    ]);
    if let Some(bad) = names.into_iter().find(|name| !is_bare_toml_key(name)) {
        return Err(PolicyError::ValidationFailed {
            rule_id: "compile-targets".into(),
            detail: format!("`{bad}` is not a bare TOML key"),
        });
    }
    let mut out = String::new();
    for (key, value) in &config.settings {
        out.push_str(&format!("{key} = {}\n", render_scalar(value)));
    }
    for pat in &config.prefix_rules {
        out.push_str(&format!(
            "\n[[{}]]\n{} = \"{}\"\n{} = \"{}\"\n",
            layout.exec_rules.table,
            layout.exec_rules.decision_key,
            escape_quoted_string(&layout.exec_rules.decision),
            layout.exec_rules.pattern_key,
            escape_quoted_string(pat)
        ));
    }
    for mcp in &config.mcp_deny_patterns {
        out.push_str(&format!(
            "\n[{}.\"{}\"]\n{} = false\n",
            layout.mcp_deny.table,
            escape_quoted_string(mcp),
            layout.mcp_deny.key
        ));
    }
    Ok(out)
}

pub fn verify_compile_down_subset(
    packs: &[PolicyPack],
    probes: &[ActionAttempt],
    settings: &JsonSettings,
    now: Timestamp,
) -> bool {
    for identity_mode in [IdentityMode::Named, IdentityMode::Pseudonymous] {
        let Ok(bundle) = compile_packs_with_options(
            packs,
            &KillSwitchState::Inactive,
            "",
            "",
            &CompileOptions {
                identity_mode,
                ..CompileOptions::default()
            },
            now,
        ) else {
            return false;
        };
        let opts = RequestBuildOptions {
            identity_mode,
            actor_kind: ActorKind::Agent,
            ..RequestBuildOptions::default()
        };
        for attempt in probes {
            let native_blocked = settings
                .deny_rules
                .iter()
                .any(|pattern| json_rule_matches_attempt(pattern, &settings.tools, attempt));
            if !native_blocked {
                continue;
            }
            let Ok(built) = build_cedar_request_with_options(
                attempt,
                packs,
                &bundle.active_rules,
                &[],
                None,
                &opts,
                now,
            ) else {
                return false;
            };
            let cfg = VerdictEvalConfig {
                host_profile: opts.host_profile,
                device_max_grade: grdr_model::ApprovalGrade::G3,
                timelock_enabled: false,
                observer: opts.observer,
                caps: control_point_caps_without_hold(attempt.control_point),
                modify_attempts: 0,
            };
            let mut entropy = DeterministicEntropy::from_seed_bytes(attempt.id.as_bytes());
            let Ok(resolved) = resolve_verdict(attempt, &bundle, &built, &cfg, &mut entropy) else {
                return false;
            };
            if resolved.verdict != Verdict::Deny {
                return false;
            }
        }
    }
    true
}

fn json_rule_matches_attempt(rule: &str, tools: &DenyTools, attempt: &ActionAttempt) -> bool {
    if rule.starts_with("mcp__") {
        if !matches!(
            attempt.action_class,
            ActionClass::McpCall | ActionClass::McpConnect
        ) {
            return false;
        }
        let target_norm = format_mcp_pattern(&attempt.target)
            .unwrap_or_else(|| attempt.target.trim().to_ascii_lowercase());
        let pat_lower = rule.to_ascii_lowercase();
        let target_lower = target_norm.to_ascii_lowercase();
        if let Some(prefix) = pat_lower.strip_suffix('*') {
            return target_lower.starts_with(prefix)
                || attempt.target.to_ascii_lowercase().starts_with(prefix);
        }
        return target_lower == pat_lower || attempt.target.to_ascii_lowercase() == pat_lower;
    }
    let Some((tool, inner)) = rule
        .split_once('(')
        .and_then(|(t, rest)| rest.strip_suffix(')').map(|p| (t, p)))
    else {
        return false;
    };
    let tool_matches = match attempt.action_class {
        ActionClass::FileRead => tool == tools.read,
        ActionClass::FileWrite | ActionClass::FileDelete => tool == tools.write,
        ActionClass::Exec => tool == tools.exec,
        ActionClass::NetRequest | ActionClass::NetConnect => tool == tools.net,
        _ => false,
    };
    if !tool_matches {
        return false;
    }
    let norm = attempt.target.replace('\\', "/").to_ascii_lowercase();
    let pat = inner.replace('\\', "/").to_ascii_lowercase();
    if let Some(prefix) = pat.strip_suffix(":*") {
        return !prefix.is_empty() && norm.starts_with(prefix);
    }
    if pat.starts_with('*') && pat.ends_with('*') {
        let mid = pat.trim_matches('*');
        return !mid.is_empty() && norm.contains(mid);
    }
    if pat.ends_with('*') {
        let prefix = pat.trim_end_matches('*');
        if prefix.is_empty() {
            return false;
        }
        return norm.starts_with(prefix);
    }
    if pat.starts_with('*') {
        let suffix = pat.trim_start_matches('*');
        return !suffix.is_empty() && norm.ends_with(suffix);
    }
    !pat.is_empty() && norm == pat
}
