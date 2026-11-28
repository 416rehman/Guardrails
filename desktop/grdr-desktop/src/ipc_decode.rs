// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::Mode;
use grdr_model::eval::essentials_pack;
use grdr_strings::sanitize_untrusted_text;
use grdr_ui_model::{InstallProfile, LiveGrantInput, ModeLevel, RuleRowVm};
use serde::{Deserialize, Deserializer};

#[derive(Debug, Default, Deserialize)]
struct StatusPayloadDoc {
    #[serde(default)]
    rules: Vec<DaemonRuleDoc>,
    #[serde(default)]
    grants: Vec<DaemonGrantDoc>,
}

#[derive(Debug, Default, Deserialize)]
struct DaemonRuleMatcherDoc {
    #[serde(default)]
    target_prefixes: Vec<String>,
    #[serde(default)]
    target_contains: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DaemonRuleDoc {
    id: String,
    #[serde(default)]
    pack_id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    target_pattern: Option<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    matcher: Option<DaemonRuleMatcherDoc>,
    #[serde(default = "default_block_mode", deserialize_with = "deserialize_mode")]
    mode: ModeLevel,
    #[serde(default, deserialize_with = "deserialize_opt_mode")]
    floor_mode: Option<ModeLevel>,
    #[serde(default)]
    locked: bool,
    #[serde(default)]
    effective_note: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DaemonGrantDoc {
    grant_id: String,
    rule_id: String,
    #[serde(default)]
    scope_label: Option<String>,
    #[serde(default)]
    scope: Option<serde_json::Value>,
    #[serde(default)]
    target_preview: Option<String>,
    #[serde(default)]
    target_pattern: Option<String>,
    #[serde(default)]
    expires_label: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
}

fn default_block_mode() -> ModeLevel {
    ModeLevel::Block
}

fn parse_mode_level(raw: &str) -> ModeLevel {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => ModeLevel::Off,
        "watch" => ModeLevel::Watch,
        "ask" => ModeLevel::Ask,
        _ => ModeLevel::Block,
    }
}

fn deserialize_mode<'de, D>(deserializer: D) -> Result<ModeLevel, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    Ok(parse_mode_level(&raw))
}

fn deserialize_opt_mode<'de, D>(deserializer: D) -> Result<Option<ModeLevel>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(opt.as_deref().map(parse_mode_level))
}

pub(crate) fn validate_cli_identifier(label: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty()
        || value.trim() != value
        || value.starts_with('-')
        || value.chars().any(char::is_control)
    {
        return Err(format!("Refused invalid {label} identifier"));
    }
    Ok(())
}

fn format_scope_value(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => sanitize_untrusted_text(s),
        other => sanitize_untrusted_text(&other.to_string()),
    }
}

pub(crate) fn parse_status_payload(
    payload: &[u8],
    install_profile: InstallProfile,
) -> (Vec<RuleRowVm>, Vec<LiveGrantInput>) {
    if payload.is_empty() {
        return (baseline_rules(install_profile), Vec::new());
    }
    let Ok(doc) = serde_json::from_slice::<StatusPayloadDoc>(payload) else {
        return (baseline_rules(install_profile), Vec::new());
    };
    let rules = if doc.rules.is_empty() {
        baseline_rules(install_profile)
    } else {
        doc.rules
            .into_iter()
            .map(|r| {
                let floor_mode =
                    r.floor_mode
                        .unwrap_or(if r.locked { r.mode } else { ModeLevel::Off });
                let target_pattern = r
                    .target_pattern
                    .or(r.target)
                    .or_else(|| {
                        r.matcher.map(|m| {
                            let mut parts = m.target_prefixes;
                            parts.extend(m.target_contains);
                            if parts.is_empty() {
                                "all matching actions".to_owned()
                            } else {
                                parts.join(", ")
                            }
                        })
                    })
                    .unwrap_or_else(|| "all matching actions".to_owned());
                let effective_note = r.effective_note.unwrap_or_else(|| {
                    if r.locked {
                        if install_profile == InstallProfile::Protected {
                            "Boundary on protected endpoints".to_owned()
                        } else {
                            "Baseline floor active".to_owned()
                        }
                    } else {
                        format!("Active {} policy rule", r.mode.as_str())
                    }
                });
                RuleRowVm {
                    id: sanitize_untrusted_text(&r.id),
                    pack_id: sanitize_untrusted_text(
                        r.pack_id.as_deref().unwrap_or("grdr.essentials"),
                    ),
                    title: sanitize_untrusted_text(r.title.as_deref().unwrap_or(&r.id)),
                    description: sanitize_untrusted_text(r.description.as_deref().unwrap_or("")),
                    target_pattern: sanitize_untrusted_text(&target_pattern),
                    mode: r.mode,
                    floor_mode,
                    locked: r.locked,
                    effective_note: sanitize_untrusted_text(&effective_note),
                }
            })
            .collect()
    };
    let grants = doc
        .grants
        .into_iter()
        .map(|g| {
            let scope_label = g
                .scope_label
                .or_else(|| g.scope.as_ref().map(format_scope_value))
                .unwrap_or_else(|| "Scoped".to_owned());
            let target_preview = g
                .target_preview
                .or(g.target_pattern)
                .unwrap_or_else(|| "matched target".to_owned());
            let expires_label = g
                .expires_label
                .or(g.expires_at)
                .unwrap_or_else(|| "Session".to_owned());
            LiveGrantInput {
                grant_id: sanitize_untrusted_text(&g.grant_id),
                rule_id: sanitize_untrusted_text(&g.rule_id),
                scope_label: sanitize_untrusted_text(&scope_label),
                target_preview: sanitize_untrusted_text(&target_preview),
                expires_label: sanitize_untrusted_text(&expires_label),
            }
        })
        .collect();
    (rules, grants)
}

fn baseline_rules(install_profile: InstallProfile) -> Vec<RuleRowVm> {
    let pack = essentials_pack();
    pack.rules
        .into_iter()
        .map(|r| {
            let mut target_parts = r.matcher.target_prefixes.clone();
            target_parts.extend(r.matcher.target_contains.clone());
            let target_pattern = if target_parts.is_empty() {
                "all matching actions".to_owned()
            } else {
                target_parts.join(", ")
            };
            let mode = match r.mode {
                Mode::Off => ModeLevel::Off,
                Mode::Watch => ModeLevel::Watch,
                Mode::Ask => ModeLevel::Ask,
                Mode::Block => ModeLevel::Block,
            };
            let floor_mode = if r.locked { mode } else { ModeLevel::Off };
            let effective_note = if r.locked {
                if install_profile == InstallProfile::Protected {
                    "Boundary on protected endpoints".to_owned()
                } else {
                    "Baseline floor active".to_owned()
                }
            } else {
                format!("Active {} policy rule", mode.as_str())
            };
            RuleRowVm {
                id: r.id,
                pack_id: pack.id.clone(),
                title: r.title,
                description: r.description,
                target_pattern,
                mode,
                floor_mode,
                locked: r.locked,
                effective_note,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_payload_decodes_live_rules_and_grants_and_falls_back_cleanly() {
        let json = br#"{
            "rules": [
                {
                    "id": "essentials.custom.test",
                    "pack_id": "grdr.essentials",
                    "title": "Custom rule",
                    "description": "Live rule from daemon",
                    "target_pattern": "~/.ssh/*",
                    "mode": "Ask",
                    "floor_mode": "Watch",
                    "locked": true
                }
            ],
            "grants": [
                {
                    "grant_id": "gr-live-1",
                    "rule_id": "essentials.cred-store.read",
                    "scope_label": "OneHour",
                    "target_preview": "~/.ssh/known_hosts",
                    "expires_label": "55m remaining"
                }
            ]
        }"#;
        let (rules, grants) = parse_status_payload(json, InstallProfile::Protected);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "essentials.custom.test");
        assert_eq!(rules[0].mode, ModeLevel::Ask);
        assert_eq!(rules[0].floor_mode, ModeLevel::Watch);
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].grant_id, "gr-live-1");

        let (fallback_rules, no_grants) = parse_status_payload(&[], InstallProfile::User);
        assert!(!fallback_rules.is_empty());
        assert!(no_grants.is_empty());
    }

    #[test]
    fn cli_identifier_validator_rejects_leading_hyphen_and_controls() {
        assert!(validate_cli_identifier("receipt", "--flag").is_err());
        assert!(validate_cli_identifier("receipt", "  ").is_err());
        assert!(validate_cli_identifier("receipt", "rcpt\n1").is_err());
        assert!(validate_cli_identifier("receipt", "rcpt-42").is_ok());
    }
}
