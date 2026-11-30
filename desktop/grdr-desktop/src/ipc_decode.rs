// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::GrantScope;
use grdr_strings::{MessageKey, sanitize_untrusted_text};
use grdr_ui_model::{
    InstallProfile, LiveGrantInput, ModeLevel, RuleRowVm, detect_locale, grant_expiry_label,
    grant_scope_label, rule_effective_note, rule_target_label, say,
};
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
    scope: GrantScope,
    #[serde(default)]
    target_pattern: Option<String>,
    #[serde(default)]
    expires_at_unix_s: Option<i64>,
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

pub(crate) fn parse_status_payload(
    payload: &[u8],
    install_profile: InstallProfile,
) -> (Vec<RuleRowVm>, Vec<LiveGrantInput>) {
    if payload.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let Ok(doc) = serde_json::from_slice::<StatusPayloadDoc>(payload) else {
        return (Vec::new(), Vec::new());
    };
    let rules = if doc.rules.is_empty() {
        Vec::new()
    } else {
        doc.rules
            .into_iter()
            .map(|r| {
                let floor_mode =
                    r.floor_mode
                        .unwrap_or(if r.locked { r.mode } else { ModeLevel::Off });
                let locale = detect_locale();
                let target_pattern = r.target_pattern.or(r.target).unwrap_or_else(|| {
                    let mut parts = Vec::new();
                    if let Some(matcher) = r.matcher {
                        parts = matcher.target_prefixes;
                        parts.extend(matcher.target_contains);
                    }
                    rule_target_label(locale, &parts)
                });
                let effective_note = r.effective_note.unwrap_or_else(|| {
                    rule_effective_note(
                        locale,
                        r.locked,
                        install_profile == InstallProfile::Protected,
                        r.mode,
                    )
                });
                RuleRowVm {
                    id: sanitize_untrusted_text(&r.id),
                    pack_id: r.pack_id.as_deref().map_or_else(
                        || say(locale, MessageKey::CommonStateNotReported, &[]),
                        sanitize_untrusted_text,
                    ),
                    title: r
                        .title
                        .as_deref()
                        .map(str::trim)
                        .filter(|title| !title.is_empty())
                        .map_or_else(
                            || {
                                say(
                                    locale,
                                    MessageKey::UiRuleUnnamedWithId,
                                    &[("id", &sanitize_untrusted_text(&r.id))],
                                )
                            },
                            sanitize_untrusted_text,
                        ),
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
            let locale = detect_locale();
            let target_preview = g
                .target_pattern
                .unwrap_or_else(|| say(locale, MessageKey::UiGrantMatchedTarget, &[]));
            LiveGrantInput {
                grant_id: sanitize_untrusted_text(&g.grant_id),
                rule_id: sanitize_untrusted_text(&g.rule_id),
                scope_label: grant_scope_label(locale, g.scope),
                target_preview: sanitize_untrusted_text(&target_preview),
                expires_label: grant_expiry_label(locale, g.scope, g.expires_at_unix_s),
            }
        })
        .collect();
    (rules, grants)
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
                    "description": "Live rule",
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
                    "session_id": "sess-1",
                    "action_class": "file_read",
                    "scope": "one_hour",
                    "grade": "g1",
                    "target_pattern": "~/.ssh/known_hosts",
                    "remaining_uses": null,
                    "expires_at_unix_s": 4102444800,
                    "granted_at_unix_s": 4102441200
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
        assert_eq!(grants[0].scope_label, "One hour");
        assert_eq!(grants[0].target_preview, "~/.ssh/known_hosts");
        assert!(grants[0].expires_label.starts_with("Until "));

        let (no_rules, no_grants) = parse_status_payload(&[], InstallProfile::User);
        assert!(no_rules.is_empty());
        assert!(no_grants.is_empty());
    }

    #[test]
    fn a_once_grant_says_its_scope_once_and_names_no_expiry() {
        let json = br#"{"grants":[{"grant_id":"g","rule_id":"r","scope":"once","target_pattern":"x","remaining_uses":1,"expires_at_unix_s":null,"granted_at_unix_s":1}]}"#;
        let (_, grants) = parse_status_payload(json, InstallProfile::User);
        assert_eq!(grants[0].scope_label, "Once");
        assert!(grants[0].expires_label.is_empty());
    }

    #[test]
    fn cli_identifier_validator_rejects_leading_hyphen_and_controls() {
        assert!(validate_cli_identifier("receipt", "--flag").is_err());
        assert!(validate_cli_identifier("receipt", "  ").is_err());
        assert!(validate_cli_identifier("receipt", "rcpt\n1").is_err());
        assert!(validate_cli_identifier("receipt", "rcpt-42").is_ok());
    }
}
