// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A target an agent declares in `compile-targets.yaml` compiles down with no code change.

use grdr_model::{ActionClass, ApprovalGrade, Mode, PolicyPack, PolicyRule, RuleMatch};

use super::compile_down_profile::parse_compile_targets_yaml;
use super::compile_down_targets::{
    SettingValue, TargetRenderer, compile_down_with_profile, default_target_for,
};

const FIXTURE_JSON_TARGET: &str = "format: grdr.compile-targets.v1
pack_id: fixture
targets:
  - id: acme-agent
    format: json
    renderer: json-settings
    settings:
      lockdown: true
      mode: strict
    deny_path: policy.denied
    read_tool: Open
    write_tool: Save
    exec_tool: Shell
    net_tool: Fetch
    exec_pattern_suffix: ' *'
";

const FIXTURE_TOML_TARGET: &str = "format: grdr.compile-targets.v1
pack_id: fixture
targets:
  - id: acme-cli
    format: toml
    renderer: toml-config
    settings:
      approval: always
    exec_rules:
      table: commands
      decision_key: verdict
      decision: refuse
      pattern_key: prefix
    mcp_deny:
      table: servers
      key: enabled
";

fn pack_blocking(actions: Vec<ActionClass>, prefix: &str) -> PolicyPack {
    PolicyPack {
        id: "custom.fixture".into(),
        name: "fixture".into(),
        description: String::new(),
        version: "1.0.0".into(),
        channel: "custom".into(),
        rules: vec![PolicyRule {
            id: "custom.fixture-rule".into(),
            title: "fixture".into(),
            description: String::new(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G2,
            enabled: true,
            locked: true,
            matcher: RuleMatch {
                action_classes: actions,
                target_prefixes: vec![prefix.to_owned()],
                target_contains: Vec::new(),
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "Blocked".into(),
            cedar: None,
        }],
        declared_reads: std::collections::BTreeSet::new(),
        key_id: None,
        signature: None,
    }
}

fn only_profile(yaml: &str) -> super::compile_down_targets::CompileTargetProfile {
    let mut profiles = parse_compile_targets_yaml(yaml).expect("fixture parses");
    assert_eq!(profiles.len(), 1);
    profiles.remove(0)
}

#[test]
fn a_declared_json_target_renders_its_own_keys_tools_and_deny_path() {
    let profile = only_profile(FIXTURE_JSON_TARGET);
    assert_eq!(profile.renderer, TargetRenderer::JsonSettings);
    assert_eq!(
        profile.settings.get("lockdown"),
        Some(&SettingValue::Flag(true))
    );

    let pack = pack_blocking(vec![ActionClass::FileRead], "/etc/");
    let bundle = compile_down_with_profile(&profile, &[pack], &[]).expect("compiles");
    let rendered: serde_json::Value = serde_json::from_str(&bundle.rendered).expect("valid json");
    assert_eq!(rendered["lockdown"], true);
    assert_eq!(rendered["mode"], "strict");
    assert_eq!(rendered["policy"]["denied"][0], "Open(/etc/*)");
    assert_eq!(bundle.target_id, "acme-agent");
    assert_eq!(bundle.rules.len(), 1);
}

#[test]
fn a_declared_json_target_writes_command_patterns_with_its_own_suffix() {
    let profile = only_profile(FIXTURE_JSON_TARGET);
    let pack = pack_blocking(vec![ActionClass::Exec], "rm -rf /");
    let bundle = compile_down_with_profile(&profile, &[pack], &[]).expect("compiles");
    let rendered: serde_json::Value = serde_json::from_str(&bundle.rendered).expect("valid json");
    assert_eq!(rendered["policy"]["denied"][0], "Shell(rm -rf / *)");
}

#[test]
fn a_declared_toml_target_renders_its_own_tables_and_keys() {
    let profile = only_profile(FIXTURE_TOML_TARGET);
    assert_eq!(profile.renderer, TargetRenderer::TomlConfig);

    let pack = pack_blocking(vec![ActionClass::Exec], "rm -rf /");
    let bundle = compile_down_with_profile(&profile, &[pack], &[]).expect("compiles");
    assert_eq!(
        bundle.rendered,
        "approval = \"always\"\n\n[[commands]]\nverdict = \"refuse\"\nprefix = \"rm -rf /\"\n"
    );
}

#[test]
fn a_declared_toml_target_denies_mcp_servers_under_its_own_table() {
    let profile = only_profile(FIXTURE_TOML_TARGET);
    let pack = pack_blocking(vec![ActionClass::McpCall], "evil-server");
    let bundle = compile_down_with_profile(&profile, &[pack], &[]).expect("compiles");
    assert!(
        bundle
            .rendered
            .contains("\n[servers.\"evil-server\"]\nenabled = false\n")
    );
}

#[test]
fn the_built_in_targets_declare_both_renderer_kinds() {
    assert!(default_target_for(TargetRenderer::JsonSettings).is_ok());
    assert!(default_target_for(TargetRenderer::TomlConfig).is_ok());
}

#[test]
fn rejects_duplicate_ids_unknown_keys_format_mismatch_collisions_and_unsafe_tools() {
    let dup = format!("{FIXTURE_JSON_TARGET}  - id: acme-agent\n    format: yaml\n");
    assert!(parse_compile_targets_yaml(&dup).is_err());

    let two_defaults = format!(
        "{FIXTURE_JSON_TARGET}  - id: second-json\n    format: json\n    renderer: json-settings\n    default: true\n    deny_path: policy.denied\n    read_tool: Open\n    write_tool: Save\n    exec_tool: Shell\n    net_tool: Fetch\n    exec_pattern_suffix: ' *'\n"
    );
    let two_defaults = two_defaults.replace(
        "    renderer: json-settings\n    settings:",
        "    renderer: json-settings\n    default: true\n    settings:",
    );
    assert!(parse_compile_targets_yaml(&two_defaults).is_err());

    let unknown = FIXTURE_JSON_TARGET.replace(
        "    read_tool: Open\n",
        "    read_tool: Open\n    bogus: 1\n",
    );
    assert!(parse_compile_targets_yaml(&unknown).is_err());

    let bad_fmt = FIXTURE_JSON_TARGET.replace("    format: json\n", "    format: toml\n");
    assert!(parse_compile_targets_yaml(&bad_fmt).is_err());

    let unsafe_tool =
        FIXTURE_JSON_TARGET.replace("    read_tool: Open\n", "    read_tool: Open(\n");
    assert!(parse_compile_targets_yaml(&unsafe_tool).is_err());

    let empty_key = FIXTURE_JSON_TARGET.replace("      lockdown: true\n", "      \"\": true\n");
    assert!(parse_compile_targets_yaml(&empty_key).is_err());

    let toml_collision =
        FIXTURE_TOML_TARGET.replace("      approval: always\n", "      commands: always\n");
    assert!(parse_compile_targets_yaml(&toml_collision).is_err());

    let same_table =
        FIXTURE_TOML_TARGET.replace("      table: servers\n", "      table: commands\n");
    assert!(parse_compile_targets_yaml(&same_table).is_err());

    let empty_json = crate::policy::JsonSettings {
        tools: Default::default(),
        settings: Default::default(),
        deny_path: Vec::new(),
        deny_rules: Vec::new(),
        compiled_rule_ids: Vec::new(),
        skipped: Vec::new(),
    };
    assert!(crate::policy::render_json_settings(&empty_json).is_err());

    let no_layout_toml = crate::policy::TomlConfig {
        settings: Default::default(),
        layout: None,
        mcp_deny_patterns: Vec::new(),
        prefix_rules: Vec::new(),
        compiled_rule_ids: Vec::new(),
        skipped: Vec::new(),
    };
    assert!(crate::policy::render_toml_config(&no_layout_toml).is_err());
}

#[test]
fn an_unknown_renderer_is_refused() {
    let yaml = FIXTURE_JSON_TARGET.replace("json-settings", "free-form");
    assert!(parse_compile_targets_yaml(&yaml).is_err());
}

#[test]
fn a_json_target_without_a_deny_path_is_refused() {
    let yaml = FIXTURE_JSON_TARGET.replace("    deny_path: policy.denied\n", "");
    assert!(parse_compile_targets_yaml(&yaml).is_err());
}

#[test]
fn a_json_target_missing_a_tool_name_is_refused() {
    let yaml = FIXTURE_JSON_TARGET.replace("    net_tool: Fetch\n", "");
    assert!(parse_compile_targets_yaml(&yaml).is_err());
}

#[test]
fn a_setting_that_collides_with_the_deny_path_is_refused() {
    let yaml = FIXTURE_JSON_TARGET.replace("      mode: strict", "      policy: strict");
    assert!(parse_compile_targets_yaml(&yaml).is_err());
}

#[test]
fn a_toml_target_without_its_layout_is_refused() {
    let yaml = FIXTURE_TOML_TARGET.replace(
        "    mcp_deny:\n      table: servers\n      key: enabled\n",
        "",
    );
    assert!(parse_compile_targets_yaml(&yaml).is_err());
}

#[test]
fn a_toml_target_with_a_key_that_is_not_bare_is_refused() {
    let yaml = FIXTURE_TOML_TARGET.replace("table: commands", "table: \"a b\"");
    assert!(parse_compile_targets_yaml(&yaml).is_err());
}
