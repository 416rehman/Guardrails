// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use jiff::Timestamp;

use crate::inventory_privacy::{InventoryPrivacy, default_inventory_privacy};
use crate::inventory_screen::{WithheldField, WithheldReason, fields};
use crate::secret_markers::default_secret_markers;
use crate::*;

const LIST_YAML: &str = include_str!("../../../packs/lists/inventory-privacy.yaml");
const CANARY: &str = "canary-account";
const KEY: &[u8] = b"inventory-test-key-0123456789abc";

fn privacy() -> &'static InventoryPrivacy<'static> {
    default_inventory_privacy().expect("shipped list")
}

fn edited_list(from: &str, to: &str) -> String {
    let yaml = LIST_YAML.replace(from, to);
    assert_ne!(yaml, LIST_YAML, "the edit must change the list");
    yaml
}

fn load(yaml: &str) -> Result<(), InventoryPrivacyError> {
    InventoryPrivacy::from_list(yaml, default_secret_markers().expect("markers")).map(|_| ())
}

fn list_with(from: &str, to: &str) -> Result<(), InventoryPrivacyError> {
    load(&edited_list(from, to))
}

fn github_token() -> String {
    format!("ghp_{}", "A1b2C3d4".repeat(5))
}

fn agent(config_path: &str) -> DiscoveredAgent {
    let assurance = AssuranceRecord {
        visibility: Visibility::Observed,
        control: ControlStrength::None,
        on_failure: OnFailure::Open,
        tamper: TamperGrade::User,
    };
    DiscoveredAgent {
        id: "agent-claude-code".into(),
        name: "Claude Code".into(),
        kind: "claude-code".into(),
        config_path: config_path.into(),
        hook_installed: true,
        mcp_count: 0,
        assurance,
        assurance_level: assurance.level(),
        sponsor: None,
        detected_at: Timestamp::UNIX_EPOCH,
    }
}

fn mcp(config_path: &str) -> McpServerEntry {
    McpServerEntry {
        name: "github".into(),
        transport: "stdio".into(),
        command: "npx".into(),
        source_agent: "Claude Code".into(),
        source_agents: Vec::new(),
        config_path: config_path.into(),
        pinned: false,
    }
}

fn artifact(name: &str, path: &str) -> ArtifactEntry {
    ArtifactEntry {
        id: format!("art_skl_usr_{name}"),
        name: name.into(),
        kind: ArtifactKind::Skill,
        kind_other: None,
        scope: ArtifactScope::User,
        source_agent: "Claude Code".into(),
        source_agents: Vec::new(),
        path: path.into(),
        content_digest: "0".repeat(64),
        file_count: 1,
        total_bytes: 10,
        usage_count: 0,
        pinned: false,
        risk_signals: Vec::new(),
        device_id: "dev-1".into(),
        device_name: "workstation".into(),
        user_id: None,
        detected_at: Timestamp::UNIX_EPOCH,
    }
}

fn checkin() -> DeviceCheckinRequest {
    DeviceCheckinRequest {
        device_id: Some("dev-1".into()),
        hostname: "workstation".into(),
        os: "windows".into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::User,
        daemon_version: "0.1.0".into(),
        hook_effective: true,
        agents: vec![agent("$HOME/.claude/settings.json")],
        mcp_servers: vec![mcp("$HOME/.claude.json")],
        artifacts: vec![artifact("deploy", "$HOME/.claude/skills/deploy")],
        user_id: None,
        user_display: None,
        device_public_key: None,
        last_refusal: None,
        server_tls: None,
        leaving: false,
        inventory_delta: None,
    }
}

fn withheld(field: &str, reason: WithheldReason, count: u32) -> WithheldField {
    WithheldField {
        field: field.into(),
        reason,
        count,
    }
}

#[test]
fn the_shipped_list_loads_and_every_screened_field_is_a_registered_field() {
    let screened = [
        fields::REQUEST_USER_ID,
        fields::REQUEST_USER_DISPLAY,
        fields::ARTIFACT_ID,
        fields::ARTIFACT_NAME,
        fields::ARTIFACT_KIND_OTHER,
        fields::ARTIFACT_SOURCE_AGENT,
        fields::ARTIFACT_SOURCE_AGENTS,
        fields::ARTIFACT_PATH,
        fields::ARTIFACT_DEVICE_ID,
        fields::ARTIFACT_DEVICE_NAME,
        fields::ARTIFACT_USER_ID,
        fields::AGENT_ID,
        fields::AGENT_NAME,
        fields::AGENT_KIND,
        fields::AGENT_CONFIG_PATH,
        fields::AGENT_SPONSOR,
        fields::MCP_NAME,
        fields::MCP_TRANSPORT,
        fields::MCP_COMMAND,
        fields::MCP_SOURCE_AGENT,
        fields::MCP_SOURCE_AGENTS,
        fields::MCP_CONFIG_PATH,
    ];
    for path in screened {
        assert!(grdr_schema::registry::find_field(path).is_some(), "{path}");
    }
}

#[test]
fn a_list_naming_a_field_of_the_wrong_class_or_an_unknown_field_is_refused() {
    let location = "grdr.common.v1alpha1.ArtifactEntry.path";
    let person = "grdr.common.v1alpha1.ArtifactEntry.user_id";
    assert!(list_with(location, "grdr.common.v1alpha1.ArtifactEntry.name").is_err());
    assert!(list_with(person, "grdr.common.v1alpha1.ArtifactEntry.name").is_err());
    assert!(list_with(location, "grdr.common.v1alpha1.ArtifactEntry.nope").is_err());
}

#[test]
fn a_list_with_an_unknown_key_equal_tokens_a_short_digest_or_another_format_is_refused() {
    assert!(list_with("pack_id:", "stray: 1\npack_id:").is_err());
    assert!(list_with("managed: \"$MANAGED\"", "managed: \"$HOME\"").is_err());
    assert!(list_with("workspace_digest_chars: 16", "workspace_digest_chars: 2").is_err());
    let err = list_with("format: grdr.inventory-privacy.v1", "format: other").unwrap_err();
    assert_eq!(err.code(), CODE_INVENTORY_PRIVACY);
}

#[test]
fn a_clean_report_passes_unchanged() {
    let screened = privacy().screen_checkin(checkin());
    assert_eq!(screened.request, checkin());
    assert!(screened.withheld.is_empty());
}

#[test]
fn an_absolute_home_path_from_a_client_is_withheld_and_the_rest_is_kept() {
    let mut report = checkin();
    report.artifacts = vec![
        artifact("deploy", r"C:/Users/canary-account/.claude/skills/deploy"),
        artifact("review", "$HOME/.claude/skills/review"),
    ];
    report.agents[0].config_path = "/home/canary-account/.claude/settings.json".into();
    report.mcp_servers[0].config_path = r"C:\Users\canary-account\.claude.json".into();

    let screened = privacy().screen_checkin(report);

    assert_eq!(screened.request.artifacts.len(), 2);
    assert_eq!(screened.request.artifacts[0].path, "");
    assert_eq!(screened.request.artifacts[0].name, "deploy");
    assert_eq!(
        screened.request.artifacts[1].path,
        "$HOME/.claude/skills/review"
    );
    assert_eq!(screened.request.agents[0].config_path, "");
    assert_eq!(screened.request.mcp_servers[0].config_path, "");
    assert_eq!(
        screened.withheld,
        vec![
            withheld(fields::ARTIFACT_PATH, WithheldReason::NotALocation, 1),
            withheld(fields::AGENT_CONFIG_PATH, WithheldReason::NotALocation, 1),
            withheld(fields::MCP_CONFIG_PATH, WithheldReason::NotALocation, 1),
        ]
    );
    let json = serde_json::to_string(&screened.request).expect("json");
    assert!(!json.contains(CANARY));
}

#[test]
fn a_secret_in_a_label_is_withheld_without_stopping_the_report() {
    let mut report = checkin();
    report.artifacts[0].name = github_token();
    report.mcp_servers[0].command = "https://user:hunter2secret@example.test/mcp".into();
    report.agents[0].sponsor = Some("platform-team".into());

    let screened = privacy().screen_checkin(report);

    assert_eq!(screened.request.artifacts[0].name, "");
    assert_eq!(screened.request.mcp_servers[0].command, "");
    assert_eq!(
        screened.request.agents[0].sponsor.as_deref(),
        Some("platform-team")
    );
    assert_eq!(
        screened.withheld,
        vec![
            withheld(fields::ARTIFACT_NAME, WithheldReason::SecretMaterial, 1),
            withheld(fields::MCP_COMMAND, WithheldReason::SecretMaterial, 1),
        ]
    );
}

#[test]
fn a_person_field_and_a_control_character_are_withheld() {
    let mut report = checkin();
    report.user_id = Some("u-1".into());
    report.user_display = Some("A Person".into());
    report.artifacts[0].user_id = Some("u-1".into());
    report.agents[0].name = "line\nbreak".into();

    let screened = privacy().screen_checkin(report);

    assert_eq!(screened.request.user_id, None);
    assert_eq!(screened.request.user_display, None);
    assert_eq!(screened.request.artifacts[0].user_id, None);
    assert_eq!(screened.request.agents[0].name, "");
    assert_eq!(
        screened.withheld,
        vec![
            withheld(
                fields::REQUEST_USER_DISPLAY,
                WithheldReason::PersonalIdentity,
                1
            ),
            withheld(fields::REQUEST_USER_ID, WithheldReason::PersonalIdentity, 1),
            withheld(
                fields::ARTIFACT_USER_ID,
                WithheldReason::PersonalIdentity,
                1
            ),
            withheld(fields::AGENT_NAME, WithheldReason::ControlCharacters, 1),
        ]
    );
}

#[test]
fn a_scan_of_a_home_under_a_canary_account_reports_no_field_with_that_name() {
    let rules = privacy().locations();
    let roots = LocationRoots::new(rules)
        .with_home(Path::new(r"C:\Users\canary-account"))
        .with_workspace(Path::new(r"C:\Users\canary-account\work\canary-repo"), KEY);
    let mut report = checkin();
    report.agents[0].config_path =
        roots.wire(Path::new(r"C:\Users\canary-account\.claude\settings.json"));
    report.mcp_servers[0].config_path =
        roots.wire(Path::new(r"C:\Users\canary-account\.claude.json"));
    report.artifacts = vec![
        artifact(
            "deploy",
            &roots.wire(Path::new(r"C:\Users\canary-account\.claude\skills\deploy")),
        ),
        artifact(
            "ship",
            &roots.wire(Path::new(
                r"C:\Users\canary-account\work\canary-repo\.claude\commands\ship.md",
            )),
        ),
    ];

    let screened = privacy().screen_checkin(report.clone());

    assert_eq!(screened.request, report);
    assert!(screened.withheld.is_empty());
    let json = serde_json::to_string(&screened.request).expect("json");
    assert!(!json.contains(CANARY) && !json.contains("canary-repo"));
}

#[test]
fn a_label_that_holds_a_home_folder_path_is_withheld_whatever_the_slash() {
    for label in [
        "/home/alice/skill",
        r"C:\Users\canary-account\tool",
        "%USERPROFILE%/tool",
        "/USERS/x",
    ] {
        let mut report = checkin();
        report.artifacts[0].kind_other = Some(label.into());

        let screened = privacy().screen_checkin(report);

        assert_eq!(screened.request.artifacts[0].kind_other, None, "{label}");
        assert_eq!(
            screened.withheld,
            vec![withheld(
                fields::ARTIFACT_KIND_OTHER,
                WithheldReason::AccountPath,
                1
            )],
            "{label}"
        );
    }
}

#[test]
fn a_secret_inside_a_location_is_withheld_but_a_folder_named_users_is_not() {
    let mut report = checkin();
    report.artifacts[0].path = format!("$HOME/.claude/{}", github_token());
    report
        .artifacts
        .push(artifact("kept", "$WORKSPACE/0123456789abcdef/src/Users/x"));

    let screened = privacy().screen_checkin(report);

    assert_eq!(screened.request.artifacts[0].path, "");
    assert_eq!(
        screened.request.artifacts[1].path,
        "$WORKSPACE/0123456789abcdef/src/Users/x"
    );
    assert_eq!(
        screened.withheld,
        vec![withheld(
            fields::ARTIFACT_PATH,
            WithheldReason::SecretMaterial,
            1
        )]
    );
}
