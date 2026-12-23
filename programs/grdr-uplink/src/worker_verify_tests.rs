// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{
    ArtifactEntry, ArtifactKind, ArtifactScope, DeviceCheckinRequest, InstallProfile,
    McpServerEntry, WithheldReason,
};
use jiff::Timestamp;

use super::{ensure_checkin_is_clean, screen_checkin_json};
use crate::error::UplinkError;

fn artifact(name: &str, path: &str) -> ArtifactEntry {
    ArtifactEntry {
        id: format!("art_{name}"),
        name: name.into(),
        kind: ArtifactKind::Skill,
        kind_other: None,
        scope: ArtifactScope::User,
        source_agent: "Claude Code".into(),
        source_agents: Vec::new(),
        path: path.into(),
        content_digest: "0".repeat(64),
        file_count: 1,
        total_bytes: 1,
        usage_count: 0,
        pinned: false,
        risk_signals: Vec::new(),
        device_id: "dev-1".into(),
        device_name: "host".into(),
        user_id: None,
        detected_at: Timestamp::UNIX_EPOCH,
    }
}

fn report(hostname: &str) -> DeviceCheckinRequest {
    DeviceCheckinRequest {
        device_id: Some("dev-1".into()),
        hostname: hostname.into(),
        os: "windows".into(),
        arch: "x86_64".into(),
        install_profile: InstallProfile::User,
        daemon_version: "0.1.0".into(),
        hook_effective: true,
        agents: Vec::new(),
        mcp_servers: vec![McpServerEntry {
            name: "github".into(),
            transport: "stdio".into(),
            command: "npx".into(),
            source_agent: "Claude Code".into(),
            source_agents: Vec::new(),
            config_path: "$HOME/.claude.json".into(),
            pinned: false,
        }],
        artifacts: vec![
            artifact("deploy", r"C:/Users/canary-account/.claude/skills/deploy"),
            artifact("review", "$HOME/.claude/skills/review"),
        ],
        user_id: None,
        user_display: None,
        device_public_key: None,
        last_refusal: None,
        server_tls: None,
        leaving: false,
        inventory_delta: None,
    }
}

#[test]
fn a_bad_field_is_left_out_and_counted_and_the_rest_of_the_report_is_sent() {
    let json = serde_json::to_vec(&report("host")).expect("json");

    let (screened, withheld) = screen_checkin_json(&json).expect("screened");

    let sent: DeviceCheckinRequest = serde_json::from_slice(&screened).expect("request");
    assert_eq!(sent.artifacts.len(), 2);
    assert_eq!(sent.artifacts[0].path, "");
    assert_eq!(sent.artifacts[1].path, "$HOME/.claude/skills/review");
    assert_eq!(sent.mcp_servers, report("host").mcp_servers);
    assert!(!String::from_utf8_lossy(&screened).contains("canary-account"));
    assert_eq!(withheld.len(), 1);
    assert_eq!(withheld[0].reason, WithheldReason::NotALocation);
    assert_eq!(withheld[0].count, 1);
}

#[test]
fn a_report_with_nothing_to_leave_out_is_sent_as_it_is() {
    let mut clean = report("host");
    clean.artifacts[0].path = "$HOME/.claude/skills/deploy".into();
    let json = serde_json::to_vec(&clean).expect("json");

    let (screened, withheld) = screen_checkin_json(&json).expect("screened");

    assert!(withheld.is_empty());
    assert_eq!(
        serde_json::from_slice::<DeviceCheckinRequest>(&screened).expect("request"),
        clean
    );
}

#[test]
fn a_hostname_with_a_path_or_a_secret_refuses_the_check_in() {
    for hostname in [
        r"alice-laptop\ahmad",
        "C:/Users/alice",
        "host\nname",
        "host-ghp_A1b2C3d4A1b2C3d4A1b2C3d4A1b2C3d4A1b2C3d4",
    ] {
        let json = serde_json::to_vec(&report(hostname)).expect("json");
        let err = screen_checkin_json(&json).expect_err(hostname);
        assert!(
            matches!(err, UplinkError::AckUnverified { .. }),
            "{hostname}: {err}"
        );
    }
}

#[test]
fn a_request_that_was_not_screened_is_refused_and_names_the_field() {
    let err = ensure_checkin_is_clean(&report("host")).expect_err("unscreened");

    assert!(
        err.to_string()
            .contains("grdr.common.v1alpha1.ArtifactEntry.path"),
        "{err}"
    );
}

#[test]
fn bytes_that_are_not_a_check_in_are_refused() {
    let err = screen_checkin_json(b"{").expect_err("not json");

    assert!(matches!(err, UplinkError::InvalidEndpoint { .. }));
}
