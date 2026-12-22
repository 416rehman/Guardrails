// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use buffa::Message as _;
use grdr_model::KeyPurpose;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::proto_conv::{
    capped_collect, proto_to_artifact, proto_to_attempt, proto_to_device, proto_to_key,
    proto_to_mcp, proto_to_pack, proto_to_rule_match,
};
use grdr_proto::common as pb;
use grdr_schema::limits::{ModelRepeatedItemLimits, load_embedded_limits};

fn caps() -> Result<ModelRepeatedItemLimits, String> {
    load_embedded_limits()
        .map(|cfg| cfg.model.max_repeated_items)
        .map_err(|e| format!("embedded limits must parse: {e}"))
}

fn to_len(limit: u64) -> Result<usize, String> {
    usize::try_from(limit).map_err(|e| format!("limit {limit} must fit in usize: {e}"))
}

fn check_len(actual: usize, expected: usize, field: &str) -> Result<(), String> {
    if actual != expected {
        return Err(format!(
            "expected {expected} items for {field}, got {actual}"
        ));
    }
    Ok(())
}

fn check_over_limit<T: std::fmt::Debug>(res: Result<T, String>, field: &str) -> Result<(), String> {
    match res {
        Ok(val) => Err(format!(
            "expected over-limit error for {field}, got {val:?}"
        )),
        Err(err) => {
            if !err.contains(CODE_INVALID_INPUT) {
                return Err(format!(
                    "expected {CODE_INVALID_INPUT} in error for {field}, got: {err}"
                ));
            }
            if !err.contains(field) {
                return Err(format!(
                    "expected field name `{field}` in error, got: {err}"
                ));
            }
            Ok(())
        }
    }
}

fn run_capped_collect_checks_len_first() -> Result<(), String> {
    let cap = caps()?.key_purposes;
    let over = to_len(cap)?.saturating_add(1);
    let mut visited = 0usize;
    let res = capped_collect(vec![0u8; over], cap, "sample.items", |v| {
        visited = visited.saturating_add(1);
        Ok::<u8, String>(v)
    });
    check_over_limit(res, "sample.items")?;
    check_len(visited, 0, "visited")
}

fn run_device_caps() -> Result<(), String> {
    let limits = caps()?;

    let agents_cap = to_len(limits.device_agents)?;
    let ok_agents = pb::Device {
        agents: vec![pb::DiscoveredAgent::default(); agents_cap],
        ..Default::default()
    };
    check_len(
        proto_to_device(ok_agents)?.agents.len(),
        agents_cap,
        "device.agents",
    )?;
    check_over_limit(
        proto_to_device(pb::Device {
            agents: vec![pb::DiscoveredAgent::default(); agents_cap.saturating_add(1)],
            ..Default::default()
        }),
        "device.agents",
    )?;

    let mcp_cap = to_len(limits.device_mcp_servers)?;
    let ok_mcp = pb::Device {
        mcp_servers: vec![pb::McpServerEntry::default(); mcp_cap],
        ..Default::default()
    };
    check_len(
        proto_to_device(ok_mcp)?.mcp_servers.len(),
        mcp_cap,
        "device.mcp_servers",
    )?;
    check_over_limit(
        proto_to_device(pb::Device {
            mcp_servers: vec![pb::McpServerEntry::default(); mcp_cap.saturating_add(1)],
            ..Default::default()
        }),
        "device.mcp_servers",
    )?;

    let art_cap = to_len(limits.device_artifacts)?;
    let ok_art = pb::Device {
        artifacts: vec![pb::ArtifactEntry::default(); art_cap],
        ..Default::default()
    };
    check_len(
        proto_to_device(ok_art)?.artifacts.len(),
        art_cap,
        "device.artifacts",
    )?;
    check_over_limit(
        proto_to_device(pb::Device {
            artifacts: vec![pb::ArtifactEntry::default(); art_cap.saturating_add(1)],
            ..Default::default()
        }),
        "device.artifacts",
    )?;

    let nested_key_over = pb::Device {
        public_key: pb::TrustedKeyInfo {
            purposes: vec!["policy-bundle".into(); to_len(limits.key_purposes)?.saturating_add(1)],
            ..Default::default()
        }
        .into(),
        ..Default::default()
    };
    check_over_limit(proto_to_device(nested_key_over), "key.purposes")
}

fn run_pack_caps() -> Result<(), String> {
    let cap = to_len(caps()?.pack_rules)?;
    let ok_pack = pb::PolicyPack {
        rules: vec![pb::PolicyRule::default(); cap],
        ..Default::default()
    };
    check_len(proto_to_pack(ok_pack)?.rules.len(), cap, "pack.rules")?;

    check_over_limit(
        proto_to_pack(pb::PolicyPack {
            rules: vec![pb::PolicyRule::default(); cap.saturating_add(1)],
            ..Default::default()
        }),
        "pack.rules",
    )?;

    let reads_cap = to_len(caps()?.pack_declared_reads)?;
    let distinct_reads: Vec<String> = (0..reads_cap).map(|i| format!("r{i}")).collect();
    let ok_reads = pb::PolicyPack {
        declared_reads: distinct_reads,
        ..Default::default()
    };
    let encoded = ok_reads.encode_to_vec();
    let decoded = pb::PolicyPack::decode_from_slice(&encoded)
        .map_err(|e| format!("PolicyPack buffa decode failed: {e}"))?;
    check_len(
        proto_to_pack(decoded)?.declared_reads.len(),
        reads_cap,
        "pack.declared_reads",
    )?;
    check_over_limit(
        proto_to_pack(pb::PolicyPack {
            declared_reads: vec!["resource.classes".into(); reads_cap.saturating_add(1)],
            ..Default::default()
        }),
        "pack.declared_reads",
    )
}

fn run_rule_match_caps() -> Result<(), String> {
    let cap = to_len(caps()?.rule_match_items)?;
    let over = cap.saturating_add(1);

    let ok_classes = pb::RuleMatch {
        action_classes: vec![pb::ActionClass::Exec.into(); cap],
        ..Default::default()
    };
    check_len(
        proto_to_rule_match(ok_classes)?.action_classes.len(),
        cap,
        "rule_match.action_classes",
    )?;
    check_over_limit(
        proto_to_rule_match(pb::RuleMatch {
            action_classes: vec![pb::ActionClass::Exec.into(); over],
            ..Default::default()
        }),
        "rule_match.action_classes",
    )?;

    check_over_limit(
        proto_to_rule_match(pb::RuleMatch {
            target_prefixes: vec!["/tmp".into(); over],
            ..Default::default()
        }),
        "rule_match.target_prefixes",
    )?;
    check_over_limit(
        proto_to_rule_match(pb::RuleMatch {
            target_contains: vec!["secret".into(); over],
            ..Default::default()
        }),
        "rule_match.target_contains",
    )?;
    check_over_limit(
        proto_to_rule_match(pb::RuleMatch {
            agents: vec!["claude".into(); over],
            ..Default::default()
        }),
        "rule_match.agents",
    )
}

fn run_attempt_caps() -> Result<(), String> {
    let cap = to_len(caps()?.attempt_secondary_actions)?;
    let ok_attempt = pb::ActionAttempt {
        secondary_actions: vec![pb::SecondaryAction::default(); cap],
        ..Default::default()
    };
    check_len(
        proto_to_attempt(ok_attempt)?.secondary_actions.len(),
        cap,
        "attempt.secondary_actions",
    )?;
    check_over_limit(
        proto_to_attempt(pb::ActionAttempt {
            secondary_actions: vec![pb::SecondaryAction::default(); cap.saturating_add(1)],
            ..Default::default()
        }),
        "attempt.secondary_actions",
    )
}

fn run_source_agent_caps() -> Result<(), String> {
    let cap = to_len(caps()?.device_agents)?;
    let agents = |n: usize| vec!["Claude Code".to_owned(); n];

    check_len(
        proto_to_artifact(pb::ArtifactEntry {
            source_agents: agents(cap),
            ..Default::default()
        })?
        .source_agents
        .len(),
        cap,
        "artifact.source_agents",
    )?;
    check_over_limit(
        proto_to_artifact(pb::ArtifactEntry {
            source_agents: agents(cap.saturating_add(1)),
            ..Default::default()
        }),
        "artifact.source_agents",
    )?;
    check_len(
        proto_to_mcp(pb::McpServerEntry {
            source_agents: agents(cap),
            ..Default::default()
        })?
        .source_agents
        .len(),
        cap,
        "mcp_server.source_agents",
    )?;
    check_over_limit(
        proto_to_mcp(pb::McpServerEntry {
            source_agents: agents(cap.saturating_add(1)),
            ..Default::default()
        }),
        "mcp_server.source_agents",
    )
}

fn run_artifact_and_key_caps() -> Result<(), String> {
    let limits = caps()?;

    let flag_cap = to_len(limits.artifact_risk_signals)?;
    let make_signals = |count: usize| -> Vec<pb::ArtifactRiskSignal> {
        (0..count)
            .map(|i| pb::ArtifactRiskSignal {
                rule_id: format!("rule-{i}"),
                severity: pb::FindingSeverity::FINDING_SEVERITY_LOW.into(),
                message: "Risk signal.".into(),
                ..Default::default()
            })
            .collect()
    };
    let ok_art = pb::ArtifactEntry {
        risk_signals: make_signals(flag_cap),
        ..Default::default()
    };
    check_len(
        proto_to_artifact(ok_art)?.risk_signals.len(),
        flag_cap,
        "artifact.risk_signals",
    )?;
    check_over_limit(
        proto_to_artifact(pb::ArtifactEntry {
            risk_signals: make_signals(flag_cap.saturating_add(1)),
            ..Default::default()
        }),
        "artifact.risk_signals",
    )?;

    let key_cap = to_len(limits.key_purposes)?;
    let ok_key = pb::TrustedKeyInfo {
        purposes: vec!["policy-bundle".into(); key_cap],
        ..Default::default()
    };
    if !proto_to_key(ok_key)?
        .purposes
        .contains(&KeyPurpose::PolicyBundle)
    {
        return Err("expected KeyPurpose::PolicyBundle in valid TrustedKeyInfo".into());
    }
    check_over_limit(
        proto_to_key(pb::TrustedKeyInfo {
            purposes: vec!["policy-bundle".into(); key_cap.saturating_add(1)],
            ..Default::default()
        }),
        "key.purposes",
    )
}

#[test]
fn capped_collect_checks_len_before_calling_converter() {
    let res = run_capped_collect_checks_len_first();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn proto_to_device_caps_all_repeated_fields() {
    let res = run_device_caps();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn proto_to_pack_caps_rules() {
    let res = run_pack_caps();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn proto_to_rule_match_caps_each_list() {
    let res = run_rule_match_caps();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn proto_to_attempt_caps_secondary_actions() {
    let res = run_attempt_caps();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn proto_to_artifact_and_key_cap_their_repeated_fields() {
    let res = run_artifact_and_key_caps();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn proto_to_artifact_and_mcp_cap_their_source_agent_lists() {
    let res = run_source_agent_caps();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn proto_to_attempt_and_receipt_reject_bad_event_ids() {
    use grdr_model::proto_conv::proto_to_receipt;

    let max = grdr_schema::limits::load_embedded_limits()
        .unwrap()
        .server
        .detect
        .max_id_bytes;
    let oversized = "a".repeat(max.saturating_add(1));
    for bad in [oversized.as_str(), "bad id", "bad\nid", "bad\u{202E}id"] {
        assert!(
            proto_to_attempt(pb::ActionAttempt {
                id: bad.to_owned(),
                ..Default::default()
            })
            .is_err(),
            "attempt id `{bad}` must be rejected"
        );
        assert!(
            proto_to_receipt(pb::DecisionReceipt {
                attempt_id: bad.to_owned(),
                ..Default::default()
            })
            .is_err(),
            "receipt attempt_id `{bad}` must be rejected"
        );
    }
    assert!(
        proto_to_attempt(pb::ActionAttempt {
            id: "att_01-ok.v2:9".to_owned(),
            ..Default::default()
        })
        .is_ok()
    );
}
