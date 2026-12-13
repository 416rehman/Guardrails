// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_wire::floor_bin::{
    EngineReach, FloorBinError, FloorMatchKind, FloorRuleRecord, FloorTableDocument,
    encode_signed_floor_table, strictest_floor_match, verify_and_decode_floor_table,
};
use grdr_wire::messages::EngineForwardFrame;
use prost::Message;

fn engine_loss(class: FastActionClass, agents: &[&str]) -> FloorRuleRecord {
    FloorRuleRecord {
        action_class: class,
        verdict: FastVerdict::Deny,
        match_kind: FloorMatchKind::OnEngineLoss,
        rule_id: "system.engine-unavailable.exec".into(),
        pattern: String::new(),
        agents: agents.iter().map(|a| (*a).to_owned()).collect(),
    }
}

fn pattern(
    class: FastActionClass,
    verdict: FastVerdict,
    rule_id: &str,
    pat: &str,
) -> FloorRuleRecord {
    FloorRuleRecord {
        action_class: class,
        verdict,
        match_kind: FloorMatchKind::Contains,
        rule_id: rule_id.into(),
        pattern: pat.into(),
        agents: Vec::new(),
    }
}

#[test]
fn on_engine_loss_row_roundtrips_signed_and_never_matches_a_target() {
    let key = grdr_crypto::SigningKeypair::generate().unwrap();
    let kid = key.key_id().to_string();
    let pubkey = key.public_key_b64();
    let doc = FloorTableDocument {
        epoch: 3,
        expires_at_unix_s: 2_000_000_000,
        signer_key_id: kid.clone(),
        rules: vec![
            engine_loss(FastActionClass::Exec, &[]),
            engine_loss(FastActionClass::FileWrite, &["codex"]),
        ],
    };
    let bytes = encode_signed_floor_table(&doc, &key).unwrap();
    let decoded =
        verify_and_decode_floor_table(&bytes, &[(kid.as_str(), pubkey.as_str())], 1_900_000_000)
            .unwrap();
    assert_eq!(decoded.document, doc);

    let exec = decoded.document.rules.first().unwrap();
    let write = &decoded.document.rules[1];
    assert!(!exec.matches(FastActionClass::Exec, "claude-code", "ls"));
    assert!(exec.applies_on_engine_loss(FastActionClass::Exec, "claude-code"));
    assert!(!exec.applies_on_engine_loss(FastActionClass::FileRead, "claude-code"));
    assert!(write.applies_on_engine_loss(FastActionClass::FileWrite, "Codex"));
    assert!(!write.applies_on_engine_loss(FastActionClass::FileWrite, "claude-code"));
}

#[test]
fn on_engine_loss_row_with_pattern_is_rejected() {
    let key = grdr_crypto::SigningKeypair::generate().unwrap();
    let mut row = engine_loss(FastActionClass::Exec, &[]);
    row.pattern = "rm".into();
    let doc = FloorTableDocument {
        epoch: 1,
        expires_at_unix_s: 2_000_000_000,
        signer_key_id: key.key_id().to_string(),
        rules: vec![row],
    };
    let err = encode_signed_floor_table(&doc, &key).err();
    assert!(
        matches!(err, Some(FloorBinError::MalformedField { .. })),
        "{err:?}"
    );
}

#[test]
fn strictest_match_applies_engine_rows_only_without_an_engine_verdict() {
    let rules = [
        pattern(
            FastActionClass::Exec,
            FastVerdict::StepUp,
            "ask.curl",
            "curl",
        ),
        engine_loss(FastActionClass::Exec, &[]),
        pattern(
            FastActionClass::Exec,
            FastVerdict::Deny,
            "deny.rm",
            "rm -rf",
        ),
    ];
    let pick = |targets: &[&str], engine| {
        strictest_floor_match(
            &rules,
            FastActionClass::Exec,
            "claude-code",
            targets,
            engine,
        )
        .map(|rule| rule.rule_id.as_str())
    };
    assert_eq!(pick(&["ls -la"], EngineReach::Answered), None);
    assert_eq!(
        pick(&["ls -la"], EngineReach::Unavailable),
        Some("system.engine-unavailable.exec")
    );
    assert_eq!(pick(&["curl x"], EngineReach::Answered), Some("ask.curl"));
    assert_eq!(
        pick(&["ls", "rm -rf /tmp/x"], EngineReach::Answered),
        Some("deny.rm")
    );
    assert_eq!(
        pick(&["rm -rf /tmp/x"], EngineReach::Unavailable),
        Some("system.engine-unavailable.exec"),
        "the first of equally strict rows wins"
    );
    assert_eq!(
        strictest_floor_match(
            &rules,
            FastActionClass::FileRead,
            "claude-code",
            &["/etc/hosts"],
            EngineReach::Unavailable
        ),
        None
    );
}

#[test]
fn engine_forward_frame_carries_the_working_directory() {
    let fwd = EngineForwardFrame {
        request_id: "fwd-1".into(),
        target: "src/main.rs".into(),
        cwd: "/work/repo".into(),
        provenance: grdr_wire::messages::WireProvenanceSource::Claimed as i32,
        ..EngineForwardFrame::default()
    };
    let decoded = EngineForwardFrame::decode(fwd.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded, fwd);
    assert_eq!(decoded.cwd, "/work/repo");
    assert_eq!(
        decoded.provenance,
        grdr_wire::messages::WireProvenanceSource::Claimed as i32
    );
}
