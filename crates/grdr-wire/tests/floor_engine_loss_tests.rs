// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_wire::floor_bin::{
    FloorBinError, FloorMatchKind, FloorRuleRecord, FloorTableDocument, encode_signed_floor_table,
    verify_and_decode_floor_table,
};
use grdr_wire::messages::EngineForwardFrame;
use prost::Message;

fn engine_loss(class: FastActionClass, verdict: FastVerdict, agents: &[&str]) -> FloorRuleRecord {
    FloorRuleRecord {
        action_class: class,
        verdict,
        match_kind: FloorMatchKind::OnEngineLoss,
        rule_id: "essentials.hook-bypass".into(),
        pattern: String::new(),
        agents: agents.iter().map(|a| (*a).to_owned()).collect(),
    }
}

#[test]
fn on_engine_loss_directive_roundtrips_signed_and_never_matches_live_floor() {
    let key = grdr_crypto::SigningKeypair::generate().unwrap();
    let kid = key.key_id().to_string();
    let pubkey = key.public_key_b64();
    let doc = FloorTableDocument {
        epoch: 3,
        expires_at_unix_s: 2_000_000_000,
        signer_key_id: kid.clone(),
        rules: vec![
            engine_loss(FastActionClass::Exec, FastVerdict::Deny, &[]),
            engine_loss(FastActionClass::FileWrite, FastVerdict::StepUp, &["codex"]),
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
fn on_engine_loss_directive_with_pattern_is_rejected() {
    let key = grdr_crypto::SigningKeypair::generate().unwrap();
    let mut directive = engine_loss(FastActionClass::Exec, FastVerdict::Deny, &[]);
    directive.pattern = "rm".into();
    let doc = FloorTableDocument {
        epoch: 1,
        expires_at_unix_s: 2_000_000_000,
        signer_key_id: key.key_id().to_string(),
        rules: vec![directive],
    };
    let err = encode_signed_floor_table(&doc, &key).err();
    assert!(
        matches!(err, Some(FloorBinError::MalformedField { .. })),
        "{err:?}"
    );
}

#[test]
fn engine_forward_frame_carries_cwd_payload_sample_and_digest() {
    let fwd = EngineForwardFrame {
        request_id: "fwd-1".into(),
        target: "src/main.rs".into(),
        cwd: "/work/repo".into(),
        raw_payload: br#"{"tool_name":"Write"}"#.to_vec(),
        sha256: "ab".repeat(32),
        ..EngineForwardFrame::default()
    };
    let decoded = EngineForwardFrame::decode(fwd.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded, fwd);
    assert_eq!(decoded.cwd, "/work/repo");
    assert_eq!(decoded.raw_payload, br#"{"tool_name":"Write"}"#.to_vec());
    assert_eq!(decoded.sha256, "ab".repeat(32));
}
