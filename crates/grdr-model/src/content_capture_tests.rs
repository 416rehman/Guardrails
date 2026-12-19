// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_proto::common as pb;
use grdr_schema::capture::CaptureLevel;
use serde_json::json;

use super::*;
use crate::receipt_target_fingerprint;
use crate::secret_markers::default_secret_markers;

const COMMAND: &str = "git push origin main";
const SUMMARY: &str = "Pushed the release branch";

fn token() -> String {
    format!("ghp_{}", "A1b2C3d4".repeat(5))
}

fn attempt(target: &str, summary: &str) -> pb::ActionAttempt {
    pb::ActionAttempt {
        id: "att-1".into(),
        session_id: "sess-1".into(),
        device_id: "dev-1".into(),
        agent_name: "claude-code".into(),
        target: target.into(),
        summary: summary.into(),
        secondary_actions: vec![pb::SecondaryAction {
            command: "curl https://registry.invalid".into(),
            target: "registry.invalid".into(),
            ..pb::SecondaryAction::default()
        }],
        ..pb::ActionAttempt::default()
    }
}

fn receipt(target: &str) -> pb::DecisionReceipt {
    pb::DecisionReceipt {
        receipt_id: "rcpt-1".into(),
        attempt_id: "att-1".into(),
        target: target.into(),
        ..pb::DecisionReceipt::default()
    }
}

fn captured(
    attempt: &pb::ActionAttempt,
    level: CaptureLevel,
    site: CaptureSite,
) -> (pb::ActionAttempt, ContentCapture) {
    capture_wire_attempt(attempt, level, site).expect("a registered attempt is captured")
}

#[test]
fn metadata_on_the_server_withholds_every_content_field_and_keeps_the_rest() {
    let (record, capture) = captured(
        &attempt(COMMAND, SUMMARY),
        CaptureLevel::Metadata,
        CaptureSite::Server,
    );
    assert!(record.target.is_empty());
    assert!(record.summary.is_empty());
    assert!(
        record
            .secondary_actions
            .iter()
            .all(|s| s.command.is_empty() && s.target.is_empty())
    );
    assert!(capture.content.is_empty());
    assert_eq!(record.id, "att-1");
    assert_eq!(record.session_id, "sess-1");
    assert_eq!(record.agent_name, "claude-code");
}

#[test]
fn metadata_on_the_device_withholds_content_before_upload() {
    let (record, capture) = captured(
        &attempt(COMMAND, SUMMARY),
        CaptureLevel::Metadata,
        CaptureSite::Device,
    );
    assert!(record.target.is_empty() && record.summary.is_empty());
    assert!(capture.content.is_empty());
}

#[test]
fn redacted_arguments_keep_clean_arguments_for_sealing_and_withhold_bodies() {
    let (record, capture) = captured(
        &attempt(COMMAND, SUMMARY),
        CaptureLevel::RedactedArguments,
        CaptureSite::Server,
    );
    assert!(record.target.is_empty(), "sealed content leaves the record");
    assert!(
        record.summary.is_empty(),
        "bodies stay withheld at this level"
    );
    assert_eq!(
        capture.content.get("/target").map(String::as_str),
        Some(COMMAND)
    );
    assert_eq!(
        capture
            .content
            .get("/secondaryActions/0/command")
            .map(String::as_str),
        Some("curl https://registry.invalid")
    );
    assert!(!capture.content.contains_key("/summary"));
    assert_eq!(capture.unredacted, 0);
}

#[test]
fn the_server_withholds_an_argument_that_still_holds_a_secret() {
    let leaked = format!("git clone https://x:{}@host.invalid/repo.git", token());
    let (record, capture) = captured(
        &attempt(&leaked, ""),
        CaptureLevel::RedactedArguments,
        CaptureSite::Server,
    );
    assert!(record.target.is_empty());
    assert!(!capture.content.contains_key("/target"));
    assert_eq!(capture.unredacted, 1);
    assert!(!format!("{record:?}{:?}", capture.content).contains(&token()));
}

#[test]
fn the_device_replaces_a_secret_with_the_redaction_marker() {
    let leaked = format!("deploy --token {}", token());
    let (record, capture) = captured(
        &attempt(&leaked, ""),
        CaptureLevel::RedactedArguments,
        CaptureSite::Device,
    );
    let marker = &default_secret_markers().expect("markers").replacement;
    assert!(!record.target.contains(&token()));
    assert!(record.target.contains(marker.as_str()));
    assert!(capture.content.is_empty());
}

#[test]
fn redacted_content_allows_bodies_and_full_content_still_never_stores_a_secret() {
    let (_, redacted) = captured(
        &attempt(COMMAND, SUMMARY),
        CaptureLevel::RedactedContent,
        CaptureSite::Server,
    );
    assert_eq!(
        redacted.content.get("/summary").map(String::as_str),
        Some(SUMMARY)
    );

    let (record, full) = captured(
        &attempt(COMMAND, SUMMARY),
        CaptureLevel::FullContent,
        CaptureSite::Server,
    );
    assert!(record.target.is_empty());
    assert_eq!(
        full.content.get("/target").map(String::as_str),
        Some(COMMAND)
    );
    assert_eq!(
        full.content.get("/summary").map(String::as_str),
        Some(SUMMARY)
    );

    let leaked = format!("export TOKEN={}", token());
    let (_, with_secret) = captured(
        &attempt(&leaked, SUMMARY),
        CaptureLevel::FullContent,
        CaptureSite::Server,
    );
    assert!(!with_secret.content.contains_key("/target"));
    assert_eq!(with_secret.unredacted, 1);
}

#[test]
fn a_target_fingerprint_is_not_content_and_passes_at_every_level() {
    let fingerprint = receipt_target_fingerprint(COMMAND);
    for level in CaptureLevel::ALL {
        let (record, capture) = captured(&attempt(&fingerprint, ""), level, CaptureSite::Server);
        assert_eq!(record.target, fingerprint, "{level:?}");
        assert!(!capture.content.contains_key("/target"));
    }
}

#[test]
fn a_signed_receipt_must_carry_a_fingerprint() {
    require_fingerprinted_wire_receipt(&receipt(&receipt_target_fingerprint(COMMAND)))
        .expect("a fingerprint is accepted");
    require_fingerprinted_wire_receipt(&receipt("")).expect("an empty target is accepted");
    let err = require_fingerprinted_wire_receipt(&receipt(COMMAND)).expect_err("raw target");
    assert_eq!(err.code, CODE_CONTENT_CAPTURE);
    assert!(!err.message.contains(COMMAND));
}

#[test]
fn a_field_missing_from_the_registry_is_refused() {
    let index = registry_index().expect("registry");
    let mut value = json!({ "id": "att-1", "notInTheRegistry": "x" });
    let err = walk_content(
        index,
        ATTEMPT_MESSAGE,
        &mut value,
        "",
        &mut |_, _, _| Ok(()),
    )
    .expect_err("an unregistered field fails closed");
    assert_eq!(err.code, CODE_CONTENT_CAPTURE);
}

#[test]
fn model_attempts_round_trip_through_the_wire_form() {
    let model = ActionAttempt {
        id: "att-9".into(),
        session_id: "sess-9".into(),
        device_id: "dev-9".into(),
        agent_name: "codex".into(),
        target: COMMAND.into(),
        summary: SUMMARY.into(),
        ..ActionAttempt::default()
    };
    let (record, capture) = capture_attempt(&model, CaptureLevel::Metadata, CaptureSite::Server)
        .expect("model attempt");
    assert!(record.target.is_empty() && record.summary.is_empty());
    assert_eq!(record.id, "att-9");
    assert!(capture.content.is_empty());
}
