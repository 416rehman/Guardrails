// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{DecisionReceipt, InstallProfile};
use grdr_store_local::daemon_codecs::decode_receipt_list_json;
use grdr_store_local::spool_io::SpoolLane;
use grdr_wire::messages::{
    DecideRequestFrame, EngineAuthoredRecord, LocalCommandKind, LocalRequestFrame, WireActionClass,
    WireControlPoint, WireVerdict,
};

use crate::decision_outcome::EngineOutcome;
use crate::local_dispatch::dispatch_local_command;
use crate::receipt_audit::{now_wall_checked, persist_snapshot, record_decision_audit};
use crate::state::{CallerPrincipal, DaemonState};
use crate::types::{Containment, DecisionOrigin};

fn principal(uid: u32, containment: Containment) -> CallerPrincipal {
    CallerPrincipal {
        uid: Some(uid),
        windows_sid: Some(format!("S-1-5-21-7-8-9-{uid}")),
        containment,
        process_key: None,
        logon_session: None,
        peer_hold: None,
    }
}

fn request(id: &str, command_line: &str) -> DecideRequestFrame {
    DecideRequestFrame {
        request_id: id.to_owned(),
        session_id: "sess-owned".to_owned(),
        agent: "claude-code".to_owned(),
        control_point: WireControlPoint::Hook as i32,
        action_class: WireActionClass::Exec as i32,
        target: "bash".to_owned(),
        command_line: command_line.to_owned(),
        ..DecideRequestFrame::default()
    }
}

fn outcome(authored_records: Vec<EngineAuthoredRecord>) -> EngineOutcome {
    EngineOutcome {
        verdict: WireVerdict::Allow,
        rule_id: String::new(),
        reason: "allowed".to_owned(),
        labels: Vec::new(),
        floor_fallback: false,
        degraded_reason: String::new(),
        consumed_grant_ids: Vec::new(),
        authored_records,
        approval: None,
        approval_denied: false,
    }
}

fn list_receipts(state: &DaemonState, caller: &CallerPrincipal) -> Vec<DecisionReceipt> {
    let reply = dispatch_local_command(
        &LocalRequestFrame {
            request_id: "list".to_owned(),
            kind: LocalCommandKind::ListReceipts as i32,
            ..LocalRequestFrame::default()
        },
        state,
        false,
        caller,
    );
    assert!(reply.ok, "{}", reply.message);
    decode_receipt_list_json(&reply.payload).expect("receipt list")
}

fn scratch_dirs(label: &str) -> std::path::PathBuf {
    let base = crate::dir_guard::private_ephemeral_base_dir()
        .join(format!(".grdr-{label}-{}", uuid::Uuid::now_v7().simple()));
    let _ = std::fs::remove_dir_all(&base);
    base
}

#[test]
fn receipts_stay_with_their_owner_across_restart_and_unprivileged_callers_see_only_theirs() {
    let base = scratch_dirs("receipt-owner");
    let open = || {
        DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .expect("daemon state")
    };
    let alice = principal(1000, Containment::Standard);
    let bob = principal(1001, Containment::Standard);
    let state = open();
    {
        let mut guard = state.inner.lock().expect("lock");
        let now = now_wall_checked().expect("clock");
        record_decision_audit(
            &mut guard,
            "att-alice",
            &request("req-alice", "ls"),
            outcome(Vec::new()),
            now,
            alice.clone(),
            DecisionOrigin::Interactive,
        )
        .expect("alice receipt");
        record_decision_audit(
            &mut guard,
            "att-bob",
            &request("req-bob", "pwd"),
            outcome(Vec::new()),
            now,
            bob.clone(),
            DecisionOrigin::Interactive,
        )
        .expect("bob receipt");
        persist_snapshot(&mut guard).expect("persist");
    }
    drop(state);

    let state = open();
    let alice_receipts = list_receipts(&state, &principal(1000, Containment::Standard));
    let bob_receipts = list_receipts(&state, &bob);
    assert_eq!(alice_receipts.len(), 1);
    assert_eq!(alice_receipts[0].attempt_id, "att-alice");
    assert_eq!(bob_receipts.len(), 1);
    assert_eq!(bob_receipts[0].attempt_id, "att-bob");
    let anonymous = CallerPrincipal {
        uid: None,
        windows_sid: None,
        containment: Containment::Standard,
        process_key: None,
        logon_session: None,
        peer_hold: None,
    };
    assert!(list_receipts(&state, &anonymous).is_empty());
    drop(state);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn spine_records_are_redacted_before_they_reach_the_spool() {
    let base = scratch_dirs("spine-redaction");
    let state = DaemonState::initialize_unprivileged_for_test(
        base.join("data"),
        base.join("state"),
        InstallProfile::User,
    )
    .expect("daemon state");
    let command = "deploy --token=hunter2secret bearer_token=abc123def /home/alice/project                    sk-proj-AbCdEfGhIjKlMnOpQrSt";
    let payload = serde_json::to_vec(&serde_json::json!({
        "id": "att-spine",
        "session_id": "task-42",
        "device_id": "dev-risk-01",
        "device_name": "risk-01",
        "agent_name": "desk-agent",
        "action_class": "exec",
        "command_line": command,
        "args": ["--password=letmein", "safe-arg"],
        "secondary_actions": [{"command": "curl -H token=s3cr3tvalue", "target": "risk-01"}],
    }))
    .expect("json");
    {
        let mut guard = state.inner.lock().expect("lock");
        let now = now_wall_checked().expect("clock");
        record_decision_audit(
            &mut guard,
            "att-spine",
            &request("req-spine", command),
            outcome(vec![EngineAuthoredRecord {
                lane: "spine".to_owned(),
                record_type: "action_attempt".to_owned(),
                session_id: "sess-owned".to_owned(),
                payload,
            }]),
            now,
            principal(1000, Containment::Standard),
            DecisionOrigin::Interactive,
        )
        .expect("audit");
        let spine = guard
            .spool
            .read_lane_records(SpoolLane::Spine)
            .expect("spine lane");
        let stored =
            String::from_utf8(spine.last().expect("spine record").payload.clone()).expect("utf8");
        for (case, secret) in [
            "hunter2secret",
            "abc123def",
            "letmein",
            "/home/alice",
            "sk-proj-",
            "s3cr3tvalue",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !stored.contains(secret),
                "secret case {case} leaked into the Spine record"
            );
        }
        assert!(stored.contains("<redacted-secret>"), "{stored}");
        assert!(stored.contains("safe-arg"), "{stored}");
        let record: serde_json::Value = serde_json::from_str(&stored).expect("spine json");
        for (field, kept) in [
            ("session_id", "task-42"),
            ("device_id", "dev-risk-01"),
            ("device_name", "risk-01"),
            ("agent_name", "desk-agent"),
        ] {
            assert_eq!(record[field], kept, "{field} rewritten: {stored}");
        }
    }
    drop(state);
    let _ = std::fs::remove_dir_all(&base);
}
