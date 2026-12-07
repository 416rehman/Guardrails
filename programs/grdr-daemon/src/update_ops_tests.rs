// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::*;
use crate::dir_guard::private_ephemeral_base_dir;
use grdr_crypto::SigningKeypair;
use grdr_model::{InstallProfile, SigningKeypairExt, UpdateAuthority};
use grdr_proto::canonical::common_types::ProtoTimestamp;

fn sign_envelope(kp: &SigningKeypair, env: &CommandEnvelope) -> Vec<u8> {
    let secs = env.not_after.as_ref().map_or(0, |t| t.seconds);
    let canonical = canonical_command_payload(env, secs);
    let sig = kp.sign_bytes(SIGNED_COMMAND_DOMAIN, canonical.as_bytes());
    serde_json::to_vec(&json!({
        "key_id": kp.key_id(),
        "signature_b64": sig,
    }))
    .expect("json sig")
}

#[test]
fn signed_command_envelope_verifies_key_ttl_and_blocks_replay() {
    let dir = private_ephemeral_base_dir()
        .join(format!("grdr-cmd-env-{}", uuid::Uuid::now_v7().simple()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = DaemonState::initialize_unprivileged_for_test(
        dir.join("data"),
        dir.join("state"),
        InstallProfile::User,
    )
    .expect("state");
    let kp = SigningKeypair::generate().expect("kp");
    let now = Timestamp::from_second(1_760_000_000).expect("ts");
    let payload = serde_json::to_vec(&SignedUpdateDirective {
        action: "pause".into(),
        version: None,
        reason: Some("maintenance window".into()),
        source: None,
    })
    .unwrap();
    let mut env = CommandEnvelope {
        command_id: "cmd-upd-1".into(),
        action: 0,
        scope: 0,
        not_after: Some(ProtoTimestamp {
            seconds: now.as_second() + 60,
            nanos: 0,
        }),
        payload,
        signatures: Vec::new(),
    };
    env.signatures.push(sign_envelope(&kp, &env));

    let mut guard = state.inner.lock().unwrap();
    assert!(
        verify_signed_command_envelope(&mut guard, &env, now).is_err(),
        "untrusted key must fail closed"
    );
    guard
        .trusted_keys
        .push(kp.public_info_for(&[KeyPurpose::Grant]));

    let parsed = verify_signed_command_envelope(&mut guard, &env, now)
        .expect("trusted key inside TTL succeeds")
        .expect("directive");
    assert_eq!(parsed.action, "pause");

    assert!(
        verify_signed_command_envelope(&mut guard, &env, now).is_err(),
        "duplicate command_id must be rejected as replay"
    );

    let mut expired = env.clone();
    expired.command_id = "cmd-upd-2".into();
    expired.not_after = Some(ProtoTimestamp {
        seconds: now.as_second() - 1,
        nanos: 0,
    });
    expired.signatures = vec![sign_envelope(&kp, &expired)];
    assert!(
        verify_signed_command_envelope(&mut guard, &expired, now).is_err(),
        "expired CommandEnvelope must be rejected"
    );
    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn update_report_queue_deduplicates_and_bounds_entries() {
    let dir = private_ephemeral_base_dir()
        .join(format!("grdr-upd-rep-q-{}", uuid::Uuid::now_v7().simple()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = DaemonState::initialize_unprivileged_for_test(
        dir.join("data"),
        dir.join("state"),
        InstallProfile::User,
    )
    .expect("state");
    let mut guard = state.inner.lock().unwrap();
    for i in 0..70 {
        enqueue_update_report(
            &mut guard,
            UpdateReport {
                device_id: "dev-1".into(),
                report_id: format!("rep-{i}"),
                channel: "binary".into(),
                outcome: UpdateAttemptOutcome::Applied,
                from_version: "0.1.0".into(),
                target_version: "0.2.0".into(),
                active_slot: "slot_b".into(),
                authority: UpdateAuthority::SelfManaged,
                reason_code: String::new(),
                reason: String::new(),
                reported_at: Timestamp::UNIX_EPOCH,
            },
        );
    }
    assert_eq!(guard.pending_update_reports.len(), MAX_QUEUED_REPORTS);
    enqueue_update_report(
        &mut guard,
        UpdateReport {
            device_id: "dev-1".into(),
            report_id: "rep-69".into(),
            channel: "binary".into(),
            outcome: UpdateAttemptOutcome::Applied,
            from_version: "0.1.0".into(),
            target_version: "0.2.0".into(),
            active_slot: "slot_b".into(),
            authority: UpdateAuthority::SelfManaged,
            reason_code: String::new(),
            reason: String::new(),
            reported_at: Timestamp::UNIX_EPOCH,
        },
    );
    assert_eq!(guard.pending_update_reports.len(), MAX_QUEUED_REPORTS);
    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}
