// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use super::*;
use crate::dir_guard::private_ephemeral_base_dir;
use crate::enrolment_record::{
    UplinkOverrides,
    fixtures::{KEY_B64, PIN, SERVER, enrolled, record_json, standalone},
};
use crate::types::FleetEnrollment;
use crate::uplink_launch::UplinkLauncher;
use grdr_crypto::SigningKeypair;
use grdr_model::enrolment::{ENROLMENT_RECORD_FILE, FleetTrust};
use grdr_model::{InstallProfile, KeyPurpose, SigningKeypairExt, UpdateAuthority};
use grdr_proto::canonical::common_types::ProtoTimestamp;
use grdr_proto::common::{KillAction, KillScope};
use grdr_store_local::fs_hardening::atomic_write_private_in_verified_dir;
use grdr_wire::peer_auth::Profile;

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

fn make_directive(
    action: &str,
    target_device_id: Option<&str>,
    target_deployment_id: Option<&str>,
    target_org_id: Option<&str>,
) -> SignedUpdateDirective {
    SignedUpdateDirective {
        action: action.into(),
        version: None,
        reason: Some("maintenance window".into()),
        source: None,
        target_device_id: target_device_id.map(str::to_owned),
        target_deployment_id: target_deployment_id.map(str::to_owned),
        target_org_id: target_org_id.map(str::to_owned),
    }
}

fn make_signed_envelope(
    kp: &SigningKeypair,
    command_id: &str,
    action: i32,
    scope: i32,
    not_after_s: i64,
    payload: Vec<u8>,
) -> CommandEnvelope {
    let mut env = CommandEnvelope {
        command_id: command_id.into(),
        action,
        scope,
        not_after: Some(ProtoTimestamp {
            seconds: not_after_s,
            nanos: 0,
        }),
        payload,
        signatures: Vec::new(),
    };
    env.signatures.push(sign_envelope(kp, &env));
    env
}

fn set_enrolled(guard: &mut DaemonData, deployment_id: Option<&str>, org_id: Option<&str>) {
    guard.fleet = FleetEnrollment::Enrolled;
    guard.enrolled_deployment_id = deployment_id.map(str::to_owned);
    guard.enrolled_org_id = org_id.map(str::to_owned);
}

#[test]
fn signed_command_envelope_verifies_key_ttl_and_blocks_replay() {
    let dir = private_ephemeral_base_dir()
        .join(format!("grdr-cmd-env-{}", uuid::Uuid::now_v7().simple()));
    let _ = std::fs::remove_dir_all(&dir);
    let data_dir = dir.join("data");
    let state_dir = dir.join("state");
    let state = DaemonState::initialize_unprivileged_for_test(
        data_dir.clone(),
        state_dir.clone(),
        InstallProfile::User,
    )
    .expect("state");
    let kp = SigningKeypair::generate().expect("kp");
    let now = Timestamp::from_second(1_760_000_000).expect("ts");
    let device_id = state.device_id();
    let payload = serde_json::to_vec(&make_directive(
        "pause",
        Some(&device_id),
        Some("dep-1"),
        None,
    ))
    .expect("payload");
    let env = make_signed_envelope(
        &kp,
        "cmd-upd-1",
        KillAction::Unspecified.to_i32(),
        KillScope::Device.to_i32(),
        now.as_second() + 60,
        payload,
    );

    {
        let mut guard = state.inner.lock().expect("lock");
        set_enrolled(&mut guard, Some("dep-1"), Some("org-1"));
        assert!(
            verify_signed_command_envelope(&mut guard, &env, now).is_err(),
            "untrusted key must fail closed"
        );

        for wrong_purpose in [KeyPurpose::Grant, KeyPurpose::PolicyBundle] {
            guard.trusted_keys = vec![kp.public_info_for(&[wrong_purpose])];
            assert!(
                verify_signed_command_envelope(&mut guard, &env, now).is_err(),
                "{} key must not verify update command envelopes",
                wrong_purpose.name()
            );
        }

        guard.trusted_keys = vec![kp.public_info_for(&[KeyPurpose::UpdateCommand])];
        let parsed = verify_signed_command_envelope(&mut guard, &env, now)
            .expect("UpdateCommand key inside TTL succeeds");
        assert_eq!(parsed.action, "pause");

        assert!(
            verify_signed_command_envelope(&mut guard, &env, now).is_err(),
            "duplicate command_id must be rejected as replay"
        );

        let expired = make_signed_envelope(
            &kp,
            "cmd-upd-2",
            KillAction::Unspecified.to_i32(),
            KillScope::Device.to_i32(),
            now.as_second() - 1,
            env.payload.clone(),
        );
        assert!(
            verify_signed_command_envelope(&mut guard, &expired, now).is_err(),
            "expired CommandEnvelope must be rejected"
        );
        assert!(
            !guard.executed_command_ids.contains_key("cmd-upd-2"),
            "expired command_id must not be persisted"
        );
    }
    drop(state);

    let ledger_path = state_dir.join(EXECUTED_COMMANDS_FILE);
    assert!(
        ledger_path.is_file(),
        "executed command ledger must be persisted"
    );

    let restarted =
        DaemonState::initialize_unprivileged_for_test(data_dir, state_dir, InstallProfile::User)
            .expect("restart state");
    {
        let mut guard = restarted.inner.lock().expect("lock");
        set_enrolled(&mut guard, Some("dep-1"), Some("org-1"));
        guard.trusted_keys = vec![kp.public_info_for(&[KeyPurpose::UpdateCommand])];
        assert_eq!(
            guard.executed_command_ids.get("cmd-upd-1"),
            Some(&(now.as_second() + 60)),
            "persisted replay ledger must reload on restart"
        );
        assert!(
            verify_signed_command_envelope(&mut guard, &env, now).is_err(),
            "replay across daemon restart must be rejected"
        );
    }
    drop(restarted);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executed_command_ledger_prunes_expired_and_fails_closed_at_unexpired_capacity() {
    let dir = private_ephemeral_base_dir()
        .join(format!("grdr-cmd-cap-{}", uuid::Uuid::now_v7().simple()));
    let _ = std::fs::remove_dir_all(&dir);
    let data_dir = dir.join("data");
    let state_dir = dir.join("state");
    let state = DaemonState::initialize_unprivileged_for_test(
        data_dir.clone(),
        state_dir.clone(),
        InstallProfile::User,
    )
    .expect("state");
    let kp = SigningKeypair::generate().expect("kp");
    let now = Timestamp::from_second(1_760_000_000).expect("ts");
    let device_id = state.device_id();
    let payload = serde_json::to_vec(&make_directive(
        "check",
        Some(&device_id),
        Some("dep-1"),
        None,
    ))
    .expect("payload");

    {
        let mut guard = state.inner.lock().expect("lock");
        set_enrolled(&mut guard, Some("dep-1"), Some("org-1"));
        guard.trusted_keys = vec![kp.public_info_for(&[KeyPurpose::UpdateCommand])];

        let short_env = make_signed_envelope(
            &kp,
            "cmd-short-0",
            KillAction::Unspecified.to_i32(),
            KillScope::Device.to_i32(),
            now.as_second() + 10,
            payload.clone(),
        );
        verify_signed_command_envelope(&mut guard, &short_env, now).expect("seed short-lived id");

        for i in 1..MAX_EXECUTED_CMD_IDS {
            let env = make_signed_envelope(
                &kp,
                &format!("cmd-long-{i}"),
                KillAction::Unspecified.to_i32(),
                KillScope::Device.to_i32(),
                now.as_second() + 300,
                payload.clone(),
            );
            verify_signed_command_envelope(&mut guard, &env, now).expect("seed unexpired id");
        }
        assert_eq!(guard.executed_command_ids.len(), MAX_EXECUTED_CMD_IDS);

        let overflow = make_signed_envelope(
            &kp,
            "cmd-overflow",
            KillAction::Unspecified.to_i32(),
            KillScope::Device.to_i32(),
            now.as_second() + 300,
            payload.clone(),
        );
        assert!(
            verify_signed_command_envelope(&mut guard, &overflow, now).is_err(),
            "capacity reached with unexpired entries must fail closed without evicting"
        );
        assert_eq!(guard.executed_command_ids.len(), MAX_EXECUTED_CMD_IDS);
        assert!(
            verify_signed_command_envelope(&mut guard, &short_env, now).is_err(),
            "oldest unexpired entry must not be evicted"
        );

        let later = Timestamp::from_second(now.as_second() + 20).expect("later");
        let after_prune = make_signed_envelope(
            &kp,
            "cmd-after-prune",
            KillAction::Unspecified.to_i32(),
            KillScope::Device.to_i32(),
            later.as_second() + 300,
            payload.clone(),
        );
        verify_signed_command_envelope(&mut guard, &after_prune, later)
            .expect("pruning expired entry frees slot for new command");
        assert!(!guard.executed_command_ids.contains_key("cmd-short-0"));
        assert!(guard.executed_command_ids.contains_key("cmd-long-1"));
        assert!(guard.executed_command_ids.contains_key("cmd-after-prune"));
        assert_eq!(guard.executed_command_ids.len(), MAX_EXECUTED_CMD_IDS);
    }
    drop(state);

    let restarted =
        DaemonState::initialize_unprivileged_for_test(data_dir, state_dir, InstallProfile::User)
            .expect("restart state");
    {
        let mut guard = restarted.inner.lock().expect("lock");
        set_enrolled(&mut guard, Some("dep-1"), Some("org-1"));
        guard.trusted_keys = vec![kp.public_info_for(&[KeyPurpose::UpdateCommand])];
        let later = Timestamp::from_second(now.as_second() + 20).expect("later");
        let replay_long = make_signed_envelope(
            &kp,
            "cmd-long-1",
            KillAction::Unspecified.to_i32(),
            KillScope::Device.to_i32(),
            now.as_second() + 300,
            payload,
        );
        assert!(
            verify_signed_command_envelope(&mut guard, &replay_long, later).is_err(),
            "unexpired entry preserved across prune and restart must still block replay"
        );
    }
    drop(restarted);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executed_command_ledger_rejects_corrupt_non_regular_and_symlink_files() {
    let dir = private_ephemeral_base_dir()
        .join(format!("grdr-cmd-badfs-{}", uuid::Uuid::now_v7().simple()));
    let _ = std::fs::remove_dir_all(&dir);
    let data_dir = dir.join("data");
    let state_dir = dir.join("state");

    // 1. Corrupt non-JSON ledger fails closed at startup.
    let init = DaemonState::initialize_unprivileged_for_test(
        data_dir.clone(),
        state_dir.clone(),
        InstallProfile::User,
    )
    .expect("initial clean state");
    drop(init);
    let ledger_path = state_dir.join(EXECUTED_COMMANDS_FILE);
    std::fs::write(&ledger_path, b"{not valid json").expect("write corrupt ledger");
    assert!(
        DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::User
        )
        .is_err(),
        "corrupt ledger JSON must fail closed"
    );

    // 2. Over-capacity persisted ledger (>256) fails closed at startup.
    let mut too_many = BTreeMap::new();
    for i in 0..=MAX_EXECUTED_CMD_IDS {
        too_many.insert(format!("cmd-{i}"), 2_000_000_000i64);
    }
    std::fs::write(
        &ledger_path,
        serde_json::to_vec(&too_many).expect("serialize too_many"),
    )
    .expect("write too_many");
    assert!(
        DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::User
        )
        .is_err(),
        "oversized ledger entry count must fail closed"
    );

    // 3. Invalid command_id key inside ledger fails closed at startup.
    std::fs::write(&ledger_path, br#"{"": 2000000000}"#).expect("write empty key");
    assert!(
        DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::User
        )
        .is_err(),
        "empty command_id key in ledger must fail closed"
    );

    // 4. Non-regular directory in place of ledger fails closed on both load and persist without mutating memory.
    let _ = std::fs::remove_file(&ledger_path);
    let live = DaemonState::initialize_unprivileged_for_test(
        data_dir.clone(),
        state_dir.clone(),
        InstallProfile::User,
    )
    .expect("clean state before dir swap");
    std::fs::create_dir(&ledger_path).expect("plant directory at ledger path");
    assert!(
        DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::User
        )
        .is_err(),
        "non-regular directory at ledger path must fail closed on init"
    );
    {
        let kp = SigningKeypair::generate().expect("kp");
        let now = Timestamp::from_second(1_760_000_000).expect("ts");
        let device_id = live.device_id();
        let payload = serde_json::to_vec(&make_directive(
            "check",
            Some(&device_id),
            Some("dep-1"),
            None,
        ))
        .expect("payload");
        let env = make_signed_envelope(
            &kp,
            "cmd-dir-fail",
            KillAction::Unspecified.to_i32(),
            KillScope::Device.to_i32(),
            now.as_second() + 60,
            payload,
        );
        let mut guard = live.inner.lock().expect("lock");
        set_enrolled(&mut guard, Some("dep-1"), Some("org-1"));
        guard.trusted_keys = vec![kp.public_info_for(&[KeyPurpose::UpdateCommand])];
        assert!(
            verify_signed_command_envelope(&mut guard, &env, now).is_err(),
            "atomic persist over planted directory must fail closed"
        );
        assert!(
            !guard.executed_command_ids.contains_key("cmd-dir-fail"),
            "failed ledger persist must not mutate in-memory executed_command_ids"
        );
    }
    drop(live);
    let _ = std::fs::remove_dir(&ledger_path);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let target = dir.join("decoy-ledger.json");
        std::fs::write(&target, br#"{"cmd-decoy": 2000000000}"#).expect("write decoy");
        symlink(&target, &ledger_path).expect("plant symlink");
        assert!(
            DaemonState::initialize_unprivileged_for_test(
                data_dir.clone(),
                state_dir.clone(),
                InstallProfile::User
            )
            .is_err(),
            "symlinked ledger must fail closed"
        );
        let _ = std::fs::remove_file(&ledger_path);

        std::fs::write(&ledger_path, br#"{}"#).expect("write empty map");
        std::fs::set_permissions(&ledger_path, std::fs::Permissions::from_mode(0o666))
            .expect("chmod 0666");
        assert!(
            DaemonState::initialize_unprivileged_for_test(
                data_dir,
                state_dir,
                InstallProfile::User
            )
            .is_err(),
            "world-writable ledger must fail closed"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn signed_command_envelope_enforces_scope_target_action_and_enrollment() {
    let dir = private_ephemeral_base_dir()
        .join(format!("grdr-cmd-scope-{}", uuid::Uuid::now_v7().simple()));
    let _ = std::fs::remove_dir_all(&dir);
    let state = DaemonState::initialize_unprivileged_for_test(
        dir.join("data"),
        dir.join("state"),
        InstallProfile::User,
    )
    .expect("state");
    let kp = SigningKeypair::generate().expect("kp");
    let now = Timestamp::from_second(1_760_000_000).expect("ts");
    let device_id = state.device_id();
    let mut guard = state.inner.lock().expect("lock");
    guard.trusted_keys = vec![kp.public_info_for(&[KeyPurpose::UpdateCommand])];

    let dev_payload = serde_json::to_vec(&make_directive(
        "check",
        Some(&device_id),
        Some("dep-1"),
        Some("org-1"),
    ))
    .expect("dev payload");
    let org_payload =
        serde_json::to_vec(&make_directive("check", None, Some("dep-1"), Some("org-1")))
            .expect("org payload");

    // 1. Unenrolled device rejects both Device and Organisation scopes without persisting IDs.
    let unenrolled_dev = make_signed_envelope(
        &kp,
        "cmd-unenrolled-dev",
        KillAction::Unspecified.to_i32(),
        KillScope::Device.to_i32(),
        now.as_second() + 60,
        dev_payload.clone(),
    );
    let unenrolled_org = make_signed_envelope(
        &kp,
        "cmd-unenrolled-org",
        KillAction::Unspecified.to_i32(),
        KillScope::Organisation.to_i32(),
        now.as_second() + 60,
        org_payload.clone(),
    );
    assert!(verify_signed_command_envelope(&mut guard, &unenrolled_dev, now).is_err());
    assert!(verify_signed_command_envelope(&mut guard, &unenrolled_org, now).is_err());
    assert!(guard.executed_command_ids.is_empty());

    // 2. Enrolled without deployment_id fails closed on both scopes.
    set_enrolled(&mut guard, None, Some("org-1"));
    assert!(verify_signed_command_envelope(&mut guard, &unenrolled_dev, now).is_err());
    assert!(verify_signed_command_envelope(&mut guard, &unenrolled_org, now).is_err());

    // 3. Enrolled with deployment_id but no org_id: Device without target_org_id works, Device with
    //    target_org_id fails, Organisation fails.
    set_enrolled(&mut guard, Some("dep-1"), None);
    assert!(verify_signed_command_envelope(&mut guard, &unenrolled_dev, now).is_err());
    assert!(verify_signed_command_envelope(&mut guard, &unenrolled_org, now).is_err());
    let dev_no_org = make_signed_envelope(
        &kp,
        "cmd-dev-no-org",
        KillAction::Unspecified.to_i32(),
        KillScope::Device.to_i32(),
        now.as_second() + 60,
        serde_json::to_vec(&make_directive(
            "check",
            Some(&device_id),
            Some("dep-1"),
            None,
        ))
        .expect("payload"),
    );
    assert!(verify_signed_command_envelope(&mut guard, &dev_no_org, now).is_ok());

    // 4. Full enrollment (deployment_id + org_id).
    set_enrolled(&mut guard, Some("dep-1"), Some("org-1"));

    // Reject Unspecified and Session scopes.
    for bad_scope in [
        KillScope::Unspecified.to_i32(),
        KillScope::Session.to_i32(),
        99,
    ] {
        let env = make_signed_envelope(
            &kp,
            "cmd-bad-scope",
            KillAction::Unspecified.to_i32(),
            bad_scope,
            now.as_second() + 60,
            dev_payload.clone(),
        );
        assert!(
            verify_signed_command_envelope(&mut guard, &env, now).is_err(),
            "scope {bad_scope} must be rejected"
        );
    }

    // Reject non-zero KillAction values.
    for bad_action in [
        KillAction::Freeze.to_i32(),
        KillAction::Kill.to_i32(),
        KillAction::Release.to_i32(),
    ] {
        let env = make_signed_envelope(
            &kp,
            "cmd-bad-kill-action",
            bad_action,
            KillScope::Device.to_i32(),
            now.as_second() + 60,
            dev_payload.clone(),
        );
        assert!(
            verify_signed_command_envelope(&mut guard, &env, now).is_err(),
            "KillAction {bad_action} must not cross-dispatch"
        );
    }

    // Reject Device scope mismatches.
    for (label, dir) in [
        (
            "missing device",
            make_directive("check", None, Some("dep-1"), None),
        ),
        (
            "wrong device",
            make_directive("check", Some("dev-wrong"), Some("dep-1"), None),
        ),
        (
            "missing dep",
            make_directive("check", Some(&device_id), None, None),
        ),
        (
            "wrong dep",
            make_directive("check", Some(&device_id), Some("dep-wrong"), None),
        ),
        (
            "wrong org",
            make_directive("check", Some(&device_id), Some("dep-1"), Some("org-wrong")),
        ),
    ] {
        let env = make_signed_envelope(
            &kp,
            "cmd-reuse-after-fail",
            KillAction::Unspecified.to_i32(),
            KillScope::Device.to_i32(),
            now.as_second() + 60,
            serde_json::to_vec(&dir).expect("dir"),
        );
        assert!(
            verify_signed_command_envelope(&mut guard, &env, now).is_err(),
            "{label} must fail"
        );
    }

    // Reject Organisation scope mismatches (including non-None target_device_id).
    for (label, dir) in [
        (
            "missing org",
            make_directive("check", None, Some("dep-1"), None),
        ),
        (
            "wrong org",
            make_directive("check", None, Some("dep-1"), Some("org-wrong")),
        ),
        (
            "missing dep",
            make_directive("check", None, None, Some("org-1")),
        ),
        (
            "wrong dep",
            make_directive("check", None, Some("dep-wrong"), Some("org-1")),
        ),
        (
            "unexpected device_id on org scope",
            make_directive("check", Some(&device_id), Some("dep-1"), Some("org-1")),
        ),
    ] {
        let env = make_signed_envelope(
            &kp,
            "cmd-reuse-after-fail",
            KillAction::Unspecified.to_i32(),
            KillScope::Organisation.to_i32(),
            now.as_second() + 60,
            serde_json::to_vec(&dir).expect("dir"),
        );
        assert!(
            verify_signed_command_envelope(&mut guard, &env, now).is_err(),
            "{label} must fail"
        );
    }

    // Invalid JSON payload and unknown dir.action must fail WITHOUT burning command_id.
    let invalid_json_env = make_signed_envelope(
        &kp,
        "cmd-reuse-after-fail",
        KillAction::Unspecified.to_i32(),
        KillScope::Device.to_i32(),
        now.as_second() + 60,
        b"not json".to_vec(),
    );
    assert!(verify_signed_command_envelope(&mut guard, &invalid_json_env, now).is_err());

    let bad_dir_action_env = make_signed_envelope(
        &kp,
        "cmd-reuse-after-fail",
        KillAction::Unspecified.to_i32(),
        KillScope::Device.to_i32(),
        now.as_second() + 60,
        serde_json::to_vec(&make_directive(
            "shell_exec",
            Some(&device_id),
            Some("dep-1"),
            None,
        ))
        .expect("dir"),
    );
    assert!(verify_signed_command_envelope(&mut guard, &bad_dir_action_env, now).is_err());
    assert!(
        !guard
            .executed_command_ids
            .contains_key("cmd-reuse-after-fail"),
        "rejected directive must not burn or persist command_id"
    );

    // Same command_id succeeds once valid Organisation directive is provided.
    let valid_org_env = make_signed_envelope(
        &kp,
        "cmd-reuse-after-fail",
        KillAction::Unspecified.to_i32(),
        KillScope::Organisation.to_i32(),
        now.as_second() + 60,
        org_payload,
    );
    assert_eq!(
        verify_signed_command_envelope(&mut guard, &valid_org_env, now)
            .expect("valid organisation command succeeds")
            .action,
        "check"
    );

    // All six closed update directive actions succeed.
    for action in ["check", "apply", "rollback", "pause", "resume", "pin"] {
        let env = make_signed_envelope(
            &kp,
            &format!("cmd-act-{action}"),
            KillAction::Unspecified.to_i32(),
            KillScope::Device.to_i32(),
            now.as_second() + 60,
            serde_json::to_vec(&make_directive(
                action,
                Some(&device_id),
                Some("dep-1"),
                Some("org-1"),
            ))
            .expect("dir"),
        );
        let parsed = verify_signed_command_envelope(&mut guard, &env, now)
            .expect("allowed directive action must succeed");
        assert_eq!(parsed.action, action);
    }

    drop(guard);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn uplink_launcher_syncs_enrolled_deployment_and_org_ids_onto_daemon_data() {
    let dir = private_ephemeral_base_dir()
        .join(format!("grdr-cmd-uplink-{}", uuid::Uuid::now_v7().simple()));
    let _ = std::fs::remove_dir_all(&dir);
    let data_dir = dir.join("data");
    let state_dir = data_dir.join("state");
    let state = DaemonState::initialize_unprivileged_for_test(
        data_dir,
        state_dir.clone(),
        InstallProfile::Protected,
    )
    .expect("state");

    let mut launcher = UplinkLauncher::new(
        Some(std::path::PathBuf::from("grdr-uplink-missing")),
        Profile::Protected,
        false,
        UplinkOverrides::default(),
    )
    .expect("launcher");
    let signing_key = state.inner.lock().expect("lock").signing_key.clone();
    launcher.start(&state, &[]).expect("start unenrolled");
    {
        let guard = state.inner.lock().expect("lock");
        assert_eq!(guard.fleet, FleetEnrollment::Unenrolled);
        assert_eq!(guard.enrolled_deployment_id, None);
        assert_eq!(guard.enrolled_org_id, None);
    }

    let trust = FleetTrust {
        deployment_id: Some("dep-prod-1".to_owned()),
        spki_pins: vec![PIN.to_owned()],
        pinned_keys: vec![grdr_model::TrustedKeyInfo::new(
            "fleet-k1",
            KEY_B64,
            &[KeyPurpose::CheckinReply],
        )],
        ..FleetTrust::default()
    };
    atomic_write_private_in_verified_dir(
        &state_dir.join(ENROLMENT_RECORD_FILE),
        record_json(&enrolled(SERVER, trust), &signing_key).as_bytes(),
    )
    .expect("write enrolled record");
    launcher.follow_record(&state);

    let kp = SigningKeypair::generate().expect("kp");
    let now = Timestamp::from_second(1_760_000_000).expect("ts");
    let org_env = make_signed_envelope(
        &kp,
        "cmd-org-live",
        KillAction::Unspecified.to_i32(),
        KillScope::Organisation.to_i32(),
        now.as_second() + 60,
        serde_json::to_vec(&make_directive(
            "apply",
            None,
            Some("dep-prod-1"),
            Some("org_test"),
        ))
        .expect("payload"),
    );
    {
        let mut guard = state.inner.lock().expect("lock");
        assert_eq!(guard.fleet, FleetEnrollment::Enrolled);
        assert_eq!(guard.enrolled_deployment_id.as_deref(), Some("dep-prod-1"));
        assert_eq!(guard.enrolled_org_id.as_deref(), Some("org_test"));
        guard
            .trusted_keys
            .push(kp.public_info_for(&[KeyPurpose::UpdateCommand]));
        let parsed = verify_signed_command_envelope(&mut guard, &org_env, now)
            .expect("org command matching synced enrolment record must pass");
        assert_eq!(parsed.action, "apply");
    }

    atomic_write_private_in_verified_dir(
        &state_dir.join(ENROLMENT_RECORD_FILE),
        record_json(&standalone(), &signing_key).as_bytes(),
    )
    .expect("write standalone record");
    launcher.follow_record(&state);
    {
        let guard = state.inner.lock().expect("lock");
        assert_eq!(guard.fleet, FleetEnrollment::Unenrolled);
        assert_eq!(guard.enrolled_deployment_id, None);
        assert_eq!(guard.enrolled_org_id, None);
    }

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
