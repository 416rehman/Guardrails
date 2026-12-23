// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Negative and invariant tests of `grdr join` and `grdr leave` through local dispatch.

use std::path::PathBuf;

use grdr_model::enrolment::{
    CaptureLevel, DeviceAdmission, DeviceLifecycleState, ENROLMENT_RECORD_FILE, FleetTrust,
    LOCAL_ORG_ID,
};
use grdr_model::enrolment_join::{JoinProgress, JoinRequest, LeaveRequest};
use grdr_model::{DeviceEnrolment, InstallProfile, KeyPurpose, TrustedKeyInfo};
use grdr_wire::messages::{LocalCommandKind, LocalRequestFrame, LocalResponseFrame};
use grdr_wire::peer_auth::Profile;

use super::*;
use crate::dir_guard::{
    LocalCallerClaims, default_principal, local_caller_access_with_context,
    private_ephemeral_base_dir,
};
use crate::enrol_settle::drive;
use crate::local_dispatch::dispatch_with_access;
use crate::types::LocalAccess;
use crate::uplink_transport::UPLINK_CONFIG_FILE;

const SERVER: &str = "https://fleet.example.test";
const OTHER_SERVER: &str = "https://other.example.test";
const KEY: &str = "grdr_wk_test-enrolment-key";

struct Fixture {
    base: PathBuf,
    state: DaemonState,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let base = private_ephemeral_base_dir().join(format!(
            ".grdr-join-{label}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .expect("init daemon state");
        Self { base, state }
    }

    fn state_dir(&self) -> PathBuf {
        self.base.join("state")
    }

    fn record_bytes(&self) -> Option<Vec<u8>> {
        std::fs::read(self.state_dir().join(ENROLMENT_RECORD_FILE)).ok()
    }

    fn record(&self) -> Option<DeviceLifecycleState> {
        current_record(&self.state).expect("a verified record")
    }

    fn key_file(&self) -> PathBuf {
        self.base.join("data").join(UPLINK_CONFIG_FILE)
    }

    fn seed(&self, record: &DeviceLifecycleState) {
        write_record(&self.state, record).expect("seed record");
    }

    /// Rewrites the record file as a person editing it by hand would.
    fn edit_by_hand(&self, from: &str, to: &str) {
        let path = self.state_dir().join(ENROLMENT_RECORD_FILE);
        let text = std::fs::read_to_string(&path).expect("record text");
        assert!(text.contains(from), "{from}");
        grdr_peer_os::local_fs::atomic_write_private_in_verified_dir(
            &path,
            text.replace(from, to).as_bytes(),
        )
        .expect("edit record");
    }

    /// Forgets what the service verified, as a restart does.
    fn restart(&self) {
        let mut guard = self.state.inner.lock().expect("lock");
        guard.verified_record = crate::enrol_files::VerifiedRecord::Unread;
        guard.join = None;
    }

    fn leave(&self, force: bool) -> LocalResponseFrame {
        self.send(
            LocalCommandKind::Leave,
            serde_json::to_vec(&LeaveRequest { force }).expect("leave request"),
            LocalAccess::Privileged,
        )
    }

    fn send(
        &self,
        kind: LocalCommandKind,
        payload: Vec<u8>,
        access: LocalAccess,
    ) -> LocalResponseFrame {
        dispatch_with_access(
            &LocalRequestFrame {
                request_id: "join-test".into(),
                kind: kind as i32,
                argument: String::new(),
                payload,
                limit: 0,
            },
            &self.state,
            access,
            &default_principal(),
        )
    }

    fn join(&self, server_url: &str) -> LocalResponseFrame {
        self.send(
            LocalCommandKind::Join,
            join_payload(server_url),
            LocalAccess::Privileged,
        )
    }

    fn progress(&self) -> Option<JoinProgress> {
        self.state
            .inner
            .lock()
            .ok()
            .and_then(|guard| guard.join.as_ref().map(|j| j.progress.clone()))
    }

    fn server_says(&self, admission: DeviceAdmission) {
        let mut guard = self.state.inner.lock().expect("lock");
        guard.server_enrolment.observe(terms(admission));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn fleet_trust() -> FleetTrust {
    FleetTrust {
        deployment_id: Some("dep-test".into()),
        pinned_keys: vec![TrustedKeyInfo::new(
            "fleet-1",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            &[KeyPurpose::CheckinReply],
        )],
        spki_pins: vec!["ab".repeat(32)],
        ..FleetTrust::default()
    }
}

fn join_payload(server_url: &str) -> Vec<u8> {
    serde_json::to_vec(&JoinRequest {
        server_url: server_url.into(),
        enrol_token: KEY.into(),
        backfill_audit: false,
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        fleet_trust: fleet_trust(),
    })
    .expect("join payload")
}

fn terms(admission: DeviceAdmission) -> DeviceEnrolment {
    DeviceEnrolment {
        org_id: "org_b".into(),
        admission,
        readers: vec!["Security team".into()],
        locked_rules: vec!["essentials.no-secret-exfil".into()],
        capture_level: Default::default(),
    }
}

fn standalone_record() -> DeviceLifecycleState {
    DeviceLifecycleState::Standalone {
        profile: InstallProfile::User,
        capture_level: CaptureLevel::Metadata,
        local_org_id: "org_local_kept".into(),
        history_preserved_entries: 7,
        updated_at: jiff::Timestamp::UNIX_EPOCH,
    }
}

fn enrolled_record(server_url: &str) -> DeviceLifecycleState {
    DeviceLifecycleState::Enrolled {
        server_url: server_url.into(),
        profile: InstallProfile::User,
        capture_level: CaptureLevel::Metadata,
        local_org_alias: LOCAL_ORG_ID.into(),
        server_org_id: "org_a".into(),
        readers: Vec::new(),
        locked_rules: Vec::new(),
        admission: DeviceAdmission::Admitted,
        backfill_audit: false,
        history_preserved_entries: 0,
        joined_at: jiff::Timestamp::UNIX_EPOCH,
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        fleet_trust: Box::new(fleet_trust()),
    }
}

fn expire(fixture: &Fixture) {
    let mut guard = fixture.state.inner.lock().expect("lock");
    if let Some(join) = guard.join.as_mut() {
        join.deadline_ms = 0;
    }
}

fn refused(response: &LocalResponseFrame) -> bool {
    !response.error_code.is_empty()
}

#[test]
fn only_a_privileged_caller_outside_an_agent_may_join_or_leave() {
    let fixture = Fixture::new("access");
    let agent_started = local_caller_access_with_context(
        &LocalCallerClaims {
            profile: Profile::Protected,
            integrity_rid: Some(0x3000),
            windows_sid: Some("S-1-5-21-9-9-9-1001"),
            uid: None,
            win_elevated_admin: Some(true),
            trusted_administrator_sids: &[],
        },
        Some("S-1-5-18"),
        0,
        true,
    );
    assert_eq!(agent_started, LocalAccess::ReadOnly);
    for access in [LocalAccess::ReadOnly, LocalAccess::StepUp, agent_started] {
        for kind in [LocalCommandKind::Join, LocalCommandKind::Leave] {
            let response = fixture.send(kind, join_payload(SERVER), access);
            assert_eq!(response.error_code, "GRDR-DAEM-0004", "{access:?} {kind:?}");
        }
    }
    assert!(fixture.record_bytes().is_none());
    assert!(!fixture.key_file().exists());
    assert!(fixture.progress().is_none());
}

#[test]
fn a_refused_or_late_join_puts_the_previous_record_back_byte_for_byte() {
    for (label, settle) in [("refused", true), ("timeout", false)] {
        let fixture = Fixture::new(label);
        fixture.seed(&standalone_record());
        let before = fixture.record_bytes().expect("seeded");

        let response = fixture.join(SERVER);
        assert!(!refused(&response), "{label}: {}", response.error_code);
        assert!(matches!(
            fixture.record(),
            Some(DeviceLifecycleState::Enrolling {
                previous: Some(_),
                ..
            })
        ));
        assert!(
            fixture.key_file().exists(),
            "{label}: the key waits for the server"
        );

        let attempt = fixture.progress().map_or(0, |p| p.attempt());
        if settle {
            crate::enrol_settle::fail_join(
                &fixture.state,
                attempt,
                CODE_JOIN_REFUSED,
                "refused",
                false,
            );
        } else {
            expire(&fixture);
            drive(&fixture.state);
        }
        assert_eq!(fixture.record_bytes(), Some(before), "{label}");
        assert!(!fixture.key_file().exists(), "{label}: the key is removed");
        let Some(JoinProgress::Failed {
            code,
            server_admitted,
            ..
        }) = fixture.progress()
        else {
            panic!("{label}: the join must fail");
        };
        assert_eq!(
            code,
            if settle {
                CODE_JOIN_REFUSED
            } else {
                CODE_JOIN_TIMEOUT
            }
        );
        assert!(!server_admitted);
    }
}

#[test]
fn a_join_with_no_record_before_it_leaves_none_behind() {
    let fixture = Fixture::new("none");
    assert!(!refused(&fixture.join(SERVER)));
    expire(&fixture);
    drive(&fixture.state);
    assert!(fixture.record_bytes().is_none());
    assert!(!fixture.key_file().exists());
}

#[test]
fn admission_writes_the_server_terms_and_deletes_the_key() {
    let fixture = Fixture::new("admit");
    assert!(!refused(&fixture.join(SERVER)));
    fixture.server_says(DeviceAdmission::Admitted);
    drive(&fixture.state);
    let Some(DeviceLifecycleState::Enrolled {
        server_org_id,
        readers,
        locked_rules,
        admission,
        local_org_alias,
        ..
    }) = fixture.record()
    else {
        panic!("the server's reply enrols the machine");
    };
    assert_eq!(server_org_id, "org_b");
    assert_eq!(readers, vec!["Security team".to_owned()]);
    assert_eq!(locked_rules, vec!["essentials.no-secret-exfil".to_owned()]);
    assert_eq!(admission, DeviceAdmission::Admitted);
    assert_eq!(local_org_alias, LOCAL_ORG_ID);
    assert!(!fixture.key_file().exists());
    assert!(matches!(
        fixture.progress(),
        Some(JoinProgress::Joined { .. })
    ));
}

#[test]
fn the_capture_level_of_the_servers_reply_reaches_the_record_when_it_widens_and_when_it_narrows() {
    let fixture = Fixture::new("capture-level");
    assert!(!refused(&fixture.join(SERVER)));
    let server_says_level = |level: CaptureLevel| {
        let mut guard = fixture.state.inner.lock().expect("lock");
        guard.server_enrolment.observe(DeviceEnrolment {
            capture_level: level,
            ..terms(DeviceAdmission::Admitted)
        });
    };
    server_says_level(CaptureLevel::RedactedArguments);
    drive(&fixture.state);
    assert_eq!(
        fixture.record().map(|record| record.capture_level()),
        Some(CaptureLevel::RedactedArguments)
    );
    server_says_level(CaptureLevel::Metadata);
    drive(&fixture.state);
    assert_eq!(
        fixture.record().map(|record| record.capture_level()),
        Some(CaptureLevel::Metadata)
    );
}

#[test]
fn a_pending_machine_stays_pending_until_an_administrator_approves_it() {
    let fixture = Fixture::new("pending");
    assert!(!refused(&fixture.join(SERVER)));
    fixture.server_says(DeviceAdmission::Pending);
    drive(&fixture.state);
    assert!(matches!(
        fixture.record(),
        Some(DeviceLifecycleState::Enrolled {
            admission: DeviceAdmission::Pending,
            ..
        })
    ));
    assert!(
        !fixture.key_file().exists(),
        "a pending machine drops the key"
    );
    assert!(matches!(
        fixture.progress(),
        Some(JoinProgress::Pending { .. })
    ));
    let pending_bytes = fixture.record_bytes();

    for _ in 0..3 {
        fixture.server_says(DeviceAdmission::Pending);
        drive(&fixture.state);
        assert_eq!(
            fixture.record_bytes(),
            pending_bytes,
            "no approval, no change"
        );
        assert!(matches!(
            fixture.progress(),
            Some(JoinProgress::Pending { .. })
        ));
    }

    fixture.server_says(DeviceAdmission::Admitted);
    drive(&fixture.state);
    assert!(matches!(
        fixture.record(),
        Some(DeviceLifecycleState::Enrolled {
            admission: DeviceAdmission::Admitted,
            ..
        })
    ));
    assert!(matches!(
        fixture.progress(),
        Some(JoinProgress::Joined { .. })
    ));
}

#[test]
fn joining_another_server_while_joined_is_refused_and_changes_nothing() {
    let fixture = Fixture::new("other");
    fixture.seed(&enrolled_record(SERVER));
    let before = fixture.record_bytes();
    let response = fixture.join(OTHER_SERVER);
    assert_eq!(response.error_code, CODE_JOIN_CONFLICT);
    assert_eq!(fixture.record_bytes(), before);
    assert!(!fixture.key_file().exists());
    assert!(
        fixture.progress().is_none(),
        "a refused join leaves no attempt"
    );
}

#[test]
fn a_second_join_while_one_runs_is_refused() {
    let fixture = Fixture::new("twice");
    assert!(!refused(&fixture.join(SERVER)));
    let during = fixture.record_bytes();
    let second = fixture.join(SERVER);
    assert_eq!(second.error_code, CODE_JOIN_CONFLICT);
    assert_eq!(fixture.record_bytes(), during);
    assert!(matches!(
        fixture.progress(),
        Some(JoinProgress::Joining { attempt: 1, .. })
    ));
}

#[test]
fn only_a_privileged_status_shows_the_join() {
    let fixture = Fixture::new("status");
    assert!(!refused(&fixture.join(SERVER)));
    let join_of = |access| {
        let response = fixture.send(LocalCommandKind::Status, Vec::new(), access);
        let body: serde_json::Value =
            serde_json::from_slice(&response.payload).expect("status json");
        body["join"].clone()
    };
    assert_eq!(join_of(LocalAccess::Privileged)["state"], "joining");
    assert!(join_of(LocalAccess::ReadOnly).is_null());
    assert!(join_of(LocalAccess::StepUp).is_null());
}

#[test]
fn a_restart_resumes_a_join_inside_its_deadline_and_rolls_back_one_past_it() {
    let fixture = Fixture::new("boot");
    fixture.seed(&standalone_record());
    let before = fixture.record_bytes();
    assert!(!refused(&fixture.join(SERVER)));
    fixture.state.inner.lock().expect("lock").join = None;

    resume_at_boot(&fixture.state);
    assert!(matches!(
        fixture.progress(),
        Some(JoinProgress::Joining { .. })
    ));
    assert!(fixture.key_file().exists());

    let Some(mut late @ DeviceLifecycleState::Enrolling { .. }) = fixture.record() else {
        panic!("still joining");
    };
    if let DeviceLifecycleState::Enrolling { deadline, .. } = &mut late {
        *deadline = jiff::Timestamp::UNIX_EPOCH;
    }
    fixture.seed(&late);
    fixture.state.inner.lock().expect("lock").join = None;
    resume_at_boot(&fixture.state);
    assert_eq!(fixture.record_bytes(), before);
    assert!(!fixture.key_file().exists());
    assert!(matches!(
        fixture.progress(),
        Some(JoinProgress::Failed { .. })
    ));
}

#[test]
fn outside_a_join_a_restart_removes_a_leftover_key() {
    let fixture = Fixture::new("leftover");
    fixture.seed(&enrolled_record(SERVER));
    std::fs::create_dir_all(fixture.base.join("data")).expect("data dir");
    crate::enrol_files::write_enrolment_key(
        &fixture.base.join("data"),
        crate::dir_guard::DirTrust::UserOwned,
        &crate::uplink_transport::EnrolmentAuth {
            server_url: Some(SERVER.into()),
            deployment_id: Some("dep-test".into()),
            enroll_token: Some(KEY.into()),
        },
    )
    .expect("key");
    resume_at_boot(&fixture.state);
    assert!(!fixture.key_file().exists());
}

#[test]
fn leave_needs_the_servers_release_and_a_release_returns_the_machine_to_standalone() {
    let fixture = Fixture::new("leave");
    fixture.seed(&enrolled_record(SERVER));
    let before = fixture.record_bytes();
    let response = fixture.send(LocalCommandKind::Leave, Vec::new(), LocalAccess::Privileged);
    assert_eq!(
        response.error_code, CODE_LEAVE_REFUSED,
        "no server, no leave"
    );
    assert_eq!(fixture.record_bytes(), before);

    fixture.server_says(DeviceAdmission::Admitted);
    drive(&fixture.state);
    fixture.server_says(DeviceAdmission::Released);
    drive(&fixture.state);
    assert!(matches!(
        fixture.record(),
        Some(DeviceLifecycleState::Standalone { ref local_org_id, .. }) if local_org_id == LOCAL_ORG_ID
    ));
}

#[test]
fn leave_during_a_join_cancels_it_and_restores_the_record() {
    let fixture = Fixture::new("cancel");
    fixture.seed(&standalone_record());
    let before = fixture.record_bytes();
    assert!(!refused(&fixture.join(SERVER)));
    let response = fixture.send(LocalCommandKind::Leave, Vec::new(), LocalAccess::Privileged);
    assert!(!refused(&response), "{}", response.error_code);
    assert_eq!(fixture.record_bytes(), before);
    assert!(!fixture.key_file().exists());
    assert!(matches!(
        fixture.progress(),
        Some(JoinProgress::Failed { .. })
    ));
}

#[test]
fn a_record_that_cannot_be_written_after_admission_reports_the_server_admitted_it() {
    let fixture = Fixture::new("late");
    assert!(!refused(&fixture.join(SERVER)));
    let mut bad = terms(DeviceAdmission::Admitted);
    bad.org_id = " padded ".into();
    fixture
        .state
        .inner
        .lock()
        .expect("lock")
        .server_enrolment
        .observe(bad);
    drive(&fixture.state);
    let Some(JoinProgress::Failed {
        server_admitted, ..
    }) = fixture.progress()
    else {
        panic!("the join fails");
    };
    assert!(server_admitted);
    assert!(fixture.record_bytes().is_none());
    assert!(!fixture.key_file().exists());
}

#[test]
fn a_hand_edited_record_changes_nothing_and_the_last_verified_one_stays() {
    let fixture = Fixture::new("edited");
    let mut joined = enrolled_record(SERVER);
    if let DeviceLifecycleState::Enrolled { locked_rules, .. } = &mut joined {
        locked_rules.push("rule-locked".into());
    }
    fixture.seed(&joined);
    fixture.edit_by_hand("fleet.example.test", "attacker.example.test");
    fixture.edit_by_hand("\"fleet-1\"", "\"evil-1\"");
    fixture.edit_by_hand("\"rule-locked\"", "\"rule-other\"");
    fixture.edit_by_hand("\"admitted\"", "\"pending\"");
    fixture.edit_by_hand("\"profile\": \"user\"", "\"profile\": \"protected\"");
    fixture.edit_by_hand(
        "\"capture_level\": \"metadata\"",
        "\"capture_level\": \"redacted_arguments\"",
    );

    assert_eq!(fixture.record(), Some(joined.clone()));
    let refusal = fixture
        .state
        .inner
        .lock()
        .expect("lock")
        .record_refusal
        .clone()
        .expect("the refusal is reported");
    assert!(refusal.starts_with(CODE_ENROLMENT), "{refusal}");
    assert!(refusal.contains("changed outside the service"), "{refusal}");

    std::fs::remove_file(fixture.state_dir().join(ENROLMENT_RECORD_FILE))
        .expect("remove record outside the service");
    assert_eq!(fixture.record(), Some(joined.clone()));
    let removed_refusal = fixture
        .state
        .inner
        .lock()
        .expect("lock")
        .record_refusal
        .clone()
        .expect("the removal refusal is reported");
    assert!(
        removed_refusal.contains("removed outside the service"),
        "{removed_refusal}"
    );

    let response = fixture.join(OTHER_SERVER);
    assert_eq!(
        response.error_code, CODE_JOIN_CONFLICT,
        "{}",
        response.message
    );
    assert!(
        response.message.contains(SERVER),
        "the verified server stays: {}",
        response.message
    );
}

#[test]
fn after_a_restart_an_edited_record_is_refused_until_a_forced_leave() {
    let fixture = Fixture::new("edited-restart");
    fixture.seed(&enrolled_record(SERVER));
    fixture.edit_by_hand("fleet.example.test", "attacker.example.test");
    fixture.restart();

    assert!(current_record(&fixture.state).is_err());
    let join = fixture.join(SERVER);
    assert_eq!(join.error_code, CODE_ENROLMENT, "{}", join.message);
    let leave = fixture.leave(false);
    assert_eq!(leave.error_code, CODE_ENROLMENT, "{}", leave.message);
    assert!(leave.message.contains("--force"), "{}", leave.message);

    let forced = fixture.leave(true);
    assert!(!refused(&forced), "{}", forced.message);
    assert!(matches!(
        fixture.record(),
        Some(DeviceLifecycleState::Standalone { .. })
    ));
}

#[test]
fn a_forced_leave_returns_to_standalone_when_the_server_cannot_be_reached() {
    let fixture = Fixture::new("forced");
    fixture.seed(&enrolled_record(SERVER));
    let refused_leave = fixture.leave(false);
    assert_eq!(refused_leave.error_code, CODE_LEAVE_REFUSED);
    assert!(refused_leave.message.contains("--force"));

    let forced = fixture.leave(true);
    assert!(!refused(&forced), "{}", forced.message);
    let record: DeviceLifecycleState =
        serde_json::from_slice(&forced.payload).expect("standalone record");
    assert!(matches!(record, DeviceLifecycleState::Standalone { .. }));
    assert_eq!(fixture.record(), Some(record));
    assert!(!fixture.key_file().exists());
}

#[test]
fn releasing_a_pending_join_clears_join_progress_from_status() {
    let fixture = Fixture::new("pending-release");
    assert!(!refused(&fixture.join(SERVER)));
    fixture.server_says(DeviceAdmission::Pending);
    drive(&fixture.state);
    assert!(matches!(
        fixture.progress(),
        Some(JoinProgress::Pending { .. })
    ));

    fixture.server_says(DeviceAdmission::Released);
    drive(&fixture.state);
    assert!(
        fixture.progress().is_none(),
        "released machine must clear stale Pending join progress"
    );
    assert!(matches!(
        fixture.record(),
        Some(DeviceLifecycleState::Standalone { .. })
    ));
}

fn seed_mixed_org_and_local_policy(fixture: &Fixture, kill_switch: grdr_model::KillSwitchState) {
    use grdr_crypto::SigningKeypair;
    use grdr_model::{
        ActionClass, ApprovalGrade, Grant, GrantScope, Mode, PolicyPack, PolicyRule, RuleMatch,
        SigningKeypairExt as _,
    };

    let fleet = SigningKeypair::generate().expect("fleet key");
    let now = crate::state::now_wall();
    let exp = now
        .checked_add(jiff::SignedDuration::from_hours(1))
        .expect("expiry");

    let mut local_pack = PolicyPack {
        id: "pack-local-custom".into(),
        name: "Local protection".into(),
        description: String::new(),
        version: "1".into(),
        channel: "local".into(),
        rules: vec![PolicyRule {
            id: "local.protect.secret".into(),
            title: "Local block".into(),
            description: String::new(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G1,
            enabled: true,
            locked: false,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::FileRead],
                target_prefixes: Vec::new(),
                target_contains: vec!["local-secret".into()],
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "local block".into(),
            cedar: None,
        }],
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    };

    let mut org_pack = PolicyPack {
        id: "pack-org-custom".into(),
        name: "Org pack".into(),
        description: String::new(),
        version: "1".into(),
        channel: "fleet".into(),
        rules: vec![PolicyRule {
            id: "org.custom.block-curl".into(),
            title: "Org block".into(),
            description: String::new(),
            mode: Mode::Block,
            min_grade: ApprovalGrade::G1,
            enabled: true,
            locked: true,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::Exec],
                target_prefixes: Vec::new(),
                target_contains: vec!["org-only-target".into()],
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "org block".into(),
            cedar: None,
        }],
        declared_reads: Default::default(),
        key_id: None,
        signature: None,
    };
    fleet.sign_pack(&mut org_pack).expect("sign org pack");

    let mut guard = fixture.state.inner.lock().expect("lock");
    guard
        .signing_key
        .sign_pack(&mut local_pack)
        .expect("sign local pack");
    guard.grant_signer = crate::grant_signer::LocalGrantSigner::open().expect("grant signer");
    let device_id = guard.device_id.clone();

    let mut org_grant = Grant {
        grant_id: "gr-org-1".into(),
        rule_id: "essentials.credential-stores".into(),
        session_id: "sess-org".into(),
        device_id: device_id.clone(),
        action_class: ActionClass::FileRead,
        target_pattern: "/tmp/org".into(),
        scope: GrantScope::OneHour,
        grade: ApprovalGrade::G1,
        granted_at: now,
        expires_at: Some(exp),
        remaining_uses: None,
        note: "org".into(),
        key_id: None,
        signature: None,
    };
    fleet.sign_grant(&mut org_grant).expect("sign org grant");

    let mut local_owned_grant = Grant {
        grant_id: "gr-local-owned".into(),
        rule_id: "essentials.credential-stores".into(),
        session_id: "sess-local".into(),
        device_id: device_id.clone(),
        action_class: ActionClass::FileRead,
        target_pattern: "/tmp/local-owned".into(),
        scope: GrantScope::Once,
        grade: ApprovalGrade::G1,
        granted_at: now,
        expires_at: Some(exp),
        remaining_uses: Some(1),
        note: "local".into(),
        key_id: None,
        signature: None,
    };
    guard
        .grant_signer
        .sign(&mut local_owned_grant)
        .expect("sign local owned grant");
    guard
        .local_grant_owners
        .insert(local_owned_grant.grant_id.clone(), default_principal());

    let mut local_queued_grant = Grant {
        grant_id: format!("{}kept-1", grdr_model::Grant::LOCAL_APPROVAL_PREFIX),
        rule_id: "essentials.credential-stores".into(),
        session_id: "sess-local".into(),
        device_id,
        action_class: ActionClass::FileRead,
        target_pattern: "/tmp/local-apr".into(),
        scope: GrantScope::Once,
        grade: ApprovalGrade::G1,
        granted_at: now,
        expires_at: Some(exp),
        remaining_uses: Some(1),
        note: "apr".into(),
        key_id: None,
        signature: None,
    };
    guard
        .grant_signer
        .sign(&mut local_queued_grant)
        .expect("sign local queued grant");

    guard.trusted_keys = vec![fleet.public_info_for(&grdr_model::KeyPurpose::fleet_delegable())];
    guard.packs = vec![local_pack, org_pack];
    guard.grants = vec![org_grant, local_owned_grant, local_queued_grant];
    guard.kill_switch = kill_switch;
    guard.fleet = crate::state::FleetEnrollment::Enrolled;
    let intel_pack = grdr_intel::sign_org_intel_pack(
        &fleet,
        grdr_intel::OrgIntelPackDraft {
            id: "org.intel.kept-out",
            version: 7,
            expires_at: exp,
            mode: Mode::Ask,
            signer_role: grdr_intel::OrgIntelSignerRole::Deployment,
            pack: include_str!("../../../crates/grdr-intel/tests/fixtures/sample-intel-pack.json"),
        },
    )
    .expect("sign org intel pack");
    guard.org_intel_watermarks.insert(
        intel_pack.id.clone(),
        grdr_intel::OrgIntelWatermark::active(&intel_pack),
    );
    guard.org_intel_packs = vec![intel_pack];
    fixture
        .state
        .prepare_engine_bundle_from_data(&mut guard)
        .expect("prepare bundle");
}

fn assert_org_state_shed_and_local_kept(fixture: &Fixture) {
    assert!(fixture.progress().is_none());
    assert_org_policy_and_floor_shed(fixture);
}

fn assert_org_policy_and_floor_shed(fixture: &Fixture) {
    use grdr_model::KillSwitchState;

    assert!(matches!(
        fixture.record(),
        Some(DeviceLifecycleState::Standalone { ref local_org_id, .. }) if local_org_id == LOCAL_ORG_ID
    ));
    {
        let guard = fixture.state.inner.lock().expect("lock");
        assert_eq!(guard.fleet, crate::state::FleetEnrollment::Unenrolled);
        assert_eq!(guard.kill_switch, KillSwitchState::Inactive);
        assert!(guard.org_intel_packs.is_empty());
        assert!(guard.org_intel_watermarks.is_empty());
        let pack_ids: Vec<&str> = guard.packs.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(pack_ids, ["pack-local-custom"]);
        let grant_ids: Vec<&str> = guard.grants.iter().map(|g| g.grant_id.as_str()).collect();
        assert_eq!(
            grant_ids,
            [
                "gr-local-owned",
                &format!("{}kept-1", grdr_model::Grant::LOCAL_APPROVAL_PREFIX)
            ]
        );
        assert!(
            !guard
                .floor
                .doc
                .rules
                .iter()
                .any(|r| r.rule_id == "org.custom.block-curl"),
            "org rules must be shed from compiled floor"
        );
        assert!(
            guard
                .floor
                .doc
                .rules
                .iter()
                .any(|r| r.rule_id == "local.protect.secret"),
            "local-signed pack rules must remain in compiled floor"
        );
    }

    let reopened = DaemonState::initialize(
        fixture.base.join("data"),
        fixture.base.join("state"),
        InstallProfile::User,
    )
    .expect("reopen daemon state");
    let guard = reopened.inner.lock().expect("lock");
    let pack_ids: Vec<&str> = guard.packs.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(pack_ids, ["pack-local-custom"]);
    assert!(!guard.grants.iter().any(|g| g.grant_id == "gr-org-1"));
    assert_eq!(guard.kill_switch, KillSwitchState::Inactive);
    assert!(
        !guard
            .floor
            .doc
            .rules
            .iter()
            .any(|r| r.rule_id == "org.custom.block-curl")
    );
}

#[test]
fn released_machine_sheds_org_packs_grants_and_kill_switch_while_preserving_local_protection() {
    let fixture = Fixture::new("released-sheds-org");
    fixture.seed(&enrolled_record(SERVER));
    let now = crate::state::now_wall();
    let org_freeze = grdr_model::KillSwitchState::Frozen {
        scope: grdr_model::KillScope::Organisation,
        target_id: "*".into(),
        reason: "org freeze".into(),
        issued_at: now,
        expires_at: now
            .checked_add(jiff::SignedDuration::from_hours(1))
            .expect("exp"),
    };
    seed_mixed_org_and_local_policy(&fixture, org_freeze);

    fixture.server_says(DeviceAdmission::Released);
    drive(&fixture.state);

    assert_org_state_shed_and_local_kept(&fixture);
}

#[test]
fn forced_leave_sheds_org_state_and_clears_join_even_on_early_return() {
    // 1. Enrolled record with unreachable server.
    let fixture = Fixture::new("force-sheds-org");
    fixture.seed(&enrolled_record(SERVER));
    let now = crate::state::now_wall();
    let org_kill = grdr_model::KillSwitchState::Killed {
        scope: grdr_model::KillScope::Organisation,
        target_id: "*".into(),
        reason: "org kill".into(),
        issued_at: now,
    };
    seed_mixed_org_and_local_policy(&fixture, org_kill.clone());
    {
        let mut guard = fixture.state.inner.lock().expect("lock");
        guard.join = Some(JoinAttempt {
            progress: JoinProgress::Pending {
                attempt: 1,
                server_url: SERVER.into(),
            },
            started_at: now,
            deadline_ms: 0,
            next_checkin_ms: 0,
        });
        guard.server_enrolment = ServerEnrolment::Applied(terms(DeviceAdmission::Admitted));
    }

    let forced = fixture.leave(true);
    assert!(!refused(&forced), "{}", forced.message);
    assert_eq!(
        fixture.state.inner.lock().expect("lock").server_enrolment,
        ServerEnrolment::Unknown
    );
    assert_org_state_shed_and_local_kept(&fixture);

    // 2. Edited record after restart hitting early-return leave_locally branch.
    let edited = Fixture::new("force-edited-early");
    edited.seed(&enrolled_record(SERVER));
    seed_mixed_org_and_local_policy(&edited, org_kill);
    edited.edit_by_hand("fleet.example.test", "attacker.example.test");
    edited.restart();
    {
        let mut guard = edited.state.inner.lock().expect("lock");
        guard.join = Some(JoinAttempt {
            progress: JoinProgress::Pending {
                attempt: 2,
                server_url: SERVER.into(),
            },
            started_at: now,
            deadline_ms: 0,
            next_checkin_ms: 0,
        });
        guard.server_enrolment = ServerEnrolment::Unapplied(terms(DeviceAdmission::Admitted));
    }

    let forced_early = edited.leave(true);
    assert!(!refused(&forced_early), "{}", forced_early.message);
    assert_eq!(
        edited.state.inner.lock().expect("lock").server_enrolment,
        ServerEnrolment::Unknown
    );
    assert_org_state_shed_and_local_kept(&edited);
}

fn epoch_counter_path(fixture: &Fixture) -> PathBuf {
    fixture
        .base
        .join("data")
        .join("snapshot-store")
        .join("store.epoch")
}

fn assert_org_policy_retained(fixture: &Fixture) {
    let guard = fixture.state.inner.lock().expect("lock");
    assert_eq!(guard.fleet, crate::state::FleetEnrollment::Enrolled);
    assert_ne!(guard.kill_switch, grdr_model::KillSwitchState::Inactive);
    assert!(guard.packs.iter().any(|p| p.id == "pack-org-custom"));
    assert!(guard.grants.iter().any(|g| g.grant_id == "gr-org-1"));
    assert!(
        guard
            .floor
            .doc
            .rules
            .iter()
            .any(|r| r.rule_id == "org.custom.block-curl"),
        "org rules must stay in compiled floor until shedding succeeds"
    );
}

#[test]
fn release_keeps_enrolled_record_when_bundle_prepare_fails_and_recovers_on_retry() {
    let fixture = Fixture::new("release-prepare-fail");
    fixture.seed(&enrolled_record(SERVER));
    let now = crate::state::now_wall();
    let org_freeze = grdr_model::KillSwitchState::Frozen {
        scope: grdr_model::KillScope::Organisation,
        target_id: "*".into(),
        reason: "org freeze".into(),
        issued_at: now,
        expires_at: now
            .checked_add(jiff::SignedDuration::from_hours(1))
            .expect("exp"),
    };
    seed_mixed_org_and_local_policy(&fixture, org_freeze);

    let epoch_path = epoch_counter_path(&fixture);
    let saved_epoch = std::fs::read(&epoch_path).expect("read epoch");
    std::fs::write(&epoch_path, b"corrupt\n").expect("corrupt epoch");

    fixture.server_says(DeviceAdmission::Released);
    drive(&fixture.state);

    assert!(
        matches!(
            fixture.record(),
            Some(DeviceLifecycleState::Enrolled { .. })
        ),
        "enrolment-state.json must not move to Standalone if shedding failed"
    );
    assert!(matches!(
        fixture.state.inner.lock().expect("lock").server_enrolment,
        ServerEnrolment::Unapplied(_)
    ));
    assert_org_policy_retained(&fixture);

    std::fs::write(&epoch_path, saved_epoch).expect("restore epoch");
    drive(&fixture.state);
    assert_org_state_shed_and_local_kept(&fixture);
}

#[test]
fn forced_leave_keeps_enrolled_record_when_bundle_prepare_fails_and_recovers_on_retry() {
    let fixture = Fixture::new("force-prepare-fail");
    fixture.seed(&enrolled_record(SERVER));
    let now = crate::state::now_wall();
    let org_kill = grdr_model::KillSwitchState::Killed {
        scope: grdr_model::KillScope::Organisation,
        target_id: "*".into(),
        reason: "org kill".into(),
        issued_at: now,
    };
    seed_mixed_org_and_local_policy(&fixture, org_kill);
    {
        let mut guard = fixture.state.inner.lock().expect("lock");
        guard.join = Some(JoinAttempt {
            progress: JoinProgress::Pending {
                attempt: 1,
                server_url: SERVER.into(),
            },
            started_at: now,
            deadline_ms: 0,
            next_checkin_ms: 0,
        });
        guard.server_enrolment = ServerEnrolment::Applied(terms(DeviceAdmission::Admitted));
    }

    let epoch_path = epoch_counter_path(&fixture);
    let saved_epoch = std::fs::read(&epoch_path).expect("read epoch");
    std::fs::write(&epoch_path, b"corrupt\n").expect("corrupt epoch");

    let failed = fixture.leave(true);
    assert!(
        refused(&failed),
        "forced leave must report shedding failure"
    );
    assert_eq!(failed.error_code, CODE_STATE);
    assert!(
        matches!(
            fixture.record(),
            Some(DeviceLifecycleState::Enrolled { .. })
        ),
        "enrolment-state.json must remain Enrolled on shedding failure"
    );
    {
        let guard = fixture.state.inner.lock().expect("lock");
        assert!(guard.join.is_some());
        assert!(matches!(
            guard.server_enrolment,
            ServerEnrolment::Applied(_)
        ));
    }
    assert_org_policy_retained(&fixture);

    std::fs::write(&epoch_path, saved_epoch).expect("restore epoch");
    let retried = fixture.leave(true);
    assert!(!refused(&retried), "{}", retried.message);
    assert_eq!(
        fixture.state.inner.lock().expect("lock").server_enrolment,
        ServerEnrolment::Unknown
    );
    assert_org_state_shed_and_local_kept(&fixture);
}

#[test]
fn forced_leave_when_already_standalone_sheds_lingering_org_policy() {
    let fixture = Fixture::new("standalone-lingering-org");
    fixture.seed(&enrolled_record(SERVER));
    let now = crate::state::now_wall();
    let org_kill = grdr_model::KillSwitchState::Killed {
        scope: grdr_model::KillScope::Organisation,
        target_id: "*".into(),
        reason: "org kill".into(),
        issued_at: now,
    };
    seed_mixed_org_and_local_policy(&fixture, org_kill);
    {
        let mut guard = fixture.state.inner.lock().expect("lock");
        guard.join = Some(JoinAttempt {
            progress: JoinProgress::Pending {
                attempt: 1,
                server_url: SERVER.into(),
            },
            started_at: now,
            deadline_ms: 0,
            next_checkin_ms: 0,
        });
        guard.server_enrolment = ServerEnrolment::Applied(terms(DeviceAdmission::Released));
    }
    let standalone_local = DeviceLifecycleState::Standalone {
        profile: InstallProfile::User,
        capture_level: CaptureLevel::Metadata,
        local_org_id: LOCAL_ORG_ID.into(),
        history_preserved_entries: 0,
        updated_at: now,
    };
    fixture.seed(&standalone_local);

    let forced = fixture.leave(true);
    assert!(!refused(&forced), "{}", forced.message);
    assert_eq!(
        fixture.state.inner.lock().expect("lock").server_enrolment,
        ServerEnrolment::Unknown
    );
    assert_org_state_shed_and_local_kept(&fixture);
}

#[test]
fn device_scoped_freeze_is_detected_and_shed_when_standalone() {
    let fixture = Fixture::new("device-freeze-standalone");
    let now = crate::state::now_wall();
    let standalone_local = DeviceLifecycleState::Standalone {
        profile: InstallProfile::User,
        capture_level: CaptureLevel::Metadata,
        local_org_id: LOCAL_ORG_ID.into(),
        history_preserved_entries: 0,
        updated_at: now,
    };
    fixture.seed(&standalone_local);
    {
        let mut guard = fixture.state.inner.lock().expect("lock");
        guard.kill_switch = grdr_model::KillSwitchState::Frozen {
            scope: grdr_model::KillScope::Device,
            target_id: "*".into(),
            reason: "device freeze".into(),
            issued_at: now,
            expires_at: now
                .checked_add(jiff::SignedDuration::from_hours(1))
                .expect("exp"),
        };
    }
    assert!(
        crate::enrol_shed::has_non_local_policy_for_standalone(&fixture.state),
        "device-scoped freeze must be treated as non-local policy"
    );
    let forced = fixture.leave(true);
    assert!(!refused(&forced), "{}", forced.message);
    assert_eq!(
        fixture.state.inner.lock().expect("lock").kill_switch,
        grdr_model::KillSwitchState::Inactive
    );
    assert!(!crate::enrol_shed::has_non_local_policy_for_standalone(
        &fixture.state
    ));
}

#[test]
fn forced_leave_retry_cleans_leftover_enrolment_key_after_standalone_write() {
    let fixture = Fixture::new("leave-retry-key-removal");
    fixture.seed(&enrolled_record(SERVER));
    let now = crate::state::now_wall();
    let org_freeze = grdr_model::KillSwitchState::Frozen {
        scope: grdr_model::KillScope::Device,
        target_id: "*".into(),
        reason: "device freeze".into(),
        issued_at: now,
        expires_at: now
            .checked_add(jiff::SignedDuration::from_hours(1))
            .expect("exp"),
    };
    seed_mixed_org_and_local_policy(&fixture, org_freeze);
    {
        let mut guard = fixture.state.inner.lock().expect("lock");
        guard.join = Some(JoinAttempt {
            progress: JoinProgress::Pending {
                attempt: 1,
                server_url: SERVER.into(),
            },
            started_at: now,
            deadline_ms: 0,
            next_checkin_ms: 0,
        });
        guard.server_enrolment = ServerEnrolment::Applied(terms(DeviceAdmission::Admitted));
    }
    std::fs::create_dir_all(fixture.base.join("data")).expect("data dir");
    std::fs::create_dir(fixture.key_file()).expect("block key removal with dir");

    let first = fixture.leave(true);
    assert!(refused(&first), "blocking key removal must fail leave");
    assert_eq!(first.error_code, CODE_STATE);
    assert!(matches!(
        fixture.record(),
        Some(DeviceLifecycleState::Standalone { .. })
    ));
    {
        let mut guard = fixture.state.inner.lock().expect("lock");
        assert!(guard.join.is_some());
        assert!(matches!(
            guard.server_enrolment,
            ServerEnrolment::Applied(_)
        ));
        guard.join = None;
        guard.server_enrolment = ServerEnrolment::Unknown;
    }

    std::fs::remove_dir(fixture.key_file()).expect("remove blocking dir");
    crate::enrol_files::write_enrolment_key(
        &fixture.base.join("data"),
        crate::dir_guard::DirTrust::UserOwned,
        &crate::uplink_transport::EnrolmentAuth {
            server_url: Some(SERVER.into()),
            deployment_id: Some("dep-test".into()),
            enroll_token: Some(KEY.into()),
        },
    )
    .expect("write leftover key");
    assert!(fixture.key_file().exists());

    let retried = fixture.leave(true);
    assert!(!refused(&retried), "{}", retried.message);
    assert!(!fixture.key_file().exists());
    assert_org_policy_and_floor_shed(&fixture);
}

#[test]
fn apply_server_terms_released_during_enrolling_rolls_back_and_retries_shed_failure() {
    let fixture = Fixture::new("released-enrolling-retry");
    let now = crate::state::now_wall();
    let enrolling = DeviceLifecycleState::Enrolling {
        server_url: SERVER.into(),
        profile: InstallProfile::User,
        capture_level: CaptureLevel::Metadata,
        local_org_alias: LOCAL_ORG_ID.into(),
        backfill_audit: false,
        history_preserved_entries: 0,
        started_at: now,
        deadline: now
            .checked_add(jiff::SignedDuration::from_hours(1))
            .expect("deadline"),
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        previous: None,
        fleet_trust: Box::new(fleet_trust()),
    };
    fixture.seed(&enrolling);
    fixture.restart();
    let org_freeze = grdr_model::KillSwitchState::Frozen {
        scope: grdr_model::KillScope::Device,
        target_id: "*".into(),
        reason: "device freeze".into(),
        issued_at: now,
        expires_at: now
            .checked_add(jiff::SignedDuration::from_hours(1))
            .expect("exp"),
    };
    seed_mixed_org_and_local_policy(&fixture, org_freeze);
    fixture.server_says(DeviceAdmission::Released);

    let epoch_path = epoch_counter_path(&fixture);
    let saved_epoch = std::fs::read(&epoch_path).expect("read epoch");
    std::fs::write(&epoch_path, b"corrupt\n").expect("corrupt epoch");

    let failed = crate::enrol_settle::apply_server_terms(&fixture.state);
    assert!(failed.is_err(), "shedding failure must surface error");
    assert!(
        fixture.record().is_none(),
        "released enrolling record without prior record must roll back to None"
    );
    assert!(matches!(
        fixture.state.inner.lock().expect("lock").server_enrolment,
        ServerEnrolment::Unapplied(_)
    ));
    assert_org_policy_retained(&fixture);

    std::fs::write(&epoch_path, saved_epoch).expect("restore epoch");
    drive(&fixture.state);
    assert!(matches!(
        fixture.state.inner.lock().expect("lock").server_enrolment,
        ServerEnrolment::Applied(_)
    ));
    assert!(!crate::enrol_shed::has_non_local_policy_for_standalone(
        &fixture.state
    ));
}

#[test]
fn rejoin_released_after_enrolled_transitions_to_standalone_and_sheds_org_policy() {
    let fixture = Fixture::new("rejoin-released-enrolled");
    fixture.seed(&enrolled_record(SERVER));
    let now = crate::state::now_wall();
    let org_kill = grdr_model::KillSwitchState::Killed {
        scope: grdr_model::KillScope::Organisation,
        target_id: "*".into(),
        reason: "org kill".into(),
        issued_at: now,
    };
    seed_mixed_org_and_local_policy(&fixture, org_kill);

    assert!(!refused(&fixture.join(SERVER)));
    fixture.server_says(DeviceAdmission::Released);
    drive(&fixture.state);

    assert!(matches!(
        fixture.progress(),
        Some(JoinProgress::Failed {
            ref code,
            server_admitted: false,
            ..
        }) if code == CODE_JOIN_REFUSED
    ));
    assert!(
        matches!(
            fixture.record(),
            Some(DeviceLifecycleState::Standalone { ref local_org_id, .. }) if local_org_id == LOCAL_ORG_ID
        ),
        "releasing during a re-join from Enrolled must settle to Standalone"
    );
    assert!(matches!(
        fixture.state.inner.lock().expect("lock").server_enrolment,
        ServerEnrolment::Applied(ref held) if held.admission == DeviceAdmission::Released
    ));
    assert!(!fixture.key_file().exists());
    assert_org_policy_and_floor_shed(&fixture);
}

#[test]
fn join_refuses_malformed_deployment_root_fingerprint() {
    let fixture = Fixture::new("bad-root-fp");
    let valid_fp = format!("fp_{}", "0a".repeat(32));
    for bad in [
        "",
        "   ",
        &format!(" {valid_fp}"),
        &format!("{valid_fp} "),
        "not-a-fp",
    ] {
        let payload = serde_json::to_vec(&JoinRequest {
            server_url: SERVER.into(),
            enrol_token: KEY.into(),
            backfill_audit: false,
            project_root_fingerprint: None,
            deployment_root_fingerprint: Some(bad.to_owned()),
            fleet_trust: fleet_trust(),
        })
        .expect("payload");
        let resp = fixture.send(LocalCommandKind::Join, payload, LocalAccess::Privileged);
        assert_eq!(resp.error_code, CODE_ENROLMENT, "{bad:?}: {}", resp.message);
    }
}

#[test]
fn rejoin_refuses_dropping_pinned_deployment_root_fingerprint_without_leave() {
    let fixture = Fixture::new("drop-root-fp");
    let fp = format!("fp_{}", "0a".repeat(32));
    let mut enrolled = enrolled_record(SERVER);
    if let DeviceLifecycleState::Enrolled {
        deployment_root_fingerprint,
        ..
    } = &mut enrolled
    {
        *deployment_root_fingerprint = Some(fp.clone());
    }
    fixture.seed(&enrolled);
    let resp = fixture.join(SERVER);
    assert_eq!(
        resp.error_code,
        crate::enrol_join::CODE_JOIN_CONFLICT,
        "{}",
        resp.message
    );
    assert_eq!(
        fixture
            .record()
            .as_ref()
            .and_then(crate::fleet_root::record_deployment_root_fp),
        Some(fp.as_str())
    );

    let other_fp = format!("fp_{}", "0b".repeat(32));
    let swap_payload = serde_json::to_vec(&JoinRequest {
        server_url: SERVER.into(),
        enrol_token: KEY.into(),
        backfill_audit: false,
        project_root_fingerprint: None,
        deployment_root_fingerprint: Some(other_fp),
        fleet_trust: fleet_trust(),
    })
    .expect("swap payload");
    let swap_resp = fixture.send(
        LocalCommandKind::Join,
        swap_payload,
        LocalAccess::Privileged,
    );
    assert_eq!(
        swap_resp.error_code,
        crate::enrol_join::CODE_JOIN_CONFLICT,
        "{}",
        swap_resp.message
    );
    assert_eq!(
        fixture
            .record()
            .as_ref()
            .and_then(crate::fleet_root::record_deployment_root_fp),
        Some(fp.as_str())
    );
}

#[test]
fn settling_enrolling_without_root_fp_preserves_previous_enrolled_root_fp() {
    let fixture = Fixture::new("preserve-root-fp");
    let fp = format!("fp_{}", "0a".repeat(32));
    let mut previous = enrolled_record(SERVER);
    if let DeviceLifecycleState::Enrolled {
        deployment_root_fingerprint,
        ..
    } = &mut previous
    {
        *deployment_root_fingerprint = Some(fp.clone());
    }
    let now = crate::state::now_wall();
    let enrolling = DeviceLifecycleState::Enrolling {
        server_url: SERVER.into(),
        profile: InstallProfile::User,
        capture_level: CaptureLevel::Metadata,
        local_org_alias: LOCAL_ORG_ID.into(),
        backfill_audit: false,
        history_preserved_entries: 0,
        started_at: now,
        deadline: now
            .checked_add(jiff::SignedDuration::from_hours(1))
            .expect("deadline"),
        project_root_fingerprint: None,
        deployment_root_fingerprint: None,
        previous: Some(Box::new(previous)),
        fleet_trust: Box::new(fleet_trust()),
    };
    fixture.seed(&enrolling);
    fixture.restart();
    fixture.server_says(DeviceAdmission::Admitted);
    drive(&fixture.state);
    assert_eq!(
        fixture
            .record()
            .as_ref()
            .and_then(crate::fleet_root::record_deployment_root_fp),
        Some(fp.as_str()),
        "settling an Enrolling record must retain the previous pinned deployment root"
    );
}
