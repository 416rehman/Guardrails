// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The engine's session table keeps labelled sessions when clean sessions churn past its cap.

use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, ControlPoint, IdentityMode, InstallProfile,
    SessionLabel, Verdict,
};
use grdr_schema::limits::embedded_limits;
use jiff::Timestamp;

use super::{Engine, VerifiedBundle, essentials_pack};

const SNAP_KEY: [u8; 32] = [9u8; 32];

fn now() -> Timestamp {
    Timestamp::from_second(1_700_000_000).unwrap()
}

fn test_bundle() -> VerifiedBundle {
    let packs = vec![essentials_pack()];
    let profile = InstallProfile::User;
    let hash = VerifiedBundle::compute_bundle_hash(
        &packs,
        &[],
        IdentityMode::Named,
        profile,
        true,
        ApprovalGrade::G0,
    );
    VerifiedBundle::new_verified(
        "bundle-cap".into(),
        hash,
        "1.0.0".into(),
        packs,
        Vec::new(),
        IdentityMode::Named,
        profile,
        true,
        ApprovalGrade::G0,
        Vec::new(),
    )
    .unwrap()
}

fn engine_with_cap(cap: usize) -> Engine {
    let mut engine = Engine::load(test_bundle(), SNAP_KEY, now()).unwrap();
    engine.max_tracked_sessions = cap;
    engine
}

fn attempt(session: &str, class: ActionClass, target: &str) -> ActionAttempt {
    ActionAttempt {
        id: format!("att-{session}"),
        session_id: session.into(),
        device_id: "dev".into(),
        device_name: "host".into(),
        agent_name: "claude-code".into(),
        action_class: class,
        control_point: ControlPoint::Hook,
        target: target.into(),
        summary: target.into(),
        timestamp: now(),
        ..Default::default()
    }
}

fn record(engine: &mut Engine, session: &str, class: ActionClass, target: &str) {
    let call = attempt(session, class, target);
    engine.record_session_outcome(
        session,
        None,
        None,
        &call,
        None,
        None,
        Verdict::Allow,
        0,
        now(),
    );
}

fn holds_credential_label(engine: &Engine, session: &str) -> bool {
    engine
        .session_state(session)
        .is_some_and(|state| state.has_effective_label(SessionLabel::CredentialAccessed))
}

#[test]
fn engine_cap_comes_from_the_embedded_limits() {
    let expected = embedded_limits()
        .unwrap()
        .endpoint
        .session
        .hot_tracked_sessions;
    let engine = Engine::load(test_bundle(), SNAP_KEY, now()).unwrap();
    assert_eq!(engine.max_tracked_sessions, expected);
}

#[test]
fn clean_session_churn_past_the_cap_keeps_a_labelled_session() {
    let mut engine = engine_with_cap(3);
    record(
        &mut engine,
        "sess-taint",
        ActionClass::CredUse,
        "aws_sts_token",
    );
    assert!(holds_credential_label(&engine, "sess-taint"));

    for n in 0..10 {
        record(
            &mut engine,
            &format!("clean-{n}"),
            ActionClass::Exec,
            "echo ok",
        );
    }

    assert!(holds_credential_label(&engine, "sess-taint"));
    assert_eq!(engine.sessions.len(), 3);
    assert!(engine.session_state("clean-9").is_some());
    assert!(engine.session_state("clean-0").is_none());
}

#[test]
fn the_least_recently_used_clean_session_goes_first() {
    let mut engine = engine_with_cap(2);
    record(&mut engine, "a", ActionClass::Exec, "echo a");
    record(&mut engine, "b", ActionClass::Exec, "echo b");
    record(&mut engine, "a", ActionClass::Exec, "echo a");
    record(&mut engine, "c", ActionClass::Exec, "echo c");
    assert!(engine.session_state("a").is_some());
    assert!(engine.session_state("b").is_none());
    assert!(engine.session_state("c").is_some());
}

#[test]
fn a_table_full_of_labelled_sessions_refuses_a_new_one_and_drops_no_labels() {
    let mut engine = engine_with_cap(2);
    record(
        &mut engine,
        "taint-1",
        ActionClass::CredUse,
        "aws_sts_token",
    );
    record(&mut engine, "taint-2", ActionClass::CredUse, "gcp_token");

    assert!(!engine.allocate_session_slot("clean", now()));
    record(&mut engine, "clean", ActionClass::Exec, "echo ok");

    assert!(holds_credential_label(&engine, "taint-1"));
    assert!(holds_credential_label(&engine, "taint-2"));
    assert!(engine.session_state("clean").is_none());
}

#[test]
fn churn_past_the_configured_session_limit_keeps_a_labelled_session() {
    let cap = embedded_limits()
        .unwrap()
        .endpoint
        .session
        .hot_tracked_sessions;
    let mut engine = Engine::load(test_bundle(), SNAP_KEY, now()).unwrap();
    record(
        &mut engine,
        "sess-taint",
        ActionClass::CredUse,
        "aws_sts_token",
    );

    for n in 0..cap.saturating_add(5) {
        record(
            &mut engine,
            &format!("clean-{n}"),
            ActionClass::Exec,
            "echo ok",
        );
    }

    assert!(holds_credential_label(&engine, "sess-taint"));
    assert_eq!(engine.sessions.len(), cap);
}
