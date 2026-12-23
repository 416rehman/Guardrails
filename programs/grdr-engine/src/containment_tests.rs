// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The engine enforces exactly the scope and lifetime of each containment record it is sent,
//! with the same evaluator the daemon uses and no new check-in (issue #411).

use grdr_model::{ContainmentOrigin, ContainmentRecord, InstallProfile, KillScope, Mode};
use grdr_wire::messages::{
    BundleLoadFrame, EngineForwardFrame, WireActionClass, WireControlPoint, WireVerdict,
};
use jiff::{SignedDuration, Timestamp};

use crate::pipeline::StatelessEngine;

const DEVICE: &str = "dev-unit";
const OTHER_DEVICE: &str = "dev-other";
const EPOCH: u64 = 2;

fn at(second: i64) -> Timestamp {
    Timestamp::from_second(second).expect("timestamp")
}

fn after(start: Timestamp, seconds: i64) -> Timestamp {
    start
        .checked_add(SignedDuration::from_secs(seconds))
        .expect("timestamp")
}

fn engine_with(records: &[ContainmentRecord], now: Timestamp) -> StatelessEngine {
    let mut engine = StatelessEngine::new(
        DEVICE.into(),
        64,
        10,
        now,
        InstallProfile::Protected,
        Mode::Block,
        None,
    )
    .expect("engine");
    let containment_blobs = records
        .iter()
        .map(|record| serde_json::to_vec(record).expect("encode record"))
        .collect();
    engine
        .apply_bundle(
            &BundleLoadFrame {
                epoch: EPOCH,
                pack_blobs: Vec::new(),
                grant_blobs: Vec::new(),
                containment_blobs,
                device_max_grade: 0,
            },
            now,
        )
        .expect("bundle");
    engine
}

fn forward(id: &str, device_id: &str, session_id: &str) -> EngineForwardFrame {
    EngineForwardFrame {
        request_id: id.into(),
        attempt_id: format!("att-{id}"),
        agent: "claude-code".into(),
        control_point: WireControlPoint::Hook as i32,
        action_class: WireActionClass::FileRead as i32,
        session_id: session_id.into(),
        target: "/work/readme.md".into(),
        summary: "read".into(),
        received_mono_ms: 100,
        epoch: EPOCH,
        tool_name: "Read".into(),
        device_id: device_id.into(),
        ..EngineForwardFrame::default()
    }
}

fn freeze(scope: KillScope, target: &str, now: Timestamp, lasts_s: i64) -> ContainmentRecord {
    ContainmentRecord::freeze(
        format!("cnt-{target}"),
        ContainmentOrigin::Server,
        (scope, target.into()),
        "drill".into(),
        now,
        after(now, lasts_s),
    )
}

fn verdict(engine: &mut StatelessEngine, frame: &EngineForwardFrame, now: Timestamp) -> i32 {
    engine
        .evaluate_forward(frame, now)
        .expect("evaluated")
        .verdict
}

#[test]
fn a_session_freeze_leaves_other_sessions_and_other_devices_allowed() {
    let now = at(1_700_000_000);
    let mut engine = engine_with(&[freeze(KillScope::Session, "sess-a", now, 3_600)], now);

    assert_eq!(
        verdict(&mut engine, &forward("r1", DEVICE, "sess-a"), now),
        WireVerdict::Block as i32,
        "the frozen session is blocked"
    );
    assert_eq!(
        verdict(&mut engine, &forward("r2", DEVICE, "sess-b"), now),
        WireVerdict::Allow as i32,
        "another session on the same device is allowed"
    );
    assert_eq!(
        verdict(&mut engine, &forward("r3", OTHER_DEVICE, "sess-c"), now),
        WireVerdict::Allow as i32,
        "a session on another device is allowed"
    );
}

#[test]
fn a_device_freeze_blocks_that_device_only() {
    let now = at(1_700_000_000);
    let mut engine = engine_with(&[freeze(KillScope::Device, OTHER_DEVICE, now, 3_600)], now);
    assert_eq!(
        verdict(&mut engine, &forward("r1", OTHER_DEVICE, "sess-a"), now),
        WireVerdict::Block as i32
    );
    assert_eq!(
        verdict(&mut engine, &forward("r2", DEVICE, "sess-a"), now),
        WireVerdict::Allow as i32
    );
}

#[test]
fn a_one_minute_freeze_stops_blocking_after_its_expiry_without_a_new_check_in() {
    let now = at(1_700_000_000);
    let mut engine = engine_with(&[freeze(KillScope::Session, "sess-a", now, 60)], now);

    assert_eq!(
        verdict(
            &mut engine,
            &forward("r1", DEVICE, "sess-a"),
            after(now, 30)
        ),
        WireVerdict::Block as i32,
        "still frozen inside its minute"
    );
    assert_eq!(
        verdict(
            &mut engine,
            &forward("r2", DEVICE, "sess-a"),
            after(now, 61)
        ),
        WireVerdict::Allow as i32,
        "allowed once the minute has passed"
    );
}

#[test]
fn a_kill_holds_until_it_is_replaced() {
    let now = at(1_700_000_000);
    let kill = ContainmentRecord::kill(
        "cnt-kill".into(),
        ContainmentOrigin::Server,
        (KillScope::Device, DEVICE.into()),
        "kill".into(),
        now,
    );
    let mut engine = engine_with(&[kill], now);
    let much_later = after(now, 30 * 24 * 3_600);
    assert_eq!(
        verdict(&mut engine, &forward("r1", DEVICE, "sess-a"), much_later),
        WireVerdict::Block as i32
    );
}
