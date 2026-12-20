// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! An approval grant frees only the Ask rule it names; it never lowers the floor of another rule.

use std::collections::BTreeSet;

use grdr_fastpath::FastVerdict;
use grdr_model::eval::essentials_pack;
use grdr_model::{
    ActionClass, ApprovalGrade, Grant, GrantScope, InstallProfile, KeyPurpose, Mode, PolicyPack,
    SigningKeypairExt as _,
};
use grdr_wire::messages::{
    DecideRequestFrame, EngineResultFrame, WireActionClass, WireControlPoint, WireVerdict,
};

use crate::decision_outcome::resolve_outcome;
use crate::floor_compiler::CompiledFloorCache;
use crate::grant_ops::validate_and_insert_grant;
use crate::receipt_audit::now_wall_checked;
use crate::state::{CallerPrincipal, DaemonState};
use crate::types::{Containment, DecisionOrigin};

const TARGET: &str = "/srv/never/data.db";
const ASK_RULE: &str = "ask.other";
const BLOCK_RULE: &str = "final.block";
const GRANT_ID: &str = "gr-ask-other";

fn pack_with(id: &str, rule_id: &str, mode: Mode, grade: ApprovalGrade) -> PolicyPack {
    let mut pack = essentials_pack();
    pack.id = id.to_owned();
    pack.rules.truncate(1);
    if let Some(rule) = pack.rules.first_mut() {
        rule.id = rule_id.to_owned();
        rule.mode = mode;
        rule.min_grade = grade;
        rule.enabled = true;
        rule.locked = mode == Mode::Block;
        rule.cedar = None;
        rule.matcher.action_classes = vec![ActionClass::FileWrite];
        rule.matcher.target_prefixes = vec!["/srv/never".to_owned()];
        rule.matcher.target_contains = Vec::new();
        rule.matcher.agents = Vec::new();
    }
    pack
}

fn ask_pack() -> PolicyPack {
    pack_with("pack.ask", ASK_RULE, Mode::Ask, ApprovalGrade::G1)
}

fn block_pack() -> PolicyPack {
    pack_with("pack.final", BLOCK_RULE, Mode::Block, ApprovalGrade::G2)
}

fn compile(packs: &[PolicyPack]) -> CompiledFloorCache {
    let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
        "grdr-floor-grant-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let state = DaemonState::initialize_unprivileged_for_test(
        base.join("data"),
        base.join("state"),
        InstallProfile::User,
    )
    .expect("init daemon state");
    let guard = state.inner.lock().expect("lock daemon state");
    CompiledFloorCache::compile_and_write(
        packs,
        &[],
        &BTreeSet::new(),
        false,
        guard.dir_trust,
        guard.epoch,
        1_900_000_000,
        &guard.state_dir,
        &guard.signing_key,
    )
    .expect("compile floor")
}

fn floor_verdict(floor: &CompiledFloorCache, approved: &[&str]) -> (FastVerdict, String) {
    let approved: BTreeSet<&str> = approved.iter().copied().collect();
    let (verdict, rule_id, _) = floor.evaluate_with_approvals(
        WireActionClass::FileWrite as i32,
        "claude-code",
        TARGET,
        "",
        &approved,
    );
    (verdict, rule_id)
}

#[test]
fn an_approval_for_an_unrelated_ask_rule_leaves_an_overlapping_block_row_enforced() {
    let floor = compile(&[ask_pack(), block_pack()]);
    for approved in [
        &[ASK_RULE][..],
        &[ASK_RULE, BLOCK_RULE][..],
        &[BLOCK_RULE][..],
        &[][..],
    ] {
        let (verdict, rule_id) = floor_verdict(&floor, approved);
        assert_eq!(
            (verdict, rule_id.as_str()),
            (FastVerdict::Deny, BLOCK_RULE),
            "approved {approved:?}"
        );
    }
}

#[test]
fn an_approval_frees_only_the_ask_rule_it_names() {
    let floor = compile(&[ask_pack()]);
    assert_eq!(
        floor_verdict(&floor, &[]),
        (FastVerdict::StepUp, ASK_RULE.to_owned())
    );
    assert_eq!(
        floor_verdict(&floor, &["some.other.rule"]),
        (FastVerdict::StepUp, ASK_RULE.to_owned()),
        "a grant for another rule must not free this one"
    );
    assert_eq!(floor_verdict(&floor, &[ASK_RULE]).0, FastVerdict::Allow);
}

fn engine_allows(rule_id: &str) -> EngineResultFrame {
    EngineResultFrame {
        retry_token: None,
        required_grade: None,
        approval_context: None,
        request_id: "req-floor-grant".to_owned(),
        attempt_id: "att-floor-grant".to_owned(),
        verdict: WireVerdict::Allow as i32,
        rule_id: rule_id.to_owned(),
        reason: "approved".to_owned(),
        labels: Vec::new(),
        obligations: Vec::new(),
        authored_records: Vec::new(),
        session_step: 1,
        consumed_grant_ids: vec![GRANT_ID.to_owned()],
        epoch: 1,
    }
}

#[test]
fn a_verified_grant_for_the_ask_rule_does_not_skip_the_daemon_floor_of_the_block_rule() {
    let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
        ".grdr-daemon-floor-grant-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let state = DaemonState::initialize_unprivileged_for_test(
        base.join("data"),
        base.join("state"),
        InstallProfile::Protected,
    )
    .expect("init daemon state");
    let now = now_wall_checked().expect("wall clock");
    let mut guard = state.inner.lock().expect("lock daemon state");
    guard.packs = vec![ask_pack(), block_pack()];

    let signer = grdr_crypto::SigningKeypair::generate().expect("approver key");
    guard
        .trusted_keys
        .push(signer.public_info_for(&[KeyPurpose::Grant]));
    let mut grant = Grant {
        grant_id: GRANT_ID.to_owned(),
        rule_id: ASK_RULE.to_owned(),
        session_id: "sess-floor-grant".to_owned(),
        device_id: guard.device_id.clone(),
        action_class: ActionClass::FileWrite,
        target_pattern: TARGET.to_owned(),
        scope: GrantScope::Once,
        grade: ApprovalGrade::G1,
        granted_at: now,
        expires_at: now.checked_add(jiff::SignedDuration::from_secs(300)).ok(),
        remaining_uses: Some(1),
        note: "approve the unrelated ask rule".to_owned(),
        key_id: None,
        signature: None,
    };
    signer.sign_grant(&mut grant).expect("sign grant");
    validate_and_insert_grant(&mut guard, grant, now, None).expect("insert grant");

    let request = DecideRequestFrame {
        request_id: "req-floor-grant".to_owned(),
        agent: "claude-code".to_owned(),
        control_point: WireControlPoint::Hook as i32,
        action_class: WireActionClass::FileWrite as i32,
        session_id: "sess-floor-grant".to_owned(),
        target: TARGET.to_owned(),
        tool_name: "Write".to_owned(),
        ..DecideRequestFrame::default()
    };
    let recompile = |guard: &mut crate::state::DaemonData| {
        guard.floor = CompiledFloorCache::compile_and_write(
            &guard.packs,
            &[],
            &guard.forced_deny_rule_ids,
            false,
            guard.dir_trust,
            guard.epoch,
            1_900_000_000,
            &guard.state_dir,
            &guard.signing_key,
        )
        .expect("compile floor");
    };

    let owner = CallerPrincipal {
        uid: Some(1000),
        windows_sid: Some("S-1-5-21-7-8-9-1000".to_owned()),
        containment: Containment::Standard,
        process_key: None,
        logon_session: None,
        peer_hold: None,
    };
    crate::session_owners::claim_session(&mut guard, "sess-floor-grant", &owner, now);

    recompile(&mut guard);
    let blocked = resolve_outcome(
        &mut guard,
        &request,
        None,
        Ok(engine_allows(ASK_RULE)),
        now,
        DecisionOrigin::Interactive,
        Some(&owner),
    );
    assert_eq!(blocked.verdict, WireVerdict::Block);
    assert_eq!(blocked.rule_id, BLOCK_RULE);
    assert!(blocked.consumed_grant_ids.is_empty());

    guard.packs = vec![ask_pack()];
    recompile(&mut guard);
    let allowed = resolve_outcome(
        &mut guard,
        &request,
        None,
        Ok(engine_allows(ASK_RULE)),
        now,
        DecisionOrigin::Interactive,
        Some(&owner),
    );
    assert_eq!(allowed.verdict, WireVerdict::Allow);
    assert_eq!(allowed.consumed_grant_ids, [GRANT_ID]);

    drop(guard);
    let _ = std::fs::remove_dir_all(&base);
}
