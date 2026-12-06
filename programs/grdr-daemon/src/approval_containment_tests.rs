// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A contained (AppContainer or Low integrity) caller never sees, answers, spends, evicts or
//! freezes a local approval its account's standard callers own.

use std::path::PathBuf;

use grdr_crypto::approver_test_keys::TestApproverKey;
use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_model::{
    ActionClass, ApprovalGrade, ApprovalState, InstallProfile, LocalApproval, LocalClickApproval,
    Mode, PolicyPack, PolicyRule, RuleMatch,
};
use grdr_store_local::StoredContainment;
use grdr_wire::approval_frames::{AnswerApprovalFrame, GetApprovalFrame};
use grdr_wire::floor_bin::{FloorMatchKind, FloorRuleRecord};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    ApprovalAnswer, DecideRequestFrame, DecideVerdictFrame, EngineResultFrame, LocalCommandKind,
    LocalRequestFrame, LocalResponseFrame, WireActionClass, WireControlPoint, WireVerdict,
};
use jiff::{SignedDuration, Timestamp};

use crate::approval_streaks::{frozen, refresh_expired};
use crate::approvals::tests::{eligible_grants, prove, queue};
use crate::approvals::{grant_visible, matches_grant};
use crate::decision::ApprovalRequirement;
use crate::receipt_audit::now_wall_checked;
use crate::state::{CallerPrincipal, DaemonData, DaemonState, DecisionOrigin};
use crate::types::Containment;

const RULE_ID: &str = "local.contained";
const NOT_FOUND: &str = "Approval request not found.";

/// A private test directory, removed when the test ends.
struct TempBase(PathBuf);

struct Fixture {
    base: TempBase,
    state: DaemonState,
    key: TestApproverKey,
    standard: CallerPrincipal,
    contained: CallerPrincipal,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let base = TempBase(crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-approval-{tag}-{}",
            uuid::Uuid::now_v7().simple()
        )));
        let state = Self::open(&base.0);
        let standard = CallerPrincipal {
            uid: Some(501),
            windows_sid: Some("S-1-5-21-7-8-9-501".to_owned()),
            containment: Containment::Standard,
        };
        let contained = CallerPrincipal {
            containment: Containment::Contained,
            ..standard.clone()
        };
        let key = {
            let mut data = state.inner.lock().unwrap();
            data.floor.doc.rules.push(FloorRuleRecord {
                action_class: FastActionClass::FileRead,
                verdict: FastVerdict::StepUp,
                match_kind: FloorMatchKind::Prefix,
                rule_id: RULE_ID.to_owned(),
                pattern: "/work/".to_owned(),
                agents: vec![],
            });
            data.packs.push(review_pack());
            crate::approval_ops::tests::install_approver(&mut data, ApprovalGrade::G1)
        };
        Self {
            base,
            state,
            key,
            standard,
            contained,
        }
    }

    fn open(base: &std::path::Path) -> DaemonState {
        DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
            .unwrap()
    }

    fn call(
        &self,
        kind: LocalCommandKind,
        payload: Vec<u8>,
        caller: &CallerPrincipal,
    ) -> LocalResponseFrame {
        crate::local_dispatch::dispatch_local_command(
            &LocalRequestFrame {
                kind: kind as i32,
                payload,
                ..LocalRequestFrame::default()
            },
            &self.state,
            true,
            caller,
        )
    }

    fn waiting(&self, caller: &CallerPrincipal) -> Vec<String> {
        let reply = self.call(LocalCommandKind::ListApprovals, vec![], caller);
        assert!(reply.ok);
        serde_json::from_slice::<Vec<LocalApproval>>(&reply.payload)
            .unwrap()
            .into_iter()
            .map(|approval| approval.request.id)
            .collect()
    }

    /// Proves and answers `id` as `caller` through the local command path.
    fn approve(
        &self,
        id: &str,
        target: &str,
        caller: &CallerPrincipal,
        now: Timestamp,
    ) -> LocalResponseFrame {
        let proof = {
            let mut data = self.state.inner.lock().unwrap();
            prove(&mut data, id, caller, target, &self.key, now)
        };
        self.call(
            LocalCommandKind::AnswerApproval,
            AnswerApprovalFrame::request_payload_with_proof(
                id.to_owned(),
                ApprovalAnswer::ApproveOnce,
                serde_json::to_vec(&proof).unwrap(),
            ),
            caller,
        )
    }
}

impl Drop for TempBase {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn review_pack() -> PolicyPack {
    PolicyPack {
        id: "local.contained".into(),
        name: "Contained".into(),
        description: String::new(),
        version: "1".into(),
        channel: "local".into(),
        rules: vec![PolicyRule {
            id: RULE_ID.into(),
            title: "Contained review".into(),
            description: String::new(),
            mode: Mode::Ask,
            min_grade: ApprovalGrade::G0,
            enabled: true,
            locked: false,
            matcher: RuleMatch {
                action_classes: vec![ActionClass::FileRead],
                target_prefixes: vec!["/work/".into()],
                target_contains: vec![],
                agents: vec![],
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: String::new(),
            cedar: None,
        }],
        key_id: None,
        signature: None,
    }
}

fn read(session_id: &str, target: &str) -> DecideRequestFrame {
    DecideRequestFrame {
        request_id: format!("req-{}", uuid::Uuid::now_v7().simple()),
        agent: "test-agent".into(),
        session_id: session_id.into(),
        target: target.into(),
        control_point: WireControlPoint::Hook as i32,
        action_class: WireActionClass::FileRead as i32,
        ..Default::default()
    }
}

fn verdict() -> DecideVerdictFrame {
    DecideVerdictFrame {
        rule_id: RULE_ID.into(),
        receipt_id: "rcp-c".into(),
        ..Default::default()
    }
}

fn requirement() -> ApprovalRequirement {
    ApprovalRequirement {
        min_grade: Some(ApprovalGrade::G0),
        policy_context: Some("d".repeat(64)),
        ..Default::default()
    }
}

fn enqueue(
    data: &mut DaemonData,
    req: &DecideRequestFrame,
    caller: &CallerPrincipal,
    at: Timestamp,
) -> String {
    queue(data, req, &verdict(), caller, requirement(), at)
        .unwrap()
        .request
        .id
}

fn entry_state(data: &DaemonData, id: &str) -> Option<(ApprovalState, LocalClickApproval)> {
    data.approvals
        .iter()
        .find(|entry| entry.approval.request.id == id)
        .map(|entry| {
            (
                entry.approval.request.state.clone(),
                entry.approval.click_approval,
            )
        })
}

fn is_pending(data: &DaemonData, id: &str) -> bool {
    matches!(
        entry_state(data, id),
        Some((ApprovalState::Pending { .. }, _))
    )
}

fn ttl_ago(now: Timestamp) -> Timestamp {
    let ttl = embedded_limits().unwrap().local_approval_ttl_s;
    now.checked_sub(SignedDuration::from_secs(i64::try_from(ttl).unwrap()))
        .unwrap()
}

#[test]
fn contained_callers_never_see_answer_or_spend_a_standard_owners_approval() {
    let fx = Fixture::new("contained-spend");
    let (standard, contained) = (&fx.standard, &fx.contained);
    let req = read("sess-c", "/work/c.txt");
    let now = now_wall_checked().unwrap();
    let (standard_id, contained_id) = {
        let mut data = fx.state.inner.lock().unwrap();
        let standard_id = enqueue(&mut data, &req, standard, now);
        // A contained retry of the same action queues its own request.
        let contained_id = enqueue(&mut data, &req, contained, now);
        assert_ne!(contained_id, standard_id);
        assert!(is_pending(&data, &standard_id));
        // A standard retry reuses its own request, never the contained one.
        assert_eq!(enqueue(&mut data, &req, standard, now), standard_id);
        assert!(is_pending(&data, &contained_id));
        (standard_id, contained_id)
    };

    assert_eq!(fx.waiting(contained), vec![contained_id.clone()]);
    assert_eq!(fx.waiting(standard).len(), 2);
    for kind in [
        LocalCommandKind::GetApproval,
        LocalCommandKind::PrepareQueuedApproval,
    ] {
        let reply = fx.call(
            kind,
            GetApprovalFrame::request_payload(standard_id.clone()),
            contained,
        );
        assert!(!reply.ok);
        assert!(
            reply.message.contains(NOT_FOUND),
            "{kind:?}: {}",
            reply.message
        );
        assert!(reply.payload.is_empty());
    }
    let deny = fx.call(
        LocalCommandKind::AnswerApproval,
        AnswerApprovalFrame::request_payload(standard_id.clone(), ApprovalAnswer::Deny),
        contained,
    );
    assert!(deny.message.contains(NOT_FOUND), "{}", deny.message);
    assert!(is_pending(&fx.state.inner.lock().unwrap(), &standard_id));

    assert!(fx.approve(&standard_id, &req.target, standard, now).ok);
    {
        let data = fx.state.inner.lock().unwrap();
        let now = now_wall_checked().unwrap();
        let interactive = DecisionOrigin::Interactive;
        assert!(matches_grant(
            &data,
            &standard_id,
            &req,
            standard,
            interactive
        ));
        assert!(!matches_grant(
            &data,
            &standard_id,
            &req,
            contained,
            interactive
        ));
        assert!(grant_visible(&data, &standard_id, standard));
        assert!(!grant_visible(&data, &standard_id, contained));
        assert!(eligible_grants(&data, &req, contained, now, interactive).is_empty());
        assert_eq!(
            eligible_grants(&data, &req, standard, now, interactive),
            vec![standard_id.clone()]
        );
    }

    // A contained owner's approval stays usable by that contained caller and by its account.
    assert!(fx.approve(&contained_id, &req.target, contained, now).ok);
    let data = fx.state.inner.lock().unwrap();
    let now = now_wall_checked().unwrap();
    let interactive = DecisionOrigin::Interactive;
    assert!(matches_grant(
        &data,
        &contained_id,
        &req,
        contained,
        interactive
    ));
    assert!(matches_grant(
        &data,
        &contained_id,
        &req,
        standard,
        interactive
    ));
    assert!(grant_visible(&data, &contained_id, contained));
    assert_eq!(
        eligible_grants(&data, &req, contained, now, interactive),
        vec![contained_id]
    );
}

#[test]
fn contained_decision_never_consumes_a_standard_owners_approval() {
    let fx = Fixture::new("contained-decide");
    let (standard, contained) = (&fx.standard, &fx.contained);
    let req = read("sess-d", "/work/d.txt");
    let now = now_wall_checked().unwrap();
    let id = enqueue(&mut fx.state.inner.lock().unwrap(), &req, standard, now);
    assert!(fx.approve(&id, &req.target, standard, now).ok);
    let remaining = |data: &DaemonData| {
        data.grants
            .iter()
            .find(|grant| grant.grant_id == id)
            .and_then(|grant| grant.remaining_uses)
    };

    let decided = fx.state.decide_request(&req, Some(contained)).unwrap();
    assert_ne!(decided.verdict, WireVerdict::Allow as i32);
    let mut data = fx.state.inner.lock().unwrap();
    assert_eq!(remaining(&data), Some(1));
    let now = now_wall_checked().unwrap();

    // An engine reply that names the Grant for the contained caller is refused too.
    let claim = || {
        Ok(EngineResultFrame {
            verdict: WireVerdict::Allow as i32,
            rule_id: RULE_ID.to_owned(),
            consumed_grant_ids: vec![id.clone()],
            ..Default::default()
        })
    };
    let resolve = |data: &mut DaemonData, caller| {
        crate::decision_outcome::resolve_outcome(
            data,
            &req,
            None,
            claim(),
            now,
            DecisionOrigin::Interactive,
            Some(caller),
        )
    };
    let foreign = resolve(&mut data, contained);
    assert_ne!(foreign.verdict, WireVerdict::Allow);
    assert!(foreign.consumed_grant_ids.is_empty());
    assert_eq!(remaining(&data), Some(1));

    // The standard retry still spends it.
    let owned = resolve(&mut data, standard);
    assert_eq!(owned.verdict, WireVerdict::Allow);
    assert_eq!(owned.consumed_grant_ids, vec![id.clone()]);
}

#[test]
fn contained_flood_never_evicts_a_standard_owners_pending_request() {
    let fx = Fixture::new("contained-evict");
    let (standard, contained) = (&fx.standard, &fx.contained);
    let queue_max = embedded_limits().unwrap().local_approval_queue_max;
    let now = now_wall_checked().unwrap();
    let mut data = fx.state.inner.lock().unwrap();
    let standard_id = enqueue(&mut data, &read("sess-e", "/work/e.txt"), standard, now);

    // Past the per-session cap in the standard owner's session.
    for i in 0..queue_max {
        enqueue(
            &mut data,
            &read("sess-e", &format!("/work/flood-{i}.txt")),
            contained,
            now,
        );
    }
    assert!(is_pending(&data, &standard_id));
    // Past the whole queue across sessions.
    for i in 0..queue_max.saturating_add(16) {
        let req = read(&format!("sess-flood-{i}"), &format!("/work/wide-{i}.txt"));
        enqueue(&mut data, &req, contained, now);
    }
    assert!(is_pending(&data, &standard_id));
}

#[test]
fn contained_unanswered_requests_never_freeze_the_standard_session() {
    let fx = Fixture::new("contained-freeze");
    let (standard, contained) = (&fx.standard, &fx.contained);
    let now = now_wall_checked().unwrap();
    let earlier = ttl_ago(now);
    let req = read("sess-f", "/work/f.txt");
    let standard_id = {
        let mut data = fx.state.inner.lock().unwrap();
        for i in 0..grdr_model::APPROVAL_STREAK_LIMIT {
            enqueue(
                &mut data,
                &read("sess-f", &format!("/work/ignored-{i}.txt")),
                contained,
                earlier,
            );
        }
        refresh_expired(&mut data, now).unwrap();
        assert!(frozen(&data, contained, "sess-f", now));
        assert!(!frozen(&data, standard, "sess-f", now));
        let id = enqueue(&mut data, &req, standard, now);
        assert_eq!(
            entry_state(&data, &id).map(|(_, click)| click),
            Some(LocalClickApproval::RequiresUserPresence)
        );
        id
    };
    let answered = fx.approve(&standard_id, &req.target, standard, now);
    assert!(answered.ok, "{}", answered.message);

    // A frozen standard session freezes its contained callers too.
    let mut data = fx.state.inner.lock().unwrap();
    for i in 0..grdr_model::APPROVAL_STREAK_LIMIT {
        enqueue(
            &mut data,
            &read("sess-g", &format!("/work/denied-{i}.txt")),
            standard,
            earlier,
        );
    }
    refresh_expired(&mut data, now).unwrap();
    assert!(frozen(&data, standard, "sess-g", now));
    assert!(frozen(&data, contained, "sess-g", now));
    let contained_id = enqueue(&mut data, &read("sess-g", "/work/g.txt"), contained, now);
    assert_eq!(
        entry_state(&data, &contained_id).map(|(_, click)| click),
        Some(LocalClickApproval::SessionFrozen)
    );
}

#[test]
fn a_contained_owner_survives_a_restart_and_manual_grants_follow_the_same_rule() {
    let Fixture {
        base,
        state,
        standard,
        contained,
        ..
    } = Fixture::new("contained-restart");
    let (standard, contained) = (&standard, &contained);
    let now = now_wall_checked().unwrap();
    let contained_id = enqueue(
        &mut state.inner.lock().unwrap(),
        &read("sess-r", "/work/r.txt"),
        contained,
        now,
    );
    drop(state);
    let reopened = Fixture::open(&base.0);
    let mut data = reopened.inner.lock().unwrap();
    let owner = &data
        .approvals
        .iter()
        .find(|entry| entry.approval.request.id == contained_id)
        .unwrap()
        .owner;
    assert_eq!(owner.containment, StoredContainment::Contained);
    assert_eq!(owner.uid, standard.uid);

    data.local_grant_owners
        .insert("grant-manual".to_owned(), standard.clone());
    assert!(grant_visible(&data, "grant-manual", standard));
    assert!(!grant_visible(&data, "grant-manual", contained));
    data.local_grant_owners
        .insert("grant-sandboxed".to_owned(), contained.clone());
    assert!(grant_visible(&data, "grant-sandboxed", contained));
    assert!(grant_visible(&data, "grant-sandboxed", standard));
}
