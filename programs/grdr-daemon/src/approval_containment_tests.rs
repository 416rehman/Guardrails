// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! A contained (AppContainer or Low integrity) caller never sees, answers, spends, evicts or
//! freezes a local approval its account's standard callers own.

use std::path::PathBuf;

use grdr_crypto::approver_test_keys::TestApproverKey;
use grdr_fastpath::{FastActionClass, FastVerdict};
use grdr_model::{
    ActionClass, ApprovalGrade, ApprovalState, GrantScope, InstallProfile, LocalApproval,
    LocalClickApproval, Mode, PolicyPack, PolicyRule, RuleMatch,
};
use grdr_store_local::StoredContainment;
use grdr_wire::approval::{
    ApprovalStatement, FREEZE_TARGET, ProofAlgorithm, RESUME_TARGET, SpecialActionClass,
    StatementPurpose, StepUpNote, StepUpProof, VerificationMethod, rule_id_for_class,
};
use grdr_wire::approval_frames::{
    AnswerApprovalFrame, GetApprovalFrame, QueuedApprovalChallenge, QueuedApprovalProof,
};
use grdr_wire::floor_bin::{FloorMatchKind, FloorRuleRecord};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    ApprovalAnswer, DecideRequestFrame, DecideVerdictFrame, EngineResultFrame, LocalCommandKind,
    LocalRequestFrame, LocalResponseFrame, WireActionClass, WireControlPoint, WireVerdict,
};
use jiff::{SignedDuration, Timestamp};

use crate::approval_ops::tests::{
    command_statement, has_pending_challenge, install_approver, pending_count_for,
};
use crate::approval_ops::{
    INVALID_APPROVAL, accept_command_proof, accept_grant_proof, accept_queued_proof,
    prepare_approval, prepare_challenge,
};
use crate::approval_streaks::{frozen, refresh_expired};
use crate::approvals::tests::{eligible_grants, prove, queue};
use crate::approvals::{grant_visible, matches_grant};
use crate::decision::ApprovalRequirement;
use crate::receipt_audit::now_wall_checked;
use crate::state::{CallerPrincipal, DaemonData, DaemonState, DecisionOrigin};
use crate::types::{Containment, LocalAccess};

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
            process_key: None,
            logon_session: None,
            peer_hold: None,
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
        declared_reads: Default::default(),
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
        let dedup_contained =
            queue(&mut data, &req, &verdict(), contained, requirement(), now).unwrap();
        assert_eq!(dedup_contained.request.id, contained_id);
        assert_eq!(
            dedup_contained.requested_by,
            grdr_model::RequesterContainment::Contained
        );
        assert!(is_pending(&data, &contained_id));
        (standard_id, contained_id)
    };

    assert_eq!(fx.waiting(contained), vec![contained_id.clone()]);
    assert_eq!(fx.waiting(standard).len(), 2);
    let listed_standard: Vec<LocalApproval> = serde_json::from_slice(
        &fx.call(LocalCommandKind::ListApprovals, vec![], standard)
            .payload,
    )
    .unwrap();
    let find_origin = |id: &str| {
        listed_standard
            .iter()
            .find(|approval| approval.request.id == id)
            .map(|approval| approval.requested_by)
    };
    assert_eq!(
        find_origin(&standard_id),
        Some(grdr_model::RequesterContainment::Standard)
    );
    assert_eq!(
        find_origin(&contained_id),
        Some(grdr_model::RequesterContainment::Contained)
    );
    let get_contained: LocalApproval = serde_json::from_slice(
        &fx.call(
            LocalCommandKind::GetApproval,
            GetApprovalFrame::request_payload(contained_id.clone()),
            standard,
        )
        .payload,
    )
    .unwrap();
    assert_eq!(
        get_contained.requested_by,
        grdr_model::RequesterContainment::Contained
    );
    let stored_json = {
        let data = fx.state.inner.lock().unwrap();
        let stored = data
            .approvals
            .iter()
            .find(|entry| entry.approval.request.id == contained_id)
            .unwrap();
        serde_json::to_value(stored).unwrap()
    };
    assert!(stored_json["approval"].get("requested_by").is_none());
    assert_eq!(stored_json["owner"]["containment"], "contained");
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

fn sign_statement(statement: &ApprovalStatement, key: &TestApproverKey) -> StepUpNote {
    let proof = StepUpProof {
        method: VerificationMethod::WindowsHello,
        algorithm: ProofAlgorithm::EcdsaP256Sha256,
        credential_id: "test-approver".to_owned(),
        signature_b64: key.sign_b64(&statement.challenge().unwrap()).unwrap(),
    };
    StepUpNote {
        summary: statement.summary.clone(),
        action_digest: statement.action_digest.clone(),
        receipt_id: statement.receipt_id.clone(),
        daemon_challenge: statement.daemon_challenge.clone(),
        statement: Some(statement.clone()),
        proof: Some(proof),
    }
}

#[test]
fn protected_mode_denies_step_up_and_prepare_approval_to_contained_callers() {
    let base = TempBase(crate::dir_guard::private_ephemeral_base_dir().join(format!(
        "grdr-approval-protected-{}",
        uuid::Uuid::now_v7().simple()
    )));
    let state = DaemonState::initialize_unprivileged_for_test(
        base.0.join("data"),
        base.0.join("state"),
        InstallProfile::Protected,
    )
    .unwrap();
    let standard = CallerPrincipal {
        uid: Some(501),
        windows_sid: Some("S-1-5-21-7-8-9-501".to_owned()),
        containment: Containment::Standard,
        process_key: None,
        logon_session: None,
        peer_hold: None,
    };
    let contained = CallerPrincipal {
        containment: Containment::Contained,
        ..standard.clone()
    };
    let now = now_wall_checked().unwrap();
    let ks_rule = rule_id_for_class(SpecialActionClass::KillSwitch).unwrap();
    let standard_id = {
        let mut data = state.inner.lock().unwrap();
        install_approver(&mut data, ApprovalGrade::G2);
        data.packs.push(review_pack());
        enqueue(
            &mut data,
            &read("sess-prot", "/work/prot.txt"),
            &standard,
            now,
        )
    };
    let freeze_statement = {
        let data = state.inner.lock().unwrap();
        command_statement(
            &data,
            StatementPurpose::KillSwitch,
            ks_rule,
            FREEZE_TARGET,
            ApprovalGrade::G1,
            now,
        )
    };
    let freeze_payload = serde_json::to_vec(&freeze_statement).unwrap();

    // Direct prepare_approval must refuse contained callers in Protected mode.
    {
        let mut data = state.inner.lock().unwrap();
        assert_eq!(
            prepare_approval(&mut data, &freeze_payload, &contained, now),
            Err(INVALID_APPROVAL.to_owned())
        );
        assert!(data.pending_approvals.is_empty());
    }

    // Standard caller with StepUp access can prepare its own challenge in Protected mode.
    let prepared_reply = crate::local_dispatch::dispatch_with_access(
        &LocalRequestFrame {
            kind: LocalCommandKind::PrepareApproval as i32,
            payload: freeze_payload.clone(),
            ..LocalRequestFrame::default()
        },
        &state,
        LocalAccess::StepUp,
        &standard,
    );
    assert!(prepared_reply.ok, "{}", prepared_reply.message);
    let prepared: ApprovalStatement = serde_json::from_slice(&prepared_reply.payload).unwrap();
    assert!(has_pending_challenge(
        &state.inner.lock().unwrap(),
        &standard,
        &prepared.daemon_challenge
    ));

    // Contained callers on the same account are downgraded to ReadOnly in Protected mode, even if
    // StepUp or Privileged access is passed to local dispatch.
    for access in [LocalAccess::StepUp, LocalAccess::Privileged] {
        for (kind, payload) in [
            (LocalCommandKind::PrepareApproval, freeze_payload.clone()),
            (LocalCommandKind::ListApprovals, Vec::new()),
            (
                LocalCommandKind::GetApproval,
                GetApprovalFrame::request_payload(standard_id.clone()),
            ),
            (
                LocalCommandKind::PrepareQueuedApproval,
                GetApprovalFrame::request_payload(standard_id.clone()),
            ),
            (
                LocalCommandKind::AnswerApproval,
                AnswerApprovalFrame::request_payload(standard_id.clone(), ApprovalAnswer::Deny),
            ),
            (LocalCommandKind::IssueGrant, Vec::new()),
            (LocalCommandKind::RevokeGrant, Vec::new()),
            (LocalCommandKind::SetKillSwitch, Vec::new()),
            (LocalCommandKind::Reload, Vec::new()),
        ] {
            let reply = crate::local_dispatch::dispatch_with_access(
                &LocalRequestFrame {
                    kind: kind as i32,
                    payload,
                    ..LocalRequestFrame::default()
                },
                &state,
                access,
                &contained,
            );
            assert!(!reply.ok, "{access:?} {kind:?} unexpectedly succeeded");
            assert_eq!(reply.error_code, "GRDR-DAEM-0004");
        }
        let status = crate::local_dispatch::dispatch_with_access(
            &LocalRequestFrame {
                kind: LocalCommandKind::Status as i32,
                ..LocalRequestFrame::default()
            },
            &state,
            access,
            &contained,
        );
        assert!(status.ok);
        let doc: serde_json::Value = serde_json::from_slice(&status.payload).unwrap();
        assert_eq!(
            doc.get("caller_privileged")
                .and_then(serde_json::Value::as_bool),
            Some(false)
        );
    }

    let data = state.inner.lock().unwrap();
    assert_eq!(pending_count_for(&data, &standard), 1);
    assert_eq!(pending_count_for(&data, &contained), 0);
    assert!(has_pending_challenge(
        &data,
        &standard,
        &prepared.daemon_challenge
    ));
}

#[test]
fn contained_callers_never_overwrite_evict_or_answer_standard_pending_challenges() {
    let fx = Fixture::new("challenge-containment");
    let (standard, contained) = (&fx.standard, &fx.contained);
    let now = Timestamp::from_millisecond(now_wall_checked().unwrap().as_millisecond()).unwrap();
    let ks_rule = rule_id_for_class(SpecialActionClass::KillSwitch).unwrap();
    let std_req = read("sess-ch-std", "/work/ch-std.txt");
    let contained_req = read("sess-ch-low", "/work/ch-low.txt");

    let (
        std_cmd,
        std_empty_id,
        std_queued_id,
        std_queued_ch,
        std_grant_statement,
        contained_queued_id,
    ) = {
        let mut data = fx.state.inner.lock().unwrap();
        let device_id = data.device_id.clone();

        // Standard command challenge (non-empty request_id).
        let std_cmd_req = command_statement(
            &data,
            StatementPurpose::KillSwitch,
            ks_rule,
            FREEZE_TARGET,
            ApprovalGrade::G0,
            now,
        );
        let std_cmd: ApprovalStatement = serde_json::from_slice(
            &prepare_approval(
                &mut data,
                &serde_json::to_vec(&std_cmd_req).unwrap(),
                standard,
                now,
            )
            .unwrap(),
        )
        .unwrap();

        // Standard challenge with empty request_id (deduped by target_pattern).
        let mut std_empty_req = command_statement(
            &data,
            StatementPurpose::KillSwitch,
            ks_rule,
            RESUME_TARGET,
            ApprovalGrade::G0,
            now,
        );
        std_empty_req.request_id.clear();
        let std_empty_id: ApprovalStatement = serde_json::from_slice(
            &prepare_challenge(&mut data, std_empty_req, standard, now, None).unwrap(),
        )
        .unwrap();

        // Standard grant challenge via prepare_challenge.
        let std_grant_req = ApprovalStatement {
            purpose: StatementPurpose::Grant,
            device_id,
            request_id: "cfg-std-grant".to_owned(),
            receipt_id: "rcp-cfg-std".to_owned(),
            daemon_challenge: String::new(),
            rule_id: "essentials.credential-stores".to_owned(),
            session_id: "cli".to_owned(),
            action_class: ActionClass::FileRead,
            target_pattern: grdr_model::receipt_target_fingerprint("/work/std-grant.txt"),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            issued_at_unix_ms: u64::try_from(now.as_millisecond()).unwrap(),
            action_digest: "cfg-digest".to_owned(),
            summary: "Read file once".to_owned(),
            expires_at: None,
            remaining_uses: None,
        };
        let std_grant_statement: ApprovalStatement = serde_json::from_slice(
            &prepare_challenge(&mut data, std_grant_req, standard, now, None).unwrap(),
        )
        .unwrap();

        // Standard queued approval challenge via PrepareQueuedApproval path.
        let std_queued_id = enqueue(&mut data, &std_req, standard, now);
        let std_entry = data
            .approvals
            .iter()
            .find(|entry| entry.approval.request.id == std_queued_id)
            .unwrap()
            .clone();
        let std_queued_ch: QueuedApprovalChallenge = serde_json::from_slice(
            &crate::queued_proofs::prepare(&mut data, &std_entry, standard, now).unwrap(),
        )
        .unwrap();

        // Contained queued approval so both contained and standard can prepare on it.
        let contained_queued_id = enqueue(&mut data, &contained_req, contained, now);

        (
            std_cmd,
            std_empty_id,
            std_queued_id,
            std_queued_ch,
            std_grant_statement,
            contained_queued_id,
        )
    };

    // Contained calls prepare_challenge with matching request_id, empty request_id + same
    // target_pattern, and > MAX_PENDING_PER_CALLER distinct requests.
    {
        let mut data = fx.state.inner.lock().unwrap();
        let mut dup_id = std_cmd.clone();
        dup_id.daemon_challenge.clear();
        prepare_challenge(&mut data, dup_id, contained, now, None).unwrap();

        let mut dup_empty = std_empty_id.clone();
        dup_empty.daemon_challenge.clear();
        prepare_challenge(&mut data, dup_empty, contained, now, None).unwrap();

        for idx in 0..40_usize {
            let mut flood = command_statement(
                &data,
                StatementPurpose::KillSwitch,
                ks_rule,
                FREEZE_TARGET,
                ApprovalGrade::G0,
                now,
            );
            flood.request_id = format!("flood-contained-{idx}");
            prepare_challenge(&mut data, flood, contained, now, None).unwrap();
        }

        // Standard's challenges remain untouched and un-evicted; contained is capped at 32.
        assert_eq!(pending_count_for(&data, standard), 4);
        assert_eq!(pending_count_for(&data, contained), 32);
        assert!(has_pending_challenge(
            &data,
            standard,
            &std_cmd.daemon_challenge
        ));
        assert!(has_pending_challenge(
            &data,
            standard,
            &std_empty_id.daemon_challenge
        ));
        assert!(has_pending_challenge(
            &data,
            standard,
            &std_grant_statement.daemon_challenge
        ));
        assert!(has_pending_challenge(
            &data,
            standard,
            &std_queued_ch.statement.daemon_challenge
        ));
    }

    // Valid signed proofs prepared for standard cannot be redeemed by contained, and stay valid
    // for standard afterwards.
    let std_cmd_note = sign_statement(&std_cmd, &fx.key);
    let std_queued_proof = QueuedApprovalProof {
        daemon_challenge: std_queued_ch.statement.daemon_challenge.clone(),
        proof: sign_statement(&std_queued_ch.statement, &fx.key)
            .proof
            .unwrap(),
    };
    let std_grant_note = sign_statement(&std_grant_statement, &fx.key);
    let std_grant = grdr_model::Grant {
        grant_id: std_grant_statement.request_id.clone(),
        rule_id: std_grant_statement.rule_id.clone(),
        session_id: std_grant_statement.session_id.clone(),
        device_id: std_grant_statement.device_id.clone(),
        action_class: std_grant_statement.action_class,
        target_pattern: std_grant_statement.target_pattern.clone(),
        scope: std_grant_statement.scope,
        grade: ApprovalGrade::G1,
        granted_at: now,
        expires_at: std_grant_statement.expires_at,
        remaining_uses: std_grant_statement.remaining_uses,
        note: serde_json::to_string(&std_grant_note).unwrap(),
        key_id: None,
        signature: None,
    };

    {
        let mut data = fx.state.inner.lock().unwrap();
        assert_eq!(
            accept_command_proof(
                &mut data,
                &serde_json::to_string(&std_cmd_note).unwrap(),
                StatementPurpose::KillSwitch,
                contained,
                now,
            ),
            Err(INVALID_APPROVAL.to_owned())
        );
        assert_eq!(
            accept_queued_proof(
                &mut data,
                &std_queued_id,
                std_queued_proof.clone(),
                contained,
                now,
            ),
            Err(INVALID_APPROVAL.to_owned())
        );
        assert_eq!(
            accept_grant_proof(&mut data, &std_grant, contained, now),
            Err(INVALID_APPROVAL.to_owned())
        );
        assert!(has_pending_challenge(
            &data,
            standard,
            &std_cmd.daemon_challenge
        ));
        assert!(has_pending_challenge(
            &data,
            standard,
            &std_queued_ch.statement.daemon_challenge
        ));
        assert!(has_pending_challenge(
            &data,
            standard,
            &std_grant_statement.daemon_challenge
        ));

        // Standard still redeems every one of its own challenges.
        assert!(
            accept_command_proof(
                &mut data,
                &serde_json::to_string(&std_cmd_note).unwrap(),
                StatementPurpose::KillSwitch,
                standard,
                now,
            )
            .is_ok()
        );
        assert!(
            accept_queued_proof(&mut data, &std_queued_id, std_queued_proof, standard, now).is_ok()
        );
        assert!(accept_grant_proof(&mut data, &std_grant, standard, now).is_ok());
    }

    // On a contained-owned queued approval, contained and standard keep independent challenges.
    let (contained_ch, std_on_contained_ch) = {
        let mut data = fx.state.inner.lock().unwrap();
        let entry = data
            .approvals
            .iter()
            .find(|entry| entry.approval.request.id == contained_queued_id)
            .unwrap()
            .clone();
        let c1: QueuedApprovalChallenge = serde_json::from_slice(
            &crate::queued_proofs::prepare(&mut data, &entry, contained, now).unwrap(),
        )
        .unwrap();
        let c2: QueuedApprovalChallenge = serde_json::from_slice(
            &crate::queued_proofs::prepare(&mut data, &entry, standard, now).unwrap(),
        )
        .unwrap();
        assert_ne!(c1.statement.daemon_challenge, c2.statement.daemon_challenge);
        assert!(has_pending_challenge(
            &data,
            contained,
            &c1.statement.daemon_challenge
        ));
        assert!(has_pending_challenge(
            &data,
            standard,
            &c2.statement.daemon_challenge
        ));
        (c1, c2)
    };
    let contained_proof = QueuedApprovalProof {
        daemon_challenge: contained_ch.statement.daemon_challenge.clone(),
        proof: sign_statement(&contained_ch.statement, &fx.key)
            .proof
            .unwrap(),
    };
    let std_on_contained_proof = QueuedApprovalProof {
        daemon_challenge: std_on_contained_ch.statement.daemon_challenge.clone(),
        proof: sign_statement(&std_on_contained_ch.statement, &fx.key)
            .proof
            .unwrap(),
    };
    {
        let mut data = fx.state.inner.lock().unwrap();
        assert_eq!(
            accept_queued_proof(
                &mut data,
                &contained_queued_id,
                std_on_contained_proof.clone(),
                contained,
                now,
            ),
            Err(INVALID_APPROVAL.to_owned())
        );
        assert_eq!(
            accept_queued_proof(
                &mut data,
                &contained_queued_id,
                contained_proof,
                standard,
                now,
            ),
            Err(INVALID_APPROVAL.to_owned())
        );
    }
    let answer_ok = fx.call(
        LocalCommandKind::AnswerApproval,
        AnswerApprovalFrame::request_payload_with_proof(
            contained_queued_id,
            ApprovalAnswer::ApproveOnce,
            serde_json::to_vec(&std_on_contained_proof).unwrap(),
        ),
        standard,
    );
    assert!(answer_ok.ok, "{}", answer_ok.message);
}
