// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_model::{ApprovalGrade, IdentityMode};
use grdr_schema::limits::{EMBEDDED_LIMITS_TOML, load_embedded_limits, parse_limits_toml};
use grdr_session_join::{
    AttributionRecord, ChildSpawnRequest, CorrelationKeyKind, DivergenceKind, EdgeKind,
    EvidenceGrade, GitNotesPushAssessment, GraphNodeKind, HookObservation, HostSharingMode,
    JoinCandidate, JoinConsumptionState, JoinContext, JoinResult, K4MatchStrength,
    LineageBreakKind, LineageDepthConstraints, LineageEdge, LineageGraph, ProcessRoleHint,
    ProvenanceKind, ReconciliationInput, SensorObservation, SessionActorKind, SessionCloseTrigger,
    SessionLifecyclePhase, SessionRegistry, StartBasis, assess_git_notes_push, grade_for_evidence,
    reconcile_session_evidence, resolve_correlation_join, satisfies_unless_floor,
    supersede_attribution, try_format_outward_identity,
};

#[test]
fn doc06_session_lifecycle_boot_isolation_and_started_before_install() {
    let mut reg = SessionRegistry::new("boot-1").expect("embedded limits load");
    let rec = reg
        .open_default_session("s-1", "claude-code", StartBasis::Launched, 100)
        .unwrap();
    assert_eq!(rec.phase, SessionLifecyclePhase::Active);
    assert!(!rec.started_before_install());

    // SessionEnd hook claim alone moves Active -> Draining, never Ended.
    let after_claim = reg
        .apply_close_trigger("s-1", SessionCloseTrigger::HookSessionEnd, 200)
        .unwrap();
    assert_eq!(after_claim, SessionLifecyclePhase::Draining);

    let after_exit = reg
        .apply_close_trigger("s-1", SessionCloseTrigger::ProcessExit, 300)
        .unwrap();
    assert_eq!(after_exit, SessionLifecyclePhase::Ended);

    let depth = LineageDepthConstraints::try_from_embedded().unwrap();
    let adopted = reg
        .adopt_running_session("s-2", "codex", true, depth, 400)
        .unwrap();
    assert!(adopted.started_before_install());

    // Cross-boot transition closes all prior-boot open sessions.
    let closed = reg.record_boot_transition("boot-2", 500);
    assert_eq!(closed, 1);
    assert!(!reg.get("s-2").unwrap().accepts_events("boot-2"));

    let resumed = reg.resume_session("s-2", "s-3", 600).unwrap();
    assert!(resumed.started_before_install());
    assert_eq!(resumed.resumed_from_session_id.as_deref(), Some("s-2"));
    assert_eq!(resumed.boot_id, "boot-2");
}

#[test]
fn doc06_k1_k6_join_tie_breaks_provenance_floors_and_supersession() {
    let limits = grdr_model::session_join_limits().expect("embedded limits load");
    let join_ctx = |host_sharing| {
        JoinContext::new(
            &limits,
            host_sharing,
            None,
            "boot-a".into(),
            "alice".into(),
            ProvenanceKind::ObservedKernel,
            ProcessRoleHint::AgentOrSubprocess,
        )
    };
    let ctx = join_ctx(HostSharingMode::IsolatedAgentTree);
    let candidates = vec![
        JoinCandidate {
            session_id: "sess-k3".into(),
            boot_id: "boot-a".into(),
            key_kind: CorrelationKeyKind::K3HookMetadata,
            k4_strength: K4MatchStrength::PatternOnly,
            consumption: JoinConsumptionState::Unconsumed,
            start_delta_ms: 1,
            user_id: "alice".into(),
        },
        JoinCandidate {
            session_id: "sess-k4-exact".into(),
            boot_id: "boot-a".into(),
            key_kind: CorrelationKeyKind::K4ProcessLineage,
            k4_strength: K4MatchStrength::ExactPidStartTime,
            consumption: JoinConsumptionState::Unconsumed,
            start_delta_ms: 5,
            user_id: "alice".into(),
        },
        JoinCandidate {
            session_id: "sess-other-boot".into(),
            boot_id: "boot-old".into(),
            key_kind: CorrelationKeyKind::K1WrapperEnv,
            k4_strength: K4MatchStrength::ExactPidStartTime,
            consumption: JoinConsumptionState::Unconsumed,
            start_delta_ms: 0,
            user_id: "alice".into(),
        },
    ];

    match resolve_correlation_join(&candidates, &ctx) {
        JoinResult::Matched {
            session_id,
            key_kind,
            grade,
            actor_kind,
            ..
        } => {
            assert_eq!(session_id, "sess-k4-exact");
            assert_eq!(key_kind, CorrelationKeyKind::K4ProcessLineage);
            assert_eq!(grade, EvidenceGrade::Grade4);
            assert_eq!(actor_kind, SessionActorKind::Agent);
        }
        other => panic!("expected exact K4 winner, got {other:?}"),
    }

    // Equal-rank candidates must return Ambiguous Grade0 + Undetermined instead of guessing.
    let tied = vec![
        JoinCandidate {
            session_id: "s-left".into(),
            boot_id: "boot-a".into(),
            key_kind: CorrelationKeyKind::K5CgroupKey,
            k4_strength: K4MatchStrength::PatternOnly,
            consumption: JoinConsumptionState::Unconsumed,
            start_delta_ms: 10,
            user_id: "alice".into(),
        },
        JoinCandidate {
            session_id: "s-right".into(),
            boot_id: "boot-a".into(),
            key_kind: CorrelationKeyKind::K5CgroupKey,
            k4_strength: K4MatchStrength::PatternOnly,
            consumption: JoinConsumptionState::Unconsumed,
            start_delta_ms: 10,
            user_id: "alice".into(),
        },
    ];
    match resolve_correlation_join(&tied, &ctx) {
        JoinResult::Ambiguous {
            grade, actor_kind, ..
        } => {
            assert_eq!(grade, EvidenceGrade::Grade0);
            assert_eq!(actor_kind, SessionActorKind::Undetermined);
        }
        other => panic!("expected Ambiguous, got {other:?}"),
    }

    // Provenance floors: ObservedUser/Claimed cannot pass >= Grade2 without ObservedKernel/Mediated.
    let claimed_grade = grade_for_evidence(
        ProvenanceKind::Claimed,
        CorrelationKeyKind::K1WrapperEnv,
        K4MatchStrength::ExactPidStartTime,
        true,
    );
    assert_eq!(claimed_grade, EvidenceGrade::Grade1);
    assert!(!satisfies_unless_floor(
        EvidenceGrade::Grade2,
        ProvenanceKind::ObservedUser,
        EvidenceGrade::Grade2
    ));
    assert!(satisfies_unless_floor(
        EvidenceGrade::Grade3,
        ProvenanceKind::ObservedKernel,
        EvidenceGrade::Grade2
    ));

    // Shared-host K3 claim never defaults to Human without positive corroboration (#665).
    let shared_ctx = join_ctx(HostSharingMode::SharedHostProcess);
    assert_eq!(
        resolve_correlation_join(&candidates[..1], &shared_ctx),
        JoinResult::Unmatched {
            grade: EvidenceGrade::Grade0,
            actor_kind: SessionActorKind::Undetermined,
        }
    );

    // Late stronger correlation supersedes provisional claim and flags attribution_late.
    let prior = AttributionRecord {
        session_id: Some("sess-k3".into()),
        key_kind: Some(CorrelationKeyKind::K3HookMetadata),
        provenance: ProvenanceKind::Claimed,
        grade: EvidenceGrade::Grade1,
        actor_kind: SessionActorKind::Agent,
        superseded_previous: None,
        attribution_late: false,
    };
    let late = resolve_correlation_join(&candidates, &ctx);
    let updated = supersede_attribution(&prior, &late, ProvenanceKind::ObservedKernel);
    assert!(updated.attribution_late);
    assert_eq!(updated.superseded_previous.as_deref(), Some("sess-k3"));
    assert_eq!(updated.session_id.as_deref(), Some("sess-k4-exact"));
    assert_eq!(updated.grade, EvidenceGrade::Grade4);
}

#[test]
fn doc06_lineage_graph_depth_outward_identity_and_reconciliation() {
    let mut graph = LineageGraph::new().expect("embedded limits load");
    let parent_depth = LineageDepthConstraints::root(3);
    let child_plan = graph
        .spawn_child_session(&ChildSpawnRequest {
            parent_id: "sess-parent",
            child_id: "sess-child",
            parent_depth: &parent_depth,
            requested_max_depth: 5,
            grade: ApprovalGrade::G3,
            observed_at_ms: 1_000,
        })
        .unwrap();
    assert_eq!(child_plan.depth.max_depth, 2);
    assert_eq!(child_plan.depth.current_depth, 1);

    graph
        .add_edge(LineageEdge {
            from_id: "sess-child".into(),
            from_kind: GraphNodeKind::Subagent,
            to_id: "sess-parent".into(),
            to_kind: GraphNodeKind::Session,
            kind: EdgeKind::InfluencedBy,
            grade: ApprovalGrade::G2,
            observed_at_ms: 1_100,
        })
        .unwrap();
    assert_eq!(
        graph.descendants_bounded("sess-parent", 8).unwrap(),
        vec!["sess-child"]
    );

    let mut outward_key_buf = [0u8; 32];
    grdr_crypto::fill_random(&mut outward_key_buf).unwrap();
    let outward_key = &outward_key_buf[..];
    let p_named =
        try_format_outward_identity(IdentityMode::Named, "sess-123", outward_key).unwrap();
    let p_pseudo =
        try_format_outward_identity(IdentityMode::Pseudonymous, "sess-123", outward_key).unwrap();
    assert_eq!(
        try_format_outward_identity(IdentityMode::Pseudonymous, "sess-123", &outward_key[..5])
            .unwrap_err()
            .code,
        "GRDR-SESS-0003"
    );
    assert_eq!(p_named, "sess-123");
    assert!(p_pseudo.starts_with("ses_"));
    assert_ne!(p_pseudo, "sess-123");

    let mut reg = SessionRegistry::new("boot-1").unwrap();
    reg.open_session(
        "sess-active",
        "claude-code",
        StartBasis::Launched,
        parent_depth,
        100,
    )
    .unwrap();
    let findings = reconcile_session_evidence(&ReconciliationInput {
        now_ms: 5_000,
        hook_dark_threshold_ms: 1_000,
        sessions: reg.sessions().values().cloned().collect(),
        hooks: vec![HookObservation {
            session_id: "sess-active".into(),
            claimed_session_id: Some("sess-spoofed".into()),
            target_digest: Some("sha-hook".into()),
            last_hook_ms: Some(1_000),
            hook_calls_count: 2,
        }],
        sensors: vec![
            SensorObservation {
                attributed_session_id: Some("sess-active".into()),
                observed_at_ms: 4_000,
                effect_digest: Some("sha-sensor-diff".into()),
                socket_tag_owner_sessions: vec!["s1".into(), "s2".into()],
                via_unregistered_hop: true,
                looks_like_agent_process: true,
            },
            SensorObservation {
                attributed_session_id: None,
                observed_at_ms: 4_500,
                effect_digest: None,
                socket_tag_owner_sessions: vec![],
                via_unregistered_hop: false,
                looks_like_agent_process: true,
            },
        ],
    });
    let kinds: BTreeSet<DivergenceKind> = findings.iter().map(|f| f.kind).collect();
    assert!(kinds.contains(&DivergenceKind::SessionClaimMismatch));
    assert!(kinds.contains(&DivergenceKind::TagConflict));
    assert!(kinds.contains(&DivergenceKind::UndeclaredHop));
    assert!(kinds.contains(&DivergenceKind::HookDark));
    assert!(kinds.contains(&DivergenceKind::EffectMismatch));
    assert!(kinds.contains(&DivergenceKind::UndeclaredActivity));
}

#[test]
fn doc06_security_invariants_freeze_downgrade_missing_hook_and_outward() {
    let mut reg = SessionRegistry::new("boot-sec").unwrap();
    reg.open_default_session("s-frozen", "codex", StartBasis::Launched, 10)
        .unwrap();
    assert!(
        reg.open_default_session("s-frozen", "codex", StartBasis::Launched, 20)
            .is_err()
    );
    reg.freeze_session("s-frozen").unwrap();
    assert_eq!(
        reg.apply_close_trigger("s-frozen", SessionCloseTrigger::ProcessExit, 30)
            .unwrap(),
        SessionLifecyclePhase::Frozen
    );
    assert_eq!(
        reg.apply_close_trigger("s-frozen", SessionCloseTrigger::SocketSilenceTimeout, 40)
            .unwrap(),
        SessionLifecyclePhase::Frozen
    );
    assert!(reg.resume_session("s-frozen", "s-resumed", 50).is_err());

    let strong_prior = AttributionRecord {
        session_id: Some("sess-strong".into()),
        key_kind: Some(CorrelationKeyKind::K4ProcessLineage),
        provenance: ProvenanceKind::ObservedKernel,
        grade: EvidenceGrade::Grade4,
        actor_kind: SessionActorKind::Agent,
        superseded_previous: None,
        attribution_late: false,
    };
    let weaker = JoinResult::Matched {
        session_id: "sess-spoof".into(),
        key_kind: CorrelationKeyKind::K3HookMetadata,
        grade: EvidenceGrade::Grade1,
        actor_kind: SessionActorKind::Agent,
        tie_break_reason: "claimed".into(),
    };
    assert_eq!(
        supersede_attribution(&strong_prior, &weaker, ProvenanceKind::Claimed),
        strong_prior
    );

    let mut reg2 = SessionRegistry::new("boot-2").unwrap();
    reg2.open_default_session("s-no-hooks", "claude-code", StartBasis::Launched, 100)
        .unwrap();
    let silent_findings = reconcile_session_evidence(&ReconciliationInput {
        now_ms: 5_000,
        hook_dark_threshold_ms: 500,
        sessions: reg2.sessions().values().cloned().collect(),
        hooks: vec![],
        sensors: vec![SensorObservation {
            attributed_session_id: Some("s-no-hooks".into()),
            observed_at_ms: 2_000,
            effect_digest: None,
            socket_tag_owner_sessions: vec![],
            via_unregistered_hop: false,
            looks_like_agent_process: true,
        }],
    });
    assert!(
        silent_findings
            .iter()
            .any(|f| f.kind == DivergenceKind::HookSilent && f.session_id == "s-no-hooks")
    );

    let mut g = LineageGraph::new().unwrap();
    assert!(
        g.add_edge(LineageEdge {
            from_id: "p1".into(),
            from_kind: GraphNodeKind::Process,
            to_id: "p1".into(),
            to_kind: GraphNodeKind::Process,
            kind: EdgeKind::Exec,
            grade: ApprovalGrade::G1,
            observed_at_ms: 100,
        })
        .is_err()
    );
    g.add_edge(LineageEdge {
        from_id: "root-a".into(),
        from_kind: GraphNodeKind::Session,
        to_id: "pid-42".into(),
        to_kind: GraphNodeKind::Process,
        kind: EdgeKind::Fork,
        grade: ApprovalGrade::G2,
        observed_at_ms: 100,
    })
    .unwrap();
    g.add_edge(LineageEdge {
        from_id: "root-b".into(),
        from_kind: GraphNodeKind::Session,
        to_id: "pid-42".into(),
        to_kind: GraphNodeKind::Process,
        kind: EdgeKind::Fork,
        grade: ApprovalGrade::G2,
        observed_at_ms: 200,
    })
    .unwrap();
    let known: BTreeSet<String> = ["root-a", "root-b", "pid-42"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let breaks = g.detect_lineage_breaks(&known);
    assert!(
        breaks
            .iter()
            .any(|(id, kind)| id == "pid-42" && *kind == LineageBreakKind::PidReuseMismatch)
    );

    let mut key_a_buf = [0u8; 32];
    let mut key_b_buf = [0u8; 32];
    grdr_crypto::fill_random(&mut key_a_buf).unwrap();
    grdr_crypto::fill_random(&mut key_b_buf).unwrap();
    while key_b_buf == key_a_buf {
        grdr_crypto::fill_random(&mut key_b_buf).unwrap();
    }
    assert_ne!(
        try_format_outward_identity(IdentityMode::Pseudonymous, "c", &key_a_buf).unwrap(),
        try_format_outward_identity(IdentityMode::Pseudonymous, "b:c", &key_b_buf).unwrap()
    );
    assert!(
        !try_format_outward_identity(IdentityMode::Named, "ok\u{202E}bad", &key_a_buf)
            .unwrap()
            .contains('\u{202E}')
    );

    let mut reg_agg = SessionRegistry::new("boot-h6").unwrap();
    reg_agg
        .open_default_session("s-agg", "claude-code", StartBasis::Launched, 100)
        .unwrap();
    let agg_findings = reconcile_session_evidence(&ReconciliationInput {
        now_ms: 2_500,
        hook_dark_threshold_ms: 500,
        sessions: reg_agg.sessions().values().cloned().collect(),
        hooks: vec![
            HookObservation {
                session_id: "s-agg".into(),
                claimed_session_id: None,
                target_digest: None,
                last_hook_ms: None,
                hook_calls_count: 0,
            },
            HookObservation {
                session_id: "s-agg".into(),
                claimed_session_id: None,
                target_digest: None,
                last_hook_ms: Some(2_300),
                hook_calls_count: 3,
            },
        ],
        sensors: vec![SensorObservation {
            attributed_session_id: Some("s-agg".into()),
            observed_at_ms: 2_450,
            effect_digest: None,
            socket_tag_owner_sessions: vec![],
            via_unregistered_hop: false,
            looks_like_agent_process: true,
        }],
    });
    assert!(!agg_findings.iter().any(|f| matches!(
        f.kind,
        DivergenceKind::HookDark | DivergenceKind::HookSilent
    )));

    for risky_ref in [
        "refs/notes/g*",
        "refs/n*",
        "refs/notes/?rdr",
        "refs/notes/[g]rdr",
        "+refs/*:refs/notes/backup",
    ] {
        assert_eq!(
            assess_git_notes_push(&["push", "origin", risky_ref], false),
            GitNotesPushAssessment::PushOutsideOrgViolation,
            "expected notes push detection for `{risky_ref}`"
        );
    }
    assert_eq!(
        assess_git_notes_push(&["push", "origin", "refs/heads/main"], false),
        GitNotesPushAssessment::NotesNotTransferred
    );
}

#[test]
fn doc06_endpoint_session_join_limits_drive_caps_depth_and_walk_bounds() {
    let embedded = load_embedded_limits().unwrap().endpoint.session_join;
    let default_rec_depth = LineageDepthConstraints::from_limits(&embedded);
    assert_eq!(
        default_rec_depth.max_depth,
        embedded.default_child_max_depth
    );

    let modified_toml = EMBEDDED_LIMITS_TOML
        .replacen("max_tracked_sessions = 4096", "max_tracked_sessions = 2", 1)
        .replacen(
            "default_child_max_depth = 4",
            "default_child_max_depth = 6",
            1,
        )
        .replacen("lineage_walk_max_hops = 32", "lineage_walk_max_hops = 1", 1)
        .replacen("max_graph_edges = 8192", "max_graph_edges = 2", 1);
    let custom = parse_limits_toml(&modified_toml)
        .expect("modified [endpoint.session_join] limits parse")
        .endpoint
        .session_join;
    assert_eq!(custom.max_tracked_sessions, 2);
    assert_eq!(custom.default_child_max_depth, 6);
    assert_eq!(custom.lineage_walk_max_hops, 1);
    assert_eq!(custom.max_graph_edges, 2);

    let mut reg = SessionRegistry::with_limits("boot-cap", custom.clone());
    let first = reg
        .open_default_session("s1", "claude-code", StartBasis::Launched, 10)
        .unwrap();
    assert_eq!(first.depth.max_depth, 6);
    reg.open_default_session("s2", "codex", StartBasis::Launched, 20)
        .unwrap();
    let cap_err = reg
        .open_default_session("s3", "codex", StartBasis::Launched, 30)
        .unwrap_err();
    assert_eq!(cap_err.code, "GRDR-SESS-0002");

    let mut graph = LineageGraph::with_limits(custom);
    graph
        .add_edge(LineageEdge {
            from_id: "root".into(),
            from_kind: GraphNodeKind::Session,
            to_id: "child-1".into(),
            to_kind: GraphNodeKind::Subagent,
            kind: EdgeKind::ChildSession,
            grade: ApprovalGrade::G2,
            observed_at_ms: 100,
        })
        .unwrap();
    graph
        .add_edge(LineageEdge {
            from_id: "child-1".into(),
            from_kind: GraphNodeKind::Subagent,
            to_id: "child-2".into(),
            to_kind: GraphNodeKind::Subagent,
            kind: EdgeKind::ChildSession,
            grade: ApprovalGrade::G2,
            observed_at_ms: 200,
        })
        .unwrap();
    let edge_cap_err = graph
        .add_edge(LineageEdge {
            from_id: "child-2".into(),
            from_kind: GraphNodeKind::Subagent,
            to_id: "child-3".into(),
            to_kind: GraphNodeKind::Subagent,
            kind: EdgeKind::ChildSession,
            grade: ApprovalGrade::G2,
            observed_at_ms: 300,
        })
        .unwrap_err();
    assert_eq!(edge_cap_err.code, "GRDR-SESS-0005");

    // Walk hop cap from config bounds both bounded and default traversals.
    assert_eq!(
        graph.descendants_bounded("root", 8).unwrap(),
        vec!["child-1"]
    );
    assert_eq!(graph.descendants("root").unwrap(), vec!["child-1"]);
}
