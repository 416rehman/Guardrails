// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::{ActionClass, ApprovalGrade, ApprovalRequest, ApprovalState, LocalApproval};
use grdr_ui_model::{
    AgentScanState, AppVm, ContrastMode, DaemonConnectionState, Effect, HookState, InstallProfile, Intent,
    LiveAgentInput, LiveConditionInput, LiveGrantInput, LiveReceiptInput, LiveSyncInput, ModeLevel,
    MotionMode, NotificationCandidate, NotificationKind, OsKind, RulePreset, RuleRowVm,
    SetupStepState, ViewState, coalesce_notifications, reduce, resolve_agent_icon_key,
    rollback_failed_effect,
};
use jiff::Timestamp;

#[test]
fn offline_and_unreachable_vms_contain_no_demo_numbers() {
    let vm = AppVm::unreachable(
        InstallProfile::Protected,
        OsKind::Windows,
        "workstation-01".to_owned(),
        "pipe not found".to_owned(),
        Vec::new(),
    );
    assert_eq!(vm.view_state, ViewState::Unreachable);
    assert_eq!(vm.connection_state, DaemonConnectionState::Offline);
    assert_eq!(vm.home.calls_total, 0);
    assert!(vm.home.pending_approvals.is_empty());
    assert!(vm.activity.sessions.total() == 0);
    assert_ne!(vm.home.calls_summary, "156 allowed · 8 Ask");
}

#[test]
fn live_hydration_projects_agents_receipts_grants_and_view_states() {
    let mut vm = AppVm::loading(
        InstallProfile::Protected,
        OsKind::MacOs,
        "mbp-dev".to_owned(),
    );
    assert_eq!(vm.view_state, ViewState::Loading);

    let mut snapshot = LiveSyncInput {
        install_profile: InstallProfile::Protected,
        device_os: OsKind::MacOs,
        device_name: "mbp-dev".to_owned(),
        daemon_version: Some("0.2.0".to_owned()),
        organization_name: Some("Acme Security".to_owned()),
        kill_switch_active: false,
        daemon_degraded_reason: None,
        stale_bundle: Some(false),
        active_pack_ids: vec!["grdr.essentials".to_owned()],
        spool_backlog: 0,
        receipts_total: 2,
        cluster_cap: 25,
        agents: vec![LiveAgentInput {
            id: "agent-1".to_owned(),
            harness_id: "h-cli".to_owned(),
            display_name: "Terminal Runner".to_owned(),
            catalogue_kind: "cli".to_owned(),
            surfaces: vec!["terminal".to_owned()],
            assurance_level: "AL3".to_owned(),
            hook: HookState::Installed,
            sandbox_active: true,
            active_sessions: 1,
        }],
        agent_scan: AgentScanState::Complete,
        approvals: Vec::new(),
        receipts: vec![
            LiveReceiptInput {
                receipt_id: "rcpt-1".to_owned(),
                reference: "AAA-111".to_owned(),
                session_id: "sess-live".to_owned(),
                agent_name: "Terminal Runner".to_owned(),
                action_class: ActionClass::FileRead,
                verdict_kind: "step_up".to_owned(),
                decision_code: "STEP_UP".to_owned(),
                rule_id: "essentials.cred-store.read".to_owned(),
                rule_title: "Guard credential stores".to_owned(),
                target_preview: "sha256:abcdef".to_owned(),
                day_label: "Mon".to_owned(),
            },
            LiveReceiptInput {
                receipt_id: "rcpt-2".to_owned(),
                reference: "BBB-222".to_owned(),
                session_id: "sess-live".to_owned(),
                agent_name: "Terminal Runner".to_owned(),
                action_class: ActionClass::FileWrite,
                verdict_kind: "block".to_owned(),
                decision_code: "BLOCK".to_owned(),
                rule_id: "essentials.agent-control-files".to_owned(),
                rule_title: "Protect control files".to_owned(),
                target_preview: "sha256:123456".to_owned(),
                day_label: "Mon".to_owned(),
            },
        ],
        grants: vec![LiveGrantInput {
            grant_id: "gr-live-1".to_owned(),
            rule_id: "essentials.cred-store.read".to_owned(),
            scope_label: "Once".to_owned(),
            target_preview: "sha256:abcdef".to_owned(),
            expires_label: "Single use".to_owned(),
        }],
        rules: vec![RuleRowVm {
            id: "essentials.cred-store.read".to_owned(),
            pack_id: "grdr.essentials".to_owned(),
            title: "Guard credential stores".to_owned(),
            description: "Prompt before secret reads".to_owned(),
            target_pattern: "~/.ssh/".to_owned(),
            mode: ModeLevel::Ask,
            floor_mode: ModeLevel::Off,
            locked: false,
            effective_note: "Live".to_owned(),
        }],
        conditions: vec![LiveConditionInput {
            code: "hook-verified".to_owned(),
            severity: "info".to_owned(),
            summary: "Hook channel active".to_owned(),
            remediation: "No action needed".to_owned(),
        }],
        last_sync_label: "just now".to_owned(),
    };

    let effects = reduce(
        &mut vm,
        Intent::ApplyLiveSnapshot(Box::new(snapshot.clone())),
    );
    assert!(effects.is_empty());
    assert_eq!(vm.view_state, ViewState::Ready);
    assert_eq!(vm.home.calls_total, 2);
    assert_eq!(vm.home.boundary_pct, 100);
    assert!(vm.home.pending_approvals.is_empty());
    assert_eq!(vm.settings.active_grants.len(), 1);
    assert_eq!(vm.tray_vm().pending_count, 0);
    assert_eq!(vm.first_run.view_state, ViewState::Ready);
    assert_eq!(vm.activity.view_state, ViewState::Ready);
    assert_eq!(vm.rules.view_state, ViewState::Ready);
    assert_eq!(vm.privacy.view_state, ViewState::Ready);
    assert_eq!(vm.settings.view_state, ViewState::Ready);

    snapshot.approvals.push(LocalApproval {
        request: ApprovalRequest {
            id: "apr-live".to_owned(),
            receipt_id: "rcpt-1".to_owned(),
            session_id: "sess-live".to_owned(),
            device_id: "dev-live".to_owned(),
            device_name: "mbp-dev".to_owned(),
            agent_name: "Terminal Runner".to_owned(),
            action_class: ActionClass::FileRead,
            target: "~/.ssh/known_hosts".to_owned(),
            rule_id: "essentials.cred-store.read".to_owned(),
            rule_title: "Guard credential stores".to_owned(),
            required_grade: ApprovalGrade::G1,
            reason: "This read requires approval.".to_owned(),
            requested_at: Timestamp::UNIX_EPOCH,
            state: ApprovalState::Pending {
                expires_at: Timestamp::MAX,
            },
        },
        action_digest: "local-action-digest".to_owned(),
        retry_token: "local-retry-token".to_owned(),
        binding_code: "64c0de".to_owned(),
        click_approval: grdr_model::LocalClickApproval::RequiresHigherGrade,
        requested_by: grdr_model::RequesterContainment::Contained,
    });
    let mut repair = snapshot.clone();
    repair.agents[0].hook = HookState::NeedsRepair;
    let _ = reduce(&mut vm, Intent::ApplyLiveSnapshot(Box::new(repair)));
    assert_eq!(
        vm.home.agents[0].hook_health,
        "Hook out of date: run grdr hook install --agent cli --apply"
    );
    let _ = reduce(&mut vm, Intent::ApplyLiveSnapshot(Box::new(snapshot)));
    let approval = vm.home.pending_approvals.first().unwrap();
    assert_eq!(approval.id, "apr-live");
    assert_eq!(approval.receipt_id, "rcpt-1");
    assert_eq!(approval.required_grade, "User presence");
    assert_eq!(approval.expires_at, Some(Timestamp::MAX));
    assert_eq!(
        approval.requested_by,
        grdr_model::RequesterContainment::Contained
    );
    assert_eq!(vm.tray_vm().pending_count, 1);
}

#[test]
fn notifications_coalesce_and_suppress_prompt_duplicates_and_p8_content() {
    let items = vec![
        NotificationCandidate {
            rule_id: "essentials.cred-store.read".to_owned(),
            target_digest: "sha256:deadbeef".to_owned(),
            session_id: "sess-1".to_owned(),
            kind: NotificationKind::ApprovalWaiting,
            reference: "R-1".to_owned(),
            is_shown_in_prompt: false,
            rule_title: "Guard credentials".to_owned(),
            requested_by: grdr_model::RequesterContainment::Standard,
        },
        NotificationCandidate {
            rule_id: "essentials.cred-store.read".to_owned(),
            target_digest: "sha256:deadbeef".to_owned(),
            session_id: "sess-1".to_owned(),
            kind: NotificationKind::ApprovalWaiting,
            reference: "R-2".to_owned(),
            is_shown_in_prompt: false,
            rule_title: "Guard credentials".to_owned(),
            requested_by: grdr_model::RequesterContainment::Standard,
        },
        NotificationCandidate {
            rule_id: "essentials.cred-store.read".to_owned(),
            target_digest: "sha256:deadbeef".to_owned(),
            session_id: "sess-1".to_owned(),
            kind: NotificationKind::ApprovalWaiting,
            reference: "R-4".to_owned(),
            is_shown_in_prompt: false,
            rule_title: "Guard credentials".to_owned(),
            requested_by: grdr_model::RequesterContainment::Contained,
        },
        NotificationCandidate {
            rule_id: "essentials.cred-store.read".to_owned(),
            target_digest: "sha256:cafebabe".to_owned(),
            session_id: "sess-1".to_owned(),
            kind: NotificationKind::ApprovalWaiting,
            reference: "R-3".to_owned(),
            is_shown_in_prompt: true,
            rule_title: "Guard credentials".to_owned(),
            requested_by: grdr_model::RequesterContainment::Standard,
        },
    ];
    let coalesced = coalesce_notifications(&items);
    assert_eq!(coalesced.len(), 2);
    let standard = coalesced
        .iter()
        .find(|n| n.reference == "R-1")
        .expect("standard notification");
    assert_eq!(standard.count, 2);
    assert_eq!(standard.deep_link, "grdr://approval/R-1");
    assert!(!standard.title.starts_with("Sandboxed"));
    let contained = coalesced
        .iter()
        .find(|n| n.reference == "R-4")
        .expect("contained notification");
    assert_eq!(contained.count, 1);
    assert_eq!(contained.deep_link, "grdr://approval/R-4");
    assert!(contained.title.starts_with("Sandboxed approval waiting"));
    assert_ne!(standard.coalesce_key, contained.coalesce_key);
}

#[test]
fn accessibility_and_catalogue_icon_resolution_work_without_hardcoded_vendors() {
    let mut vm = AppVm::demo();
    let _ = reduce(&mut vm, Intent::ToggleContrast);
    let _ = reduce(&mut vm, Intent::ToggleMotion);
    assert_eq!(vm.preferences.contrast, ContrastMode::High);
    assert_eq!(vm.preferences.motion, MotionMode::Reduced);

    assert_eq!(
        resolve_agent_icon_key("cli", &["terminal".to_owned()]),
        "nav.test"
    );
    assert_eq!(
        resolve_agent_icon_key("ide", &["editor".to_owned()]),
        "layers"
    );
    assert_eq!(
        resolve_agent_icon_key("cloud", &["browser".to_owned()]),
        "globe"
    );

    let kill_eff = reduce(&mut vm, Intent::TriggerPauseProtection);
    assert!(matches!(
        kill_eff.as_slice(),
        [Effect::ProposeWidening { .. }]
    ));

    let confirm_kill = reduce(&mut vm, Intent::ConfirmPauseProtection);
    assert!(matches!(
        confirm_kill.as_slice(),
        [Effect::ConfirmWideningStepUp {
            target_id,
            target_value,
        }] if grdr_schema::special_actions::special_action_class(target_id)
            == Some(grdr_schema::special_actions::SpecialActionClass::KillSwitch)
            && target_value == "pause"
    ));

    let unreachable = reduce(
        &mut vm,
        Intent::MarkUnreachable {
            reason: "GRDR-IPC-0001: pipe unavailable".to_owned(),
            discovered_agents: Vec::new(),
            agent_scan: AgentScanState::Complete,
        },
    );
    assert!(unreachable.is_empty());
    assert_eq!(vm.home.view_state, ViewState::Unreachable);
    assert_eq!(vm.activity.view_state, ViewState::Unreachable);
    assert_eq!(vm.rules.view_state, ViewState::Unreachable);
    assert_eq!(vm.privacy.view_state, ViewState::Unreachable);
    assert_eq!(vm.first_run.view_state, ViewState::Unreachable);
    assert_eq!(vm.home.tiles[0].metric, "Unavailable");
    assert_eq!(vm.home.tiles[1].metric, "Unavailable");
}

#[test]
fn rollback_failed_effect_restores_optimistic_rule_mode_and_grant() {
    let mut vm = AppVm::demo();
    let prev = vm.clone();
    let effects = reduce(
        &mut vm,
        Intent::SetRuleMode {
            rule_id: "essentials.cred-store.read".to_owned(),
            next_mode: ModeLevel::Block,
        },
    );
    assert_eq!(effects.len(), 1);
    assert_eq!(
        vm.rules
            .rules
            .iter()
            .find(|r| r.id == "essentials.cred-store.read")
            .expect("rule")
            .mode,
        ModeLevel::Block
    );
    rollback_failed_effect(&mut vm, &effects[0], &prev);
    assert_eq!(
        vm.rules
            .rules
            .iter()
            .find(|r| r.id == "essentials.cred-store.read")
            .expect("rule")
            .mode,
        ModeLevel::Ask
    );

    let grant_id = vm.settings.active_grants[0].grant_id.clone();
    let prev2 = vm.clone();
    let g_effects = reduce(&mut vm, Intent::RevokeGrant { grant_id });
    assert!(vm.settings.active_grants.is_empty());
    rollback_failed_effect(&mut vm, &g_effects[0], &prev2);
    assert_eq!(vm.settings.active_grants.len(), 1);

    let prev3 = vm.clone();
    let preset_effects = reduce(&mut vm, Intent::SelectRulePreset(RulePreset::Stricter));
    assert_eq!(preset_effects.len(), 3);
    assert_eq!(vm.rules.preset, Some(RulePreset::Stricter));
    rollback_failed_effect(&mut vm, &preset_effects[1], &prev3);
    assert_eq!(vm.rules.preset, None);
    let failed_rule = match &preset_effects[1] {
        Effect::ApplyLocalRuleMode { rule_id, .. } => rule_id.clone(),
        other => panic!("unexpected effect: {other:?}"),
    };
    assert_eq!(
        vm.rules
            .rules
            .iter()
            .find(|r| r.id == failed_rule)
            .expect("rule")
            .mode,
        prev3
            .rules
            .rules
            .iter()
            .find(|r| r.id == failed_rule)
            .expect("prev rule")
            .mode
    );

    let mut first_run_vm = AppVm::demo();
    first_run_vm.home.install_profile = InstallProfile::User;
    first_run_vm.first_run.selected_profile = InstallProfile::Protected;
    let prev_fr = first_run_vm.clone();
    let fr_effects = reduce(&mut first_run_vm, Intent::ConfirmProtection);
    assert_eq!(
        first_run_vm
            .first_run
            .steps
            .iter()
            .find(|s| s.id == "confirm-mode")
            .expect("step")
            .state,
        SetupStepState::Done
    );
    rollback_failed_effect(&mut first_run_vm, &fr_effects[0], &prev_fr);
    assert_eq!(
        first_run_vm
            .first_run
            .steps
            .iter()
            .find(|s| s.id == "confirm-mode")
            .expect("step")
            .state,
        prev_fr
            .first_run
            .steps
            .iter()
            .find(|s| s.id == "confirm-mode")
            .expect("prev step")
            .state
    );
}
