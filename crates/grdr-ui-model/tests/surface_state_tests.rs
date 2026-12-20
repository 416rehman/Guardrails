// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_strings::Locale;
use grdr_ui_model::{
    AgentScanState, AppVm, DeviceSurfaceState, Effect, InstallProfile, Intent, LiveReceiptInput,
    LiveSyncInput, ModeLevel, OsKind, PauseState, RulePreset, RuleRowVm, SetupStepState, ViewState,
    hydrate_from_live, reduce,
};

const ALL_STATES: [DeviceSurfaceState; 7] = [
    DeviceSurfaceState::Protected,
    DeviceSurfaceState::RequestsOnly,
    DeviceSurfaceState::ScanOnly,
    DeviceSurfaceState::Degraded,
    DeviceSurfaceState::SafeMode,
    DeviceSurfaceState::Stale,
    DeviceSurfaceState::Snoozed,
];

fn user_vm() -> AppVm {
    AppVm::loading(InstallProfile::User, OsKind::Windows, "host".to_owned())
}

#[test]
fn every_surface_state_has_its_own_label() {
    let labels: BTreeSet<String> = ALL_STATES
        .iter()
        .map(|state| state.label(Locale::EnUs))
        .collect();
    assert_eq!(labels.len(), ALL_STATES.len());
}

#[test]
fn healthy_device_has_no_limited_protection_headline() {
    let mut vm = user_vm();
    vm.home.view_state = ViewState::Ready;
    assert!(vm.limited_protection_headline().is_none());
}

#[test]
fn paused_device_gets_a_limited_protection_headline() {
    let mut vm = user_vm();
    vm.home.view_state = ViewState::Ready;
    vm.settings.pause_state = PauseState::Paused;
    assert_eq!(vm.surface_state(), DeviceSurfaceState::Snoozed);
    assert!(vm.limited_protection_headline().is_some());
}

fn snapshot(agent_scan: AgentScanState) -> LiveSyncInput {
    LiveSyncInput {
        install_profile: InstallProfile::User,
        device_os: OsKind::Windows,
        device_name: "host".to_owned(),
        daemon_version: None,
        organization_name: None,
        kill_switch_active: false,
        daemon_degraded_reason: None,
        stale_bundle: None,
        active_pack_ids: Vec::new(),
        spool_backlog: 0,
        receipts_total: 0,
        cluster_cap: 25,
        agents: Vec::new(),
        agent_scan,
        approvals: Vec::new(),
        receipts: Vec::new(),
        grants: Vec::new(),
        rules: Vec::new(),
        conditions: Vec::new(),
        last_sync_label: "live".to_owned(),
    }
}

#[test]
fn unfinished_agent_scan_is_partial_not_zero_agents() {
    let mut vm = user_vm();
    hydrate_from_live(&mut vm, snapshot(AgentScanState::Scanning));
    assert_eq!(vm.home.agent_scan, AgentScanState::Scanning);
    assert_eq!(vm.home.view_state, ViewState::Partial);
    assert!(vm.home.summary_line.contains("Scanning"));
}

#[test]
fn finished_agent_scan_with_no_agents_is_empty() {
    let mut vm = user_vm();
    hydrate_from_live(&mut vm, snapshot(AgentScanState::Complete));
    assert_eq!(vm.home.agent_scan, AgentScanState::Complete);
    assert_eq!(vm.home.view_state, ViewState::Empty);
}

#[test]
fn stale_and_degraded_views_get_a_limited_protection_headline() {
    for view_state in [ViewState::Stale, ViewState::Degraded] {
        let mut vm = user_vm();
        vm.home.view_state = view_state;
        assert!(vm.limited_protection_headline().is_some());
    }
}

#[test]
fn the_total_comes_from_the_daemon_and_the_window_is_labelled() {
    let mut vm = user_vm();
    let mut input = snapshot(AgentScanState::Complete);
    input.receipts_total = 5;
    hydrate_from_live(&mut vm, input);
    assert_eq!(vm.home.calls_total, 5);
    assert!(vm.home.calls_summary.starts_with("Newest 0"));
}

#[test]
fn figures_the_daemon_does_not_report_are_unavailable_never_invented() {
    let mut vm = user_vm();
    hydrate_from_live(&mut vm, snapshot(AgentScanState::Complete));
    assert_eq!(vm.home.daemon_version, "unavailable");
    assert_eq!(vm.privacy.local_retention_days, None);
    assert_eq!(vm.privacy.legal_hold_count, None);
    assert_eq!(vm.privacy.reidentification_reads, None);
    let pack = vm
        .home
        .tiles
        .iter()
        .find(|t| t.id == "tile-rules")
        .expect("pack tile");
    assert_eq!(pack.metric, "Not reported");
}

#[test]
fn the_pack_figure_is_the_packs_the_daemon_reports_not_the_rule_list() {
    let mut vm = user_vm();
    let mut input = snapshot(AgentScanState::Complete);
    input.rules = vec![RuleRowVm {
        id: "listed.rule".to_owned(),
        pack_id: "listed.pack".to_owned(),
        title: "Listed".to_owned(),
        description: String::new(),
        target_pattern: "*".to_owned(),
        mode: ModeLevel::Ask,
        floor_mode: ModeLevel::Off,
        locked: false,
        effective_note: String::new(),
    }];
    input.active_pack_ids = vec!["org.team".to_owned()];
    hydrate_from_live(&mut vm, input);
    let pack = vm
        .home
        .tiles
        .iter()
        .find(|t| t.id == "tile-rules")
        .expect("pack tile");
    assert!(pack.metric.contains("org.team"), "{}", pack.metric);
    assert!(!pack.metric.contains("listed.pack"), "{}", pack.metric);
}

#[test]
fn the_version_and_stale_flag_the_daemon_reports_reach_the_screens() {
    let mut vm = user_vm();
    let mut input = snapshot(AgentScanState::Complete);
    input.daemon_version = Some("1.4.2".to_owned());
    input.stale_bundle = Some(true);
    hydrate_from_live(&mut vm, input);
    assert_eq!(vm.home.daemon_version, "1.4.2");
    assert_eq!(vm.home.view_state, ViewState::Stale);
}

#[test]
fn a_scanning_device_shows_no_coverage_figure() {
    let mut vm = user_vm();
    hydrate_from_live(&mut vm, snapshot(AgentScanState::Scanning));
    let boundary = vm
        .home
        .tiles
        .iter()
        .find(|t| t.id == "tile-boundary")
        .expect("tile");
    assert_ne!(boundary.metric, "0%");
    assert_eq!(boundary.comparison, "Checking");
}

#[test]
fn rules_the_service_did_not_report_are_not_reported_and_the_preset_stays_unset() {
    let mut vm = user_vm();
    hydrate_from_live(&mut vm, snapshot(AgentScanState::Complete));
    assert!(!vm.rules.reported());
    assert_eq!(vm.rules.view_state, ViewState::Unavailable);
    assert_eq!(vm.rules.preset, None);
    let effects = reduce(&mut vm, Intent::SelectRulePreset(RulePreset::Stricter));
    assert!(effects.is_empty());
    assert_eq!(vm.rules.preset, None);
}

#[test]
fn setup_never_marks_a_step_done_that_the_screen_cannot_read() {
    let mut vm = user_vm();
    hydrate_from_live(&mut vm, snapshot(AgentScanState::Complete));
    let state_of = |id: &str| {
        vm.first_run
            .steps
            .iter()
            .find(|step| step.id == id)
            .map(|step| step.state)
    };
    assert_eq!(state_of("baseline-pack"), Some(SetupStepState::NotChecked));
    assert_eq!(state_of("local-receipts"), Some(SetupStepState::NotChecked));
    let done = vm
        .first_run
        .steps
        .iter()
        .filter(|step| step.state == SetupStepState::Done)
        .count();
    assert!(done <= 1);
}

#[test]
fn setup_offers_protected_in_a_writable_view_and_shows_the_current_profile_when_read_only() {
    let mut writable = user_vm();
    hydrate_from_live(&mut writable, snapshot(AgentScanState::Complete));
    assert_eq!(
        writable.first_run.selected_profile,
        InstallProfile::Protected
    );

    let mut read_only = user_vm();
    read_only.agent_caller = true;
    hydrate_from_live(&mut read_only, snapshot(AgentScanState::Complete));
    assert_eq!(read_only.first_run.selected_profile, InstallProfile::User);
    assert_eq!(
        read_only.first_run.recommended_profile,
        InstallProfile::Protected
    );
}

#[test]
fn a_weaker_protection_proposal_waits_for_the_configured_time_lock() {
    let mut vm = AppVm::demo();
    let effects = reduce(
        &mut vm,
        Intent::SetRuleMode {
            rule_id: "essentials.cred-store.read".to_owned(),
            next_mode: grdr_ui_model::ModeLevel::Off,
        },
    );
    assert!(matches!(
        effects.as_slice(),
        [Effect::ProposeWidening { .. }]
    ));
    let proposal = vm.pending_widening.expect("proposal");
    assert_eq!(
        proposal.time_lock_seconds,
        grdr_wire::limits::embedded_limits()
            .ok()
            .map(|limits| limits.user_widening_timelock_s)
    );
}

#[test]
fn choosing_a_preset_with_none_selected_applies_it() {
    let mut vm = AppVm::demo();
    assert_eq!(vm.rules.preset, None);
    let effects = reduce(&mut vm, Intent::SelectRulePreset(RulePreset::Stricter));
    assert!(!effects.is_empty());
    assert_eq!(vm.rules.preset, Some(RulePreset::Stricter));
}

#[test]
fn a_receipt_from_another_pack_shows_that_rules_real_title_and_action_label() {
    let mut vm = user_vm();
    let mut input = snapshot(AgentScanState::Complete);
    input.rules = vec![RuleRowVm {
        id: "acme.web-posts".to_owned(),
        pack_id: "acme.team".to_owned(),
        title: "Ask before posting to the web".to_owned(),
        description: String::new(),
        target_pattern: String::new(),
        mode: ModeLevel::Ask,
        floor_mode: ModeLevel::Off,
        locked: false,
        effective_note: String::new(),
    }];
    input.receipts = vec![LiveReceiptInput {
        receipt_id: "rcpt-acme".to_owned(),
        reference: "ref-acme".to_owned(),
        session_id: "sess-acme".to_owned(),
        agent_name: "Terminal Runner".to_owned(),
        action_class: grdr_model::ActionClass::NetRequest,
        verdict_kind: "block".to_owned(),
        decision_code: grdr_ui_model::decision_code(grdr_model::Verdict::Deny).to_owned(),
        rule_id: "acme.web-posts".to_owned(),
        rule_title: String::new(),
        target_preview: "https://api.example.test/".to_owned(),
        day_label: "Mon".to_owned(),
    }];
    hydrate_from_live(&mut vm, input);
    let cluster = vm.activity.review_clusters.first();
    assert_eq!(
        cluster.map(|c| c.rule_title.as_str()),
        Some("Ask before posting to the web")
    );
    assert_eq!(
        cluster.map(|c| c.bucket_label.as_str()),
        Some("Send a network request")
    );
}

#[test]
fn a_verdict_maps_to_one_stable_decision_word() {
    assert_eq!(
        grdr_ui_model::decision_code(grdr_model::Verdict::Deny),
        "deny"
    );
    assert_eq!(
        grdr_ui_model::decision_code(grdr_model::Verdict::StepUp),
        "step_up"
    );
}

#[test]
fn the_offline_banner_shows_the_code_and_never_a_pipe_path() {
    let vm = AppVm::unreachable(
        InstallProfile::User,
        OsKind::Windows,
        "host".to_owned(),
        "local daemon unreachable (GRDR-IPC-0003: local IPC endpoint unavailable: \\\\.\\pipe\\grdr-user-1)"
            .to_owned(),
        Vec::new(),
    );
    let detail = vm.home.status_detail.unwrap_or_default();
    assert!(detail.contains("GRDR-IPC-0003"));
    assert!(!detail.contains("pipe"));
}

fn ask_receipt() -> LiveReceiptInput {
    LiveReceiptInput {
        receipt_id: "r-1".to_owned(),
        reference: "a-1".to_owned(),
        session_id: "s-1".to_owned(),
        agent_name: "agent".to_owned(),
        action_class: grdr_model::ActionClass::FileRead,
        verdict_kind: "ask".to_owned(),
        decision_code: "ask".to_owned(),
        rule_id: "essentials.cred-store.read".to_owned(),
        rule_title: "Credential store".to_owned(),
        target_preview: "~/.ssh/id_ed25519".to_owned(),
        day_label: "today".to_owned(),
    }
}

#[test]
fn historical_ask_receipts_are_not_waiting_approvals() {
    let mut vm = user_vm();
    let mut input = snapshot(AgentScanState::Complete);
    input.receipts = vec![ask_receipt()];
    hydrate_from_live(&mut vm, input);
    assert!(vm.home.pending_approvals.is_empty());
}

#[test]
fn a_refresh_keeps_the_freeze_confirmation_until_the_daemon_reports_the_change() {
    let mut vm = user_vm();
    hydrate_from_live(&mut vm, snapshot(AgentScanState::Complete));
    reduce(&mut vm, Intent::TriggerPauseProtection);
    assert_eq!(vm.settings.pause_state, PauseState::PendingConfirm);
    hydrate_from_live(&mut vm, snapshot(AgentScanState::Complete));
    assert_eq!(vm.settings.pause_state, PauseState::PendingConfirm);
    let mut frozen = snapshot(AgentScanState::Complete);
    frozen.kill_switch_active = true;
    hydrate_from_live(&mut vm, frozen);
    assert_eq!(vm.settings.pause_state, PauseState::Paused);
}

#[test]
fn dismissing_the_freeze_confirmation_restores_the_daemon_state() {
    let mut vm = user_vm();
    hydrate_from_live(&mut vm, snapshot(AgentScanState::Complete));
    reduce(&mut vm, Intent::TriggerPauseProtection);
    reduce(&mut vm, Intent::DismissWidening);
    assert_eq!(vm.settings.pause_state, PauseState::Active);
    hydrate_from_live(&mut vm, snapshot(AgentScanState::Complete));
    assert_eq!(vm.settings.pause_state, PauseState::Active);
}
