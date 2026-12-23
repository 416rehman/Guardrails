// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_schema::special_actions::{SpecialActionClass, rule_id_for_class};
use grdr_strings::{Locale, MessageKey};
use grdr_wire::limits::embedded_limits;

use crate::{
    AppVm, ContrastMode, DaemonConnectionState, Effect, InstallProfile, Intent, ModeLevel,
    MotionMode, PauseState, RulePreset, SetupStepState, ThemeChoice, ViewState, WideningProposalVm,
    build_offline_vm, hydrate_from_live, mode_label, say,
};

/// The id of the pending confirmation that moves every rule to Watch.
pub const WATCH_ONLY_PRESET_ID: &str = "preset.watch_only";

/// Enters the confirmation state, remembering the daemon-reported state it started from.
fn begin_pause_confirm(app: &mut AppVm) {
    if app.settings.pause_state != PauseState::PendingConfirm {
        app.settings.pause_confirm_from = Some(app.settings.pause_state);
    }
    app.settings.pause_state = PauseState::PendingConfirm;
}

fn kill_switch_rule_id() -> String {
    rule_id_for_class(SpecialActionClass::KillSwitch)
        .unwrap_or_default()
        .to_owned()
}

fn read_only_effect(app: &AppVm, key: MessageKey) -> Vec<Effect> {
    vec![Effect::NotifyReadOnly {
        reason: say(app.preferences.locale, key, &[]),
    }]
}

/// Pure view-model state transition enforcing narrowing-immediate, widening-proposal, and
/// agent-caller refusal (`design/28` requirements R4, R5, and S-17).
pub fn reduce(app: &mut AppVm, intent: Intent) -> Vec<Effect> {
    match intent {
        Intent::Navigate(screen) => {
            app.screen = screen;
            Vec::new()
        }
        Intent::ToggleTheme => {
            app.preferences.theme = match app.preferences.theme {
                ThemeChoice::Light => ThemeChoice::Dark,
                ThemeChoice::Dark => ThemeChoice::Light,
            };
            Vec::new()
        }
        Intent::ToggleContrast => {
            app.preferences.contrast = match app.preferences.contrast {
                ContrastMode::Standard => ContrastMode::High,
                ContrastMode::High => ContrastMode::Standard,
            };
            Vec::new()
        }
        Intent::ToggleMotion => {
            app.preferences.motion = match app.preferences.motion {
                MotionMode::Standard => MotionMode::Reduced,
                MotionMode::Reduced => MotionMode::Standard,
            };
            Vec::new()
        }
        Intent::SelectLocale(locale) => {
            app.preferences.locale = locale;
            Vec::new()
        }
        Intent::ToggleTechnicalDetail => {
            app.preferences.show_technical_detail = !app.preferences.show_technical_detail;
            Vec::new()
        }
        Intent::SelectSession(session_id) => {
            app.activity.selected_session_id = Some(session_id);
            Vec::new()
        }
        Intent::FilterActivity(filter) => {
            app.activity.filter = filter;
            Vec::new()
        }
        Intent::InspectReceipt { reference } => {
            app.activity.inspected_receipt_ref = Some(reference.clone());
            vec![Effect::InspectWhyCard { reference }]
        }
        Intent::DismissWhyCard => {
            app.activity.inspected_receipt_ref = None;
            Vec::new()
        }
        Intent::TriageReviewCluster { cluster_id, action } => {
            if app.agent_caller {
                return read_only_effect(app, MessageKey::UiModelRefuseTriage);
            }
            if let Some(cluster) = app
                .activity
                .review_clusters
                .iter_mut()
                .find(|c| c.id == cluster_id)
            {
                cluster.decided = true;
            }
            vec![Effect::ApplyReviewDecision { cluster_id, action }]
        }
        Intent::OpenWebConsole { route } => vec![Effect::OpenWebConsole { route }],
        Intent::SelectInstallProfile(profile) => {
            if app.agent_caller {
                return read_only_effect(app, MessageKey::UiModelRefuseProfile);
            }
            app.first_run.selected_profile = profile;
            app.first_run.profile_picked = true;
            if app.home.install_profile == InstallProfile::Protected
                && profile == InstallProfile::User
            {
                let locale = app.preferences.locale;
                let user_mode = say(locale, MessageKey::CommonModeUser, &[]);
                let proposal = WideningProposalVm {
                    target_id: "install_profile".to_owned(),
                    title: say(
                        locale,
                        MessageKey::UiWidenProfileTitle,
                        &[("profile", &user_mode)],
                    ),
                    detail: say(locale, MessageKey::UiWidenProfileDetail, &[]),
                    from_label: say(locale, MessageKey::CommonModeProtected, &[]),
                    to_label: user_mode,
                    target_value: "User".to_owned(),
                    requires_step_up: true,
                    time_lock_seconds: widening_time_lock_seconds(),
                };
                app.pending_widening = Some(proposal.clone());
                app.settings.pending_widening = Some(proposal);
                return vec![Effect::ProposeWidening {
                    rule_id: "install.profile.user".to_owned(),
                    target_mode: ModeLevel::Watch,
                }];
            }
            app.pending_widening = None;
            app.settings.pending_widening = None;
            app.home.install_profile = profile;
            app.settings.install_profile = profile;
            vec![Effect::ApplyInstallProfile { profile }]
        }
        Intent::ConfirmWidening => {
            if app.agent_caller {
                return read_only_effect(app, MessageKey::UiModelRefuseWidening);
            }
            let Some(proposal) = app.pending_widening.take() else {
                return Vec::new();
            };
            app.settings.pending_widening = None;
            app.rules.pending_widening_rule_id = None;
            if proposal.target_id == WATCH_ONLY_PRESET_ID {
                return watch_only_effects(app);
            }
            vec![Effect::ConfirmWideningStepUp {
                target_id: proposal.target_id,
                target_value: proposal.target_value,
            }]
        }
        Intent::DismissWidening => {
            app.pending_widening = None;
            app.settings.pending_widening = None;
            app.first_run.selected_profile = app.home.install_profile;
            app.first_run.profile_picked = true;
            app.rules.pending_widening_rule_id = None;
            if app.settings.pause_state == PauseState::PendingConfirm {
                app.settings.pause_state = app
                    .settings
                    .pause_confirm_from
                    .take()
                    .unwrap_or(PauseState::Active);
            }
            Vec::new()
        }
        Intent::ConfirmProtection => {
            if app.agent_caller {
                return read_only_effect(app, MessageKey::UiModelRefuseProtection);
            }
            let profile = app.first_run.selected_profile;
            if app.home.install_profile == InstallProfile::Protected
                && profile == InstallProfile::User
            {
                return reduce(app, Intent::SelectInstallProfile(InstallProfile::User));
            }
            app.home.install_profile = profile;
            app.settings.install_profile = profile;
            if let Some(step) = app
                .first_run
                .steps
                .iter_mut()
                .find(|s| s.id == "confirm-mode")
            {
                step.state = SetupStepState::Done;
            }
            vec![Effect::ApplyInstallProfile { profile }]
        }
        Intent::OpenApproval { request_id } => {
            if app.agent_caller {
                return read_only_effect(app, MessageKey::UiModelRefuseApprove);
            }
            vec![Effect::LaunchApprove { request_id }]
        }
        Intent::RevokeGrant { grant_id } => {
            if app.agent_caller {
                return read_only_effect(app, MessageKey::UiModelRefuseRevoke);
            }
            app.settings
                .active_grants
                .retain(|g| g.grant_id != grant_id);
            vec![Effect::RevokeGrant { grant_id }]
        }
        Intent::TriggerPauseProtection => {
            if app.agent_caller {
                return read_only_effect(app, MessageKey::UiModelRefusePause);
            }
            match app.settings.pause_state {
                PauseState::Paused => {
                    begin_pause_confirm(app);
                    vec![Effect::TogglePauseProtection { pause: false }]
                }
                PauseState::Active | PauseState::PendingConfirm => {
                    begin_pause_confirm(app);
                    vec![Effect::ProposeWidening {
                        rule_id: kill_switch_rule_id(),
                        target_mode: ModeLevel::Off,
                    }]
                }
            }
        }
        Intent::ConfirmPauseProtection => {
            if app.agent_caller {
                return read_only_effect(app, MessageKey::UiModelRefusePauseConfirm);
            }
            if app.settings.pause_state == PauseState::Paused {
                begin_pause_confirm(app);
                return vec![Effect::TogglePauseProtection { pause: false }];
            }
            app.pending_widening = None;
            app.settings.pending_widening = None;
            vec![Effect::ConfirmWideningStepUp {
                target_id: kill_switch_rule_id(),
                target_value: "pause".to_owned(),
            }]
        }
        Intent::TriggerDiagnostics => vec![Effect::RunDiagnostics],
        Intent::CopyText { text } => vec![Effect::CopyText { text }],
        Intent::SelectRulePreset(preset) => {
            if app.agent_caller {
                return read_only_effect(app, MessageKey::UiModelRefusePreset);
            }
            if !app.rules.reported() {
                return Vec::new();
            }
            let current = app.rules.preset;
            if matches!(preset, RulePreset::WatchOnly) {
                let locale = app.preferences.locale;
                let proposal = WideningProposalVm {
                    target_id: WATCH_ONLY_PRESET_ID.to_owned(),
                    title: say(locale, MessageKey::UiWidenPresetWatchTitle, &[]),
                    detail: say(locale, MessageKey::UiWidenPresetWatchDetail, &[]),
                    from_label: current.map_or_else(
                        || "\u{2014}".to_owned(),
                        |preset| preset_label(locale, preset),
                    ),
                    to_label: preset_label(locale, preset),
                    target_value: "Watch".to_owned(),
                    requires_step_up: true,
                    time_lock_seconds: widening_time_lock_seconds(),
                };
                app.pending_widening = Some(proposal.clone());
                app.settings.pending_widening = Some(proposal);
                app.rules.pending_widening_rule_id = Some(WATCH_ONLY_PRESET_ID.to_owned());
                return vec![Effect::ProposeWidening {
                    rule_id: WATCH_ONLY_PRESET_ID.to_owned(),
                    target_mode: ModeLevel::Watch,
                }];
            }
            app.rules.preset = Some(preset);
            app.rules.pending_widening_rule_id = None;
            app.pending_widening = None;
            app.settings.pending_widening = None;
            let mut effects = Vec::new();
            let target = match preset {
                RulePreset::Stricter => ModeLevel::Block,
                RulePreset::Recommended => ModeLevel::Ask,
                RulePreset::WatchOnly => ModeLevel::Watch,
            };
            for rule in &mut app.rules.rules {
                if !rule.locked && !rule.mode.is_widening(target) && rule.mode != target {
                    rule.mode = target;
                    effects.push(Effect::ApplyLocalRuleMode {
                        rule_id: rule.id.clone(),
                        mode: target,
                    });
                }
            }
            effects
        }
        Intent::SetRuleMode { rule_id, next_mode } => {
            if app.agent_caller {
                return read_only_effect(app, MessageKey::UiModelRefuseRuleMode);
            }
            let Some(rule) = app.rules.rules.iter_mut().find(|r| r.id == rule_id) else {
                return Vec::new();
            };
            if rule.locked {
                return read_only_effect(app, MessageKey::UiModelRefuseLockedRule);
            }
            let current = rule.mode;
            let title = rule.title.clone();
            if current.is_widening(next_mode) {
                let locale = app.preferences.locale;
                let proposal = WideningProposalVm {
                    target_id: format!("rule:{rule_id}"),
                    title: say(locale, MessageKey::UiWidenRuleTitle, &[("title", &title)]),
                    detail: say(
                        locale,
                        MessageKey::UiWidenRuleDetail,
                        &[
                            ("from", &mode_label(locale, current)),
                            ("to", &mode_label(locale, next_mode)),
                        ],
                    ),
                    from_label: mode_label(locale, current),
                    to_label: mode_label(locale, next_mode),
                    target_value: format!("{next_mode:?}"),
                    requires_step_up: true,
                    time_lock_seconds: widening_time_lock_seconds(),
                };
                app.pending_widening = Some(proposal.clone());
                app.settings.pending_widening = Some(proposal);
                app.rules.pending_widening_rule_id = Some(rule_id.clone());
                vec![Effect::ProposeWidening {
                    rule_id,
                    target_mode: next_mode,
                }]
            } else {
                rule.mode = next_mode;
                app.rules.pending_widening_rule_id = None;
                app.pending_widening = None;
                app.settings.pending_widening = None;
                vec![Effect::ApplyLocalRuleMode {
                    rule_id,
                    mode: next_mode,
                }]
            }
        }
        Intent::ApplyLiveSnapshot(snapshot) => {
            hydrate_from_live(app, *snapshot);
            Vec::new()
        }
        Intent::MarkUnreachable {
            reason,
            discovered_agents,
            agent_scan,
        } => {
            let offline = build_offline_vm(
                app.home.install_profile,
                app.home.device_os,
                app.home.device_name.clone(),
                ViewState::Unreachable,
                Some(reason),
                discovered_agents,
            );
            app.view_state = if app.agent_caller {
                ViewState::ReadOnlyAgent
            } else {
                ViewState::Unreachable
            };
            app.connection_state = DaemonConnectionState::Offline;
            app.home.view_state = app.view_state;
            app.home.agent_scan = agent_scan;
            app.home.status_detail = offline.home.status_detail.clone();
            app.home.summary_line = offline.home.summary_line;
            app.home.agents_summary = offline.home.agents_summary;
            app.home.calls_summary = offline.home.calls_summary;
            app.home.tiles = offline.home.tiles;
            app.home.health_conditions = offline.home.health_conditions;
            if !offline.home.agents.is_empty() {
                app.home.agents = offline.home.agents;
                app.home.boundary_pct = offline.home.boundary_pct;
            }
            app.first_run.view_state = app.view_state;
            app.first_run.status_detail = offline.first_run.status_detail;
            app.activity.view_state = app.view_state;
            app.activity.status_detail = offline.activity.status_detail;
            app.rules.view_state = app.view_state;
            app.rules.status_detail = offline.rules.status_detail;
            app.privacy.view_state = app.view_state;
            app.privacy.status_detail = offline.privacy.status_detail;
            app.settings.view_state = app.view_state;
            app.settings.status_detail = offline.settings.status_detail;
            Vec::new()
        }
    }
}

/// How long a weaker-protection change waits in the User profile (`endpoint.prompts`).
fn widening_time_lock_seconds() -> Option<u64> {
    embedded_limits()
        .ok()
        .map(|limits| limits.user_widening_timelock_s)
}

fn preset_label(locale: Locale, preset: RulePreset) -> String {
    let key = match preset {
        RulePreset::Recommended => MessageKey::UiPresetRecommended,
        RulePreset::Stricter => MessageKey::UiPresetStricter,
        RulePreset::WatchOnly => MessageKey::UiPresetWatchOnly,
    };
    say(locale, key, &[])
}

/// Moves every unlocked rule to Watch: one confirmation for each rule that widens, a plain change
/// for the rest.
fn watch_only_effects(app: &mut AppVm) -> Vec<Effect> {
    app.rules.preset = Some(RulePreset::WatchOnly);
    let mut effects = Vec::new();
    for rule in &mut app.rules.rules {
        if rule.locked || rule.mode == ModeLevel::Watch {
            continue;
        }
        if rule.mode.is_widening(ModeLevel::Watch) {
            effects.push(Effect::ConfirmWideningStepUp {
                target_id: format!("rule:{}", rule.id),
                target_value: "Watch".to_owned(),
            });
        } else {
            rule.mode = ModeLevel::Watch;
            effects.push(Effect::ApplyLocalRuleMode {
                rule_id: rule.id.clone(),
                mode: ModeLevel::Watch,
            });
        }
    }
    effects
}

/// Reconciles optimistic `AppVm` state transitions back to `previous` when an IPC or CLI side effect fails.
pub fn rollback_failed_effect(app: &mut AppVm, effect: &Effect, previous: &AppVm) {
    match effect {
        Effect::ApplyLocalRuleMode { rule_id, .. } => {
            if let (Some(cur), Some(prev)) = (
                app.rules.rules.iter_mut().find(|r| r.id == *rule_id),
                previous.rules.rules.iter().find(|r| r.id == *rule_id),
            ) {
                cur.mode = prev.mode;
            }
            app.rules.preset = previous.rules.preset;
        }
        Effect::ApplyInstallProfile { .. } => {
            app.home.install_profile = previous.home.install_profile;
            app.settings.install_profile = previous.settings.install_profile;
            app.first_run.selected_profile = previous.first_run.selected_profile;
            app.first_run.profile_picked = previous.first_run.profile_picked;
            app.first_run.steps = previous.first_run.steps.clone();
        }
        Effect::ConfirmWideningStepUp { .. } => {
            app.pending_widening = previous.pending_widening.clone();
            app.settings.pending_widening = previous.settings.pending_widening.clone();
            app.rules.pending_widening_rule_id = previous.rules.pending_widening_rule_id.clone();
            app.settings.pause_state = previous.settings.pause_state;
            app.settings.pause_confirm_from = previous.settings.pause_confirm_from;
        }
        Effect::RevokeGrant { .. } => {
            app.settings.active_grants = previous.settings.active_grants.clone();
        }
        Effect::TogglePauseProtection { .. } => {
            app.settings.pause_state = previous.settings.pause_state;
            app.settings.pause_confirm_from = previous.settings.pause_confirm_from;
        }
        Effect::ApplyReviewDecision { .. } => {
            app.activity.review_clusters = previous.activity.review_clusters.clone();
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_schema::setup::{SetupLists, SetupPersona};
    use grdr_strings::Locale;

    #[test]
    fn first_run_steps_come_from_the_declared_developer_list() {
        let vm = AppVm::demo();
        let declared = SetupLists::embedded().expect("setup list");
        let ids: Vec<&str> = vm.first_run.steps.iter().map(|s| s.id.as_str()).collect();
        let want: Vec<&str> = declared
            .steps(SetupPersona::DeveloperDevice)
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(ids, want);
    }

    #[test]
    fn a_step_is_done_only_when_its_fact_is_read() {
        let steps = crate::sync_project::build_setup_steps(
            Locale::EnUs,
            &crate::sync_project::SetupFacts {
                reachable: true,
                agents_found: 0,
                profile: InstallProfile::User,
                has_receipts: false,
                grant_count: 0,
                rules_reported: false,
            },
        );
        assert!(steps.iter().all(|s| s.state != SetupStepState::Done));
        let unreachable = crate::sync_project::build_setup_steps(
            Locale::EnUs,
            &crate::sync_project::SetupFacts {
                reachable: false,
                agents_found: 9,
                profile: InstallProfile::Protected,
                has_receipts: true,
                grant_count: 3,
                rules_reported: true,
            },
        );
        assert!(
            unreachable
                .iter()
                .all(|s| s.state == SetupStepState::NotChecked)
        );
    }

    #[test]
    fn narrowing_applies_immediately_while_widening_emits_proposal() {
        let mut vm = AppVm::demo();
        let narrow = reduce(
            &mut vm,
            Intent::SetRuleMode {
                rule_id: "essentials.secret-exfil-egress".to_owned(),
                next_mode: ModeLevel::Ask,
            },
        );
        assert_eq!(
            narrow,
            vec![Effect::ApplyLocalRuleMode {
                rule_id: "essentials.secret-exfil-egress".to_owned(),
                mode: ModeLevel::Ask,
            }]
        );

        let widen = reduce(
            &mut vm,
            Intent::SetRuleMode {
                rule_id: "essentials.cred-store.read".to_owned(),
                next_mode: ModeLevel::Watch,
            },
        );
        assert_eq!(
            widen,
            vec![Effect::ProposeWidening {
                rule_id: "essentials.cred-store.read".to_owned(),
                target_mode: ModeLevel::Watch,
            }]
        );
    }

    #[test]
    fn protected_to_user_profile_requires_widening_confirmation() {
        let mut vm = AppVm::demo();
        assert_eq!(vm.home.install_profile, InstallProfile::Protected);
        let eff = reduce(&mut vm, Intent::SelectInstallProfile(InstallProfile::User));
        assert_eq!(
            eff,
            vec![Effect::ProposeWidening {
                rule_id: "install.profile.user".to_owned(),
                target_mode: ModeLevel::Watch,
            }]
        );
        assert_eq!(vm.home.install_profile, InstallProfile::Protected);
        assert_eq!(vm.settings.install_profile, InstallProfile::Protected);
        assert!(vm.pending_widening.is_some());

        let confirm_eff = reduce(&mut vm, Intent::ConfirmWidening);
        assert_eq!(
            confirm_eff,
            vec![Effect::ConfirmWideningStepUp {
                target_id: "install_profile".to_owned(),
                target_value: "User".to_owned(),
            }]
        );
        assert_eq!(vm.home.install_profile, InstallProfile::Protected);
    }

    #[test]
    fn watch_only_confirms_each_widening_rule_by_its_real_mode() {
        let mut vm = AppVm::demo();
        vm.rules
            .rules
            .iter_mut()
            .for_each(|rule| rule.locked = false);
        let proposal = reduce(&mut vm, Intent::SelectRulePreset(RulePreset::WatchOnly));
        assert!(!proposal.is_empty());
        let confirmed = reduce(&mut vm, Intent::ConfirmWidening);
        let widening: Vec<_> = vm
            .rules
            .rules
            .iter()
            .filter(|rule| rule.mode.is_widening(ModeLevel::Watch))
            .collect();
        let steps = confirmed
            .iter()
            .filter(|effect| matches!(effect, Effect::ConfirmWideningStepUp { .. }))
            .count();
        assert_eq!(steps, widening.len());
        for effect in &confirmed {
            if let Effect::ConfirmWideningStepUp {
                target_id,
                target_value,
            } = effect
            {
                assert!(target_id.starts_with("rule:"));
                assert_eq!(target_value, "Watch");
            }
        }
    }

    #[test]
    fn inspect_receipt_and_triage_update_activity_state() {
        let mut vm = AppVm::demo();
        let why_eff = reduce(
            &mut vm,
            Intent::InspectReceipt {
                reference: "8F2KQ-M41TZW".to_owned(),
            },
        );
        assert_eq!(
            vm.activity.inspected_receipt_ref.as_deref(),
            Some("8F2KQ-M41TZW")
        );
        assert!(matches!(
            why_eff.as_slice(),
            [Effect::InspectWhyCard { .. }]
        ));

        let triage_eff = reduce(
            &mut vm,
            Intent::TriageReviewCluster {
                cluster_id: "rev-01".to_owned(),
                action: "suppress".to_owned(),
            },
        );
        assert!(
            vm.activity
                .review_clusters
                .iter()
                .any(|c| c.id == "rev-01" && c.decided)
        );
        assert!(matches!(
            triage_eff.as_slice(),
            [Effect::ApplyReviewDecision { .. }]
        ));
    }

    #[test]
    fn agent_caller_refuses_all_mutations() {
        let mut vm = AppVm::demo();
        vm.agent_caller = true;
        let out = reduce(
            &mut vm,
            Intent::OpenApproval {
                request_id: "apr-1".to_owned(),
            },
        );
        assert!(matches!(out.as_slice(), [Effect::NotifyReadOnly { .. }]));

        let out_triage = reduce(
            &mut vm,
            Intent::TriageReviewCluster {
                cluster_id: "rev-01".to_owned(),
                action: "promote".to_owned(),
            },
        );
        assert!(matches!(
            out_triage.as_slice(),
            [Effect::NotifyReadOnly { .. }]
        ));
    }
}
