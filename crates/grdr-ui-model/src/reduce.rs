// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use crate::{
    AppVm, ContrastMode, DaemonConnectionState, Effect, InstallProfile, Intent, ModeLevel,
    MotionMode, PauseState, RulePreset, ThemeChoice, ViewState, WideningProposalVm,
    build_offline_vm, hydrate_from_live,
};

fn read_only_effect(msg: &str) -> Vec<Effect> {
    vec![Effect::NotifyReadOnly {
        reason: msg.to_owned(),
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
                return read_only_effect("Agent callers cannot modify review triage status.");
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
                return read_only_effect("Agent callers cannot modify install profile.");
            }
            app.first_run.selected_profile = profile;
            if app.home.install_profile == InstallProfile::Protected
                && profile == InstallProfile::User
            {
                let proposal = WideningProposalVm {
                    target_id: "install_profile".to_owned(),
                    title: "Lower install profile to User mode".to_owned(),
                    detail: "User mode disables system-level tamper resistance and requires OS confirmation."
                        .to_owned(),
                    from_label: "Protected".to_owned(),
                    to_label: "User".to_owned(),
                    requires_step_up: true,
                    time_lock_seconds: Some(600),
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
                return read_only_effect("Agent callers cannot confirm widening changes.");
            }
            let Some(proposal) = app.pending_widening.take() else {
                return Vec::new();
            };
            app.settings.pending_widening = None;
            app.rules.pending_widening_rule_id = None;
            vec![Effect::ConfirmWideningStepUp {
                target_id: proposal.target_id,
                target_value: proposal.to_label,
            }]
        }
        Intent::DismissWidening => {
            app.pending_widening = None;
            app.settings.pending_widening = None;
            app.first_run.selected_profile = app.home.install_profile;
            app.rules.pending_widening_rule_id = None;
            if app.settings.pause_state == PauseState::PendingConfirm {
                app.settings.pause_state = PauseState::Active;
            }
            Vec::new()
        }
        Intent::ConfirmProtection => {
            if app.agent_caller {
                return read_only_effect("Agent callers cannot confirm protection settings.");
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
                .find(|s| s.id == "turn-on-protection")
            {
                step.done = true;
            }
            vec![Effect::ApplyInstallProfile { profile }]
        }
        Intent::OpenApproval { request_id } => {
            if app.agent_caller {
                return read_only_effect("Agent callers cannot approve requests.");
            }
            vec![Effect::LaunchApprove { request_id }]
        }
        Intent::RevokeGrant { grant_id } => {
            if app.agent_caller {
                return read_only_effect("Agent callers cannot revoke grants.");
            }
            app.settings
                .active_grants
                .retain(|g| g.grant_id != grant_id);
            vec![Effect::RevokeGrant { grant_id }]
        }
        Intent::TriggerPauseProtection => {
            if app.agent_caller {
                return read_only_effect("Agent callers cannot pause protection.");
            }
            match app.settings.pause_state {
                PauseState::Paused => {
                    app.settings.pause_state = PauseState::Active;
                    vec![Effect::TogglePauseProtection { pause: false }]
                }
                PauseState::Active | PauseState::PendingConfirm => {
                    app.settings.pause_state = PauseState::PendingConfirm;
                    vec![Effect::ProposeWidening {
                        rule_id: "device.kill_switch".to_owned(),
                        target_mode: ModeLevel::Off,
                    }]
                }
            }
        }
        Intent::ConfirmPauseProtection => {
            if app.agent_caller {
                return read_only_effect("Agent callers cannot confirm pause protection.");
            }
            if app.settings.pause_state == PauseState::Paused {
                app.settings.pause_state = PauseState::Active;
                return vec![Effect::TogglePauseProtection { pause: false }];
            }
            app.pending_widening = None;
            app.settings.pending_widening = None;
            vec![Effect::ConfirmWideningStepUp {
                target_id: "protection.pause".to_owned(),
                target_value: "pause".to_owned(),
            }]
        }
        Intent::TriggerDiagnostics => vec![Effect::RunDiagnostics],
        Intent::CopyText { text } => vec![Effect::CopyText { text }],
        Intent::SelectRulePreset(preset) => {
            if app.agent_caller {
                return read_only_effect("Agent callers cannot alter policy presets.");
            }
            if matches!(preset, RulePreset::WatchOnly) {
                let proposal = WideningProposalVm {
                    target_id: "preset.watch_only".to_owned(),
                    title: "Switch policy preset to Watch-only".to_owned(),
                    detail: "Watch-only stops blocking or prompting tool calls and requires OS confirmation.".to_owned(),
                    from_label: format!("{:?}", app.rules.preset),
                    to_label: "WatchOnly".to_owned(),
                    requires_step_up: true,
                    time_lock_seconds: Some(5),
                };
                app.pending_widening = Some(proposal.clone());
                app.settings.pending_widening = Some(proposal);
                app.rules.pending_widening_rule_id = Some("preset.watch_only".to_owned());
                return vec![Effect::ProposeWidening {
                    rule_id: "preset.watch_only".to_owned(),
                    target_mode: ModeLevel::Watch,
                }];
            }
            app.rules.preset = preset;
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
                return read_only_effect("Agent callers cannot modify rule enforcement modes.");
            }
            let Some(rule) = app.rules.rules.iter_mut().find(|r| r.id == rule_id) else {
                return Vec::new();
            };
            if rule.locked {
                return read_only_effect("Locked rules cannot be changed locally.");
            }
            let current = rule.mode;
            let title = rule.title.clone();
            if current.is_widening(next_mode) {
                let mode_name = |m: ModeLevel| match m {
                    ModeLevel::Off => "Off",
                    ModeLevel::Watch => "Watch",
                    ModeLevel::Ask => "Ask",
                    ModeLevel::Block => "Block",
                };
                let proposal = WideningProposalVm {
                    target_id: format!("rule:{rule_id}"),
                    title: format!("Widen rule: {title}"),
                    detail: format!(
                        "Lowering enforcement from {} to {} weakens local guardrails and requires OS confirmation.",
                        mode_name(current),
                        mode_name(next_mode),
                    ),
                    from_label: format!("{current:?}"),
                    to_label: format!("{next_mode:?}"),
                    requires_step_up: true,
                    time_lock_seconds: Some(5),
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
            app.home.status_detail = offline.home.status_detail.clone();
            app.home.summary_line = offline.home.summary_line;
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
            app.first_run.steps = previous.first_run.steps.clone();
        }
        Effect::ConfirmWideningStepUp { .. } => {
            app.pending_widening = previous.pending_widening.clone();
            app.settings.pending_widening = previous.settings.pending_widening.clone();
            app.rules.pending_widening_rule_id = previous.rules.pending_widening_rule_id.clone();
            app.settings.pause_state = previous.settings.pause_state;
        }
        Effect::RevokeGrant { .. } => {
            app.settings.active_grants = previous.settings.active_grants.clone();
        }
        Effect::TogglePauseProtection { .. } => {
            app.settings.pause_state = previous.settings.pause_state;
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

    #[test]
    fn first_run_opens_with_three_of_six_steps_ticked() {
        let vm = AppVm::demo();
        assert_eq!(vm.first_run.steps.len(), 6);
        assert_eq!(vm.first_run.steps.iter().filter(|s| s.done).count(), 3);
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
