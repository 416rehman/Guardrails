// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::{Arc, Mutex};

use grdr_ui_model::{AppVm, Intent, ViewState, reduce};
use rune::Waker;

use crate::ipc_client::{
    DaemonUpdate, apply_rule_mode_remote, launch_approval_prompt, launch_web_console,
    launch_widening_confirmation, revoke_grant_remote, run_diagnostics_probe, spawn_polling_thread,
    toggle_kill_switch_remote,
};
use crate::ipc_transport::{current_os_kind, detect_agent_caller, detect_hostname, detect_profile};

const BRAND_MARK_PNG: &[u8] = include_bytes!("../assets/guardrails-mark.png");
const HERO_WAVE_LIGHT_PNG: &[u8] = include_bytes!("../assets/hero-wave-light.png");
const HERO_WAVE_DARK_PNG: &[u8] = include_bytes!("../assets/hero-wave-dark.png");

pub struct DesktopApp {
    pub vm: AppVm,
    pub last_notice: Option<String>,
    pub brand_mark: rune::Image,
    pub hero_wave_light: rune::Image,
    pub hero_wave_dark: rune::Image,
    pub sidebar_collapsed: bool,
    pub pending_update: Arc<Mutex<Option<DaemonUpdate>>>,
    pub waker: Option<Waker>,
}

impl DesktopApp {
    #[must_use]
    pub fn new(vm: AppVm) -> Self {
        let cache = rune::ImageCache::new(std::sync::Arc::new(|| {}));
        let brand_mark = cache.load(BRAND_MARK_PNG);
        let hero_wave_light = cache.load(HERO_WAVE_LIGHT_PNG);
        let hero_wave_dark = cache.load(HERO_WAVE_DARK_PNG);
        let _ = brand_mark.wait();
        let _ = hero_wave_light.wait();
        let _ = hero_wave_dark.wait();
        Self {
            vm,
            last_notice: None,
            brand_mark,
            hero_wave_light,
            hero_wave_dark,
            sidebar_collapsed: false,
            pending_update: Arc::new(Mutex::new(None)),
            waker: None,
        }
    }

    #[must_use]
    pub fn boot_live() -> Self {
        let os_kind = current_os_kind();
        let host = detect_hostname();
        let profile = detect_profile();
        let mut vm = AppVm::loading(profile, os_kind, host);
        if detect_agent_caller() {
            vm.agent_caller = true;
            vm.view_state = ViewState::ReadOnlyAgent;
        }
        Self::new(vm)
    }

    pub fn start_ipc(&mut self, waker: Waker) {
        self.waker = Some(waker.clone());
        spawn_polling_thread(Arc::clone(&self.pending_update), waker);
    }

    pub fn apply_pending_updates(&mut self) -> bool {
        let update = if let Ok(mut guard) = self.pending_update.lock() {
            guard.take()
        } else {
            None
        };
        let Some(event) = update else {
            return false;
        };
        match event {
            DaemonUpdate::Live(snapshot) => {
                let _ = reduce(&mut self.vm, Intent::ApplyLiveSnapshot(snapshot));
            }
            DaemonUpdate::Unreachable {
                reason,
                discovered_agents,
            } => {
                let _ = reduce(
                    &mut self.vm,
                    Intent::MarkUnreachable {
                        reason,
                        discovered_agents,
                    },
                );
            }
        }
        true
    }

    pub fn dispatch(&mut self, intent: Intent) {
        let previous = self.vm.clone();
        let effects = reduce(&mut self.vm, intent);
        self.apply_effects_with_runner(effects, &previous, execute_effect);
    }

    pub(crate) fn apply_effects_with_runner<F>(
        &mut self,
        effects: Vec<grdr_ui_model::Effect>,
        previous: &AppVm,
        mut runner: F,
    ) where
        F: FnMut(grdr_ui_model::InstallProfile, &grdr_ui_model::Effect) -> Result<String, String>,
    {
        let mut errors: Vec<String> = Vec::new();
        let mut last_ok: Option<String> = None;
        let profile = self.vm.home.install_profile;
        for effect in effects {
            match runner(profile, &effect) {
                Ok(notice) => {
                    if matches!(effect, grdr_ui_model::Effect::RunDiagnostics) {
                        self.vm.settings.diagnostic_code = Some(notice.clone());
                    }
                    last_ok = Some(notice);
                }
                Err(err) => {
                    grdr_ui_model::rollback_failed_effect(&mut self.vm, &effect, previous);
                    errors.push(err);
                }
            }
        }
        if !errors.is_empty() {
            self.last_notice = Some(errors.join(" | "));
        } else if let Some(ok) = last_ok {
            self.last_notice = Some(ok);
        }
    }
}

fn execute_effect(
    profile: grdr_ui_model::InstallProfile,
    effect: &grdr_ui_model::Effect,
) -> Result<String, String> {
    match effect {
        grdr_ui_model::Effect::ApplyLocalRuleMode { rule_id, mode } => {
            apply_rule_mode_remote(profile, rule_id, *mode)
        }
        grdr_ui_model::Effect::ApplyInstallProfile { profile: requested } => {
            if detect_profile() == *requested {
                Ok(format!("Confirmed {requested:?} protection profile"))
            } else {
                Err(format!(
                    "Changing endpoint profile to {requested:?} requires elevated OS installer handover"
                ))
            }
        }
        grdr_ui_model::Effect::ProposeWidening {
            rule_id,
            target_mode,
        } => Ok(format!(
            "Confirmation required to widen {rule_id} -> {}",
            target_mode.as_str()
        )),
        grdr_ui_model::Effect::ConfirmWideningStepUp {
            target_id,
            target_value,
        } => launch_widening_confirmation(profile, target_id, target_value),
        grdr_ui_model::Effect::LaunchApprove { request_id } => {
            launch_approval_prompt(profile, request_id)
        }
        grdr_ui_model::Effect::RevokeGrant { grant_id } => revoke_grant_remote(profile, grant_id),
        grdr_ui_model::Effect::TogglePauseProtection { pause } => {
            toggle_kill_switch_remote(profile, *pause)
        }
        grdr_ui_model::Effect::RunDiagnostics => Ok(run_diagnostics_probe(profile)),
        grdr_ui_model::Effect::CopyText { text } => {
            Ok(format!("Copied reference ({} chars)", text.len()))
        }
        grdr_ui_model::Effect::OpenWebConsole { route } => launch_web_console(profile, route),
        grdr_ui_model::Effect::InspectWhyCard { reference } => {
            Ok(format!("Inspecting Why Card for {reference}"))
        }
        grdr_ui_model::Effect::ApplyReviewDecision { cluster_id, action } => {
            Ok(format!("Applied review action '{action}' to {cluster_id}"))
        }
        grdr_ui_model::Effect::NotifyReadOnly { reason } => Ok(reason.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_ui_model::{InstallProfile, ModeLevel, RulePreset};

    #[test]
    fn partial_effect_failure_preserves_error_notice_and_rolls_back_preset() {
        let mut app = DesktopApp::new(AppVm::demo());
        let previous = app.vm.clone();
        let effects = reduce(&mut app.vm, Intent::SelectRulePreset(RulePreset::Stricter));
        assert_eq!(effects.len(), 2);

        let mut call_idx = 0usize;
        app.apply_effects_with_runner(effects, &previous, |_, _| {
            call_idx = call_idx.saturating_add(1);
            if call_idx == 1 {
                Err("first rule rejected by daemon".to_owned())
            } else {
                Ok("second rule updated".to_owned())
            }
        });

        assert_eq!(app.vm.rules.preset, RulePreset::Recommended);
        assert!(
            app.last_notice
                .as_deref()
                .is_some_and(|n| n.contains("first rule rejected"))
        );
        let first_rule = app
            .vm
            .rules
            .rules
            .iter()
            .find(|r| r.id == "essentials.cred-store.read")
            .expect("rule");
        assert_eq!(first_rule.mode, ModeLevel::Ask);

        let mut fr_app = DesktopApp::new(AppVm::demo());
        fr_app.vm.home.install_profile = InstallProfile::User;
        fr_app.vm.first_run.selected_profile = InstallProfile::Protected;
        let prev_fr = fr_app.vm.clone();
        let fr_effects = reduce(&mut fr_app.vm, Intent::ConfirmProtection);
        fr_app.apply_effects_with_runner(fr_effects, &prev_fr, |_, _| {
            Err("requires elevated OS installer handover".to_owned())
        });
        assert_eq!(fr_app.vm.home.install_profile, InstallProfile::User);
        assert!(
            !fr_app
                .vm
                .first_run
                .steps
                .iter()
                .find(|s| s.id == "turn-on-protection")
                .expect("step")
                .done
        );
    }
}
