// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::process::Command;

use grdr_os_clock::{Clock, SystemClock};
use grdr_strings::{BRAND_SHORT_NAME, Locale};
use grdr_ui_model::{NotificationKind, NotificationVm, PauseState, RenderTier, TrayVm};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::LocalCommandKind;
use grdr_wire::peer_auth::Profile;
use serde::{Deserialize, Serialize};

use crate::ipc::TrayError;
use crate::ipc_transport::send_local_command;
use crate::shell_os::{dispatch_os_notification, resolve_sibling_binary};

pub use crate::shell_os::{
    autostart_spec, autostart_spec_for_platform, escape_desktop_exec, escape_plist_xml,
    render_tray_preview_png,
};

pub const MAX_PENDING_MENU_ITEMS: usize = 3;
pub const MAX_SNOOZE_MINUTES: u16 = 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TrayAction {
    StatusBanner,
    OpenApprovalPrompt { receipt_id: String },
    OpenMainUi { route: String },
    OpenActivity,
    OpenPrivacy,
    SnoozeApprovals { minutes: u16 },
    PauseProtectionStepUp,
    RunDiagnostics,
    CheckHealth,
    QuitTray,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayMenuEntry {
    pub id: String,
    pub label: String,
    pub enabled: bool,
    pub action: TrayAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartSpec {
    pub os_target: String,
    pub path_hint: String,
    pub payload: String,
}

#[derive(Clone, Debug, Default)]
pub struct NotificationBudgetTracker {
    last_sent_at: BTreeMap<String, i64>,
}

pub trait TrayShell {
    fn sync_tray(&mut self, tray: &TrayVm, menu: &[TrayMenuEntry]) -> Result<(), TrayError>;
    fn emit_notification(&mut self, notice: &NotificationVm) -> Result<(), TrayError>;
    fn launch_action(&mut self, action: &TrayAction, tier: RenderTier) -> Result<(), TrayError>;
}

pub struct NativeOsTrayShell {
    profile: Profile,
    endpoint_override: Option<String>,
    last_menu: Vec<TrayMenuEntry>,
    last_surface_summary: Option<String>,
    snoozed_until_epoch_s: Option<i64>,
    last_health_status: Option<String>,
    should_quit: bool,
}

#[derive(Default)]
pub struct RecordingTrayShell {
    pub menu_snapshots: Vec<Vec<TrayMenuEntry>>,
    pub sent_notifications: Vec<NotificationVm>,
    pub launched_actions: Vec<TrayAction>,
}

impl Default for NativeOsTrayShell {
    fn default() -> Self {
        Self::new(Profile::User, None)
    }
}

impl NativeOsTrayShell {
    #[must_use]
    pub fn new(profile: Profile, endpoint_override: Option<String>) -> Self {
        Self {
            profile,
            endpoint_override,
            last_menu: Vec::new(),
            last_surface_summary: None,
            snoozed_until_epoch_s: None,
            last_health_status: None,
            should_quit: false,
        }
    }

    #[must_use]
    pub fn should_quit(&self) -> bool {
        self.should_quit
    }

    #[must_use]
    pub fn last_health_status(&self) -> Option<&str> {
        self.last_health_status.as_deref()
    }

    #[must_use]
    pub fn is_snoozed(&self, now_s: i64) -> bool {
        self.snoozed_until_epoch_s
            .is_some_and(|until| until > now_s)
    }
}

impl NotificationBudgetTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Suppresses duplicate block toasts using the cooldown window from `contracts/limits.toml`.
    pub fn filter_due(&mut self, notices: Vec<NotificationVm>, now_s: i64) -> Vec<NotificationVm> {
        let block_cooldown = embedded_limits().map_or(300, |l| {
            i64::try_from(l.block_toast_cooldown_s).unwrap_or(300)
        });
        let mut out = Vec::new();
        for item in notices {
            let cooldown = match item.kind {
                NotificationKind::ActionBlocked => block_cooldown,
                NotificationKind::ApprovalWaiting | NotificationKind::DaemonHealth => 60,
            };
            if let Some(prev) = self.last_sent_at.get(&item.coalesce_key)
                && now_s.saturating_sub(*prev) < cooldown
            {
                continue;
            }
            self.last_sent_at.insert(item.coalesce_key.clone(), now_s);
            out.push(item);
        }
        out
    }
}

impl TrayShell for RecordingTrayShell {
    fn sync_tray(&mut self, _tray: &TrayVm, menu: &[TrayMenuEntry]) -> Result<(), TrayError> {
        self.menu_snapshots.push(menu.to_vec());
        Ok(())
    }

    fn emit_notification(&mut self, notice: &NotificationVm) -> Result<(), TrayError> {
        self.sent_notifications.push(notice.clone());
        Ok(())
    }

    fn launch_action(&mut self, action: &TrayAction, _tier: RenderTier) -> Result<(), TrayError> {
        self.launched_actions.push(action.clone());
        Ok(())
    }
}

impl TrayShell for NativeOsTrayShell {
    fn sync_tray(&mut self, tray: &TrayVm, menu: &[TrayMenuEntry]) -> Result<(), TrayError> {
        self.last_menu = menu.to_vec();
        self.last_surface_summary = Some(format!(
            "{}: {} ({} pending)",
            tray.surface_state.label(Locale::EnUs),
            tray.status_line,
            tray.pending_count
        ));
        let now_s = current_wall_epoch_s();
        if self
            .snoozed_until_epoch_s
            .is_some_and(|until| until <= now_s)
        {
            self.snoozed_until_epoch_s = None;
        }
        Ok(())
    }

    fn emit_notification(&mut self, notice: &NotificationVm) -> Result<(), TrayError> {
        if notice.kind != NotificationKind::DaemonHealth && self.is_snoozed(current_wall_epoch_s())
        {
            return Ok(());
        }
        dispatch_os_notification(notice)
    }

    fn launch_action(&mut self, action: &TrayAction, tier: RenderTier) -> Result<(), TrayError> {
        match action {
            TrayAction::OpenApprovalPrompt { receipt_id } => {
                validate_cli_identifier("receipt", receipt_id)?;
                let bin = resolve_sibling_binary("grdr-approve", self.profile)?;
                let mut cmd = Command::new(bin);
                cmd.args(["--receipt", receipt_id]);
                spawn_checked(&mut cmd, "grdr-approve")
            }
            TrayAction::OpenMainUi { route } => {
                if !is_valid_ui_route(route) {
                    return Err(TrayError::InvalidDeepLink(route.clone()));
                }
                match tier {
                    RenderTier::Full | RenderTier::Lite => {
                        if let Ok(desktop_bin) =
                            resolve_sibling_binary("grdr-desktop", self.profile)
                        {
                            let mut cmd = Command::new(desktop_bin);
                            cmd.args(["--route", route]);
                            return spawn_checked(&mut cmd, "grdr-desktop");
                        }
                    }
                    RenderTier::Web => {}
                }
                let cli_bin = resolve_sibling_binary("grdr", self.profile)?;
                let mut cmd = Command::new(cli_bin);
                cmd.args(["console", "open", "--route", route]);
                spawn_checked(&mut cmd, "grdr console")
            }
            TrayAction::OpenActivity => self.launch_action(
                &TrayAction::OpenMainUi {
                    route: "activity".to_owned(),
                },
                tier,
            ),
            TrayAction::OpenPrivacy => self.launch_action(
                &TrayAction::OpenMainUi {
                    route: "privacy".to_owned(),
                },
                tier,
            ),
            TrayAction::PauseProtectionStepUp => {
                let bin = resolve_sibling_binary("grdr-approve", self.profile)?;
                let mut cmd = Command::new(bin);
                cmd.args(build_pause_step_up_args());
                spawn_checked(&mut cmd, "grdr-approve")
            }
            TrayAction::RunDiagnostics => {
                let cli_bin = resolve_sibling_binary("grdr", self.profile)?;
                let mut cmd = Command::new(cli_bin);
                cmd.arg("doctor");
                spawn_checked(&mut cmd, "grdr diagnostics")
            }
            TrayAction::SnoozeApprovals { minutes } => {
                if *minutes == 0 || *minutes > MAX_SNOOZE_MINUTES {
                    return Err(TrayError::InvalidDeepLink(format!(
                        "invalid snooze window {minutes}m (expected 1..={MAX_SNOOZE_MINUTES})"
                    )));
                }
                let secs = i64::from(*minutes).saturating_mul(60);
                self.snoozed_until_epoch_s = Some(current_wall_epoch_s().saturating_add(secs));
                Ok(())
            }
            TrayAction::CheckHealth => {
                let resp = send_local_command(
                    self.profile,
                    self.endpoint_override.as_deref(),
                    LocalCommandKind::Ping,
                    String::new(),
                    Vec::new(),
                    0,
                )?;
                if !resp.ok {
                    return Err(TrayError::DaemonIpc(format!(
                        "{}: {}",
                        resp.error_code, resp.message
                    )));
                }
                self.last_health_status = Some(resp.message);
                Ok(())
            }
            TrayAction::QuitTray => {
                self.should_quit = true;
                Ok(())
            }
            TrayAction::StatusBanner => Ok(()),
        }
    }
}

#[must_use]
pub fn build_pause_step_up_args() -> [&'static str; 8] {
    [
        "--kind",
        "confirm-widening",
        "--rule-id",
        "device.kill_switch",
        "--canonical-call",
        "Pause local endpoint protection",
        "--why",
        "Pause local endpoint protection via tray",
    ]
}

fn validate_cli_identifier(label: &str, raw: &str) -> Result<(), TrayError> {
    if raw.trim().is_empty()
        || raw.trim() != raw
        || raw.starts_with('-')
        || raw.chars().any(char::is_control)
    {
        return Err(TrayError::InvalidDeepLink(format!(
            "invalid {label} identifier"
        )));
    }
    Ok(())
}

fn spawn_checked(cmd: &mut Command, binary_label: &str) -> Result<(), TrayError> {
    let mut child = cmd
        .spawn()
        .map_err(|e| TrayError::DaemonIpc(format!("failed launching {binary_label}: {e}")))?;
    if let Some(status) = child
        .try_wait()
        .map_err(|e| TrayError::DaemonIpc(format!("failed polling {binary_label} launch: {e}")))?
        && !status.success()
    {
        return Err(TrayError::DaemonIpc(format!(
            "{binary_label} exited immediately with {status}"
        )));
    }
    Ok(())
}

/// Builds the tray menu in canonical order (`design/28` section 7).
#[must_use]
pub fn build_tray_menu(tray: &TrayVm, locale: Locale, agent_caller: bool) -> Vec<TrayMenuEntry> {
    let brand_short = BRAND_SHORT_NAME;
    let mut entries = vec![TrayMenuEntry {
        id: "status".to_owned(),
        label: format!("{}: {}", tray.surface_state.label(locale), tray.status_line),
        enabled: false,
        action: TrayAction::StatusBanner,
    }];

    for item in tray.pending_approvals.iter().take(MAX_PENDING_MENU_ITEMS) {
        entries.push(TrayMenuEntry {
            id: format!("pending-{}", item.id),
            label: format!("Review request: {} ({})", item.rule_title, item.agent_name),
            enabled: !agent_caller,
            action: TrayAction::OpenApprovalPrompt {
                receipt_id: item.id.clone(),
            },
        });
    }

    entries.push(TrayMenuEntry {
        id: "open-brand".to_owned(),
        label: format!("Open {brand_short}"),
        enabled: true,
        action: TrayAction::OpenMainUi {
            route: "home".to_owned(),
        },
    });
    entries.push(TrayMenuEntry {
        id: "my-activity".to_owned(),
        label: format!("My activity ({})", tray.recent_summary),
        enabled: true,
        action: TrayAction::OpenActivity,
    });
    entries.push(TrayMenuEntry {
        id: "privacy-data".to_owned(),
        label: "Privacy and data".to_owned(),
        enabled: true,
        action: TrayAction::OpenPrivacy,
    });

    for mins in &tray.snooze_minutes {
        let bounded = (*mins).min(MAX_SNOOZE_MINUTES);
        entries.push(TrayMenuEntry {
            id: format!("snooze-{bounded}"),
            label: format!("Snooze approvals for {bounded} min"),
            enabled: !agent_caller && tray.pause_state == PauseState::Active,
            action: TrayAction::SnoozeApprovals { minutes: bounded },
        });
    }

    entries.push(TrayMenuEntry {
        id: "pause-protection".to_owned(),
        label: "Pause protection (requires confirmation)".to_owned(),
        enabled: !agent_caller,
        action: TrayAction::PauseProtectionStepUp,
    });
    entries.push(TrayMenuEntry {
        id: "run-diagnostics".to_owned(),
        label: "Run diagnostics".to_owned(),
        enabled: true,
        action: TrayAction::RunDiagnostics,
    });
    entries.push(TrayMenuEntry {
        id: "check-health".to_owned(),
        label: "Check daemon health".to_owned(),
        enabled: true,
        action: TrayAction::CheckHealth,
    });
    entries.push(TrayMenuEntry {
        id: "quit-tray".to_owned(),
        label: "Quit tray (protection keeps running)".to_owned(),
        enabled: true,
        action: TrayAction::QuitTray,
    });

    entries
}

fn current_wall_epoch_s() -> i64 {
    SystemClock::new()
        .now_wall()
        .map(|t| t.as_second())
        .unwrap_or(0)
}

fn is_valid_ui_route(route: &str) -> bool {
    matches!(
        route,
        "home" | "first-run" | "activity" | "rules" | "privacy" | "settings"
    )
}
