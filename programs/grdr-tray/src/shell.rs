// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::process::Command;

use grdr_os_clock::{Clock, SystemClock};
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use grdr_strings::MessageKey;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
use grdr_ui_model::say;
use grdr_ui_model::{
    MessageRef, NotificationKind, NotificationVm, RenderTier, RouteId, TrayVm, detect_locale,
    kill_switch_approval_args,
};
use grdr_wire::limits::{EmbeddedLimits, embedded_limits};
use grdr_wire::messages::LocalCommandKind;
use grdr_wire::peer_auth::Profile;
use serde::{Deserialize, Serialize};

use crate::ipc::TrayError;
use crate::ipc_transport::send_local_command;
#[cfg(target_os = "linux")]
use crate::linux_tray::TrayHost;
#[cfg(target_os = "macos")]
use crate::macos_tray::TrayHost;
use crate::shell_os::{dispatch_os_notification, resolve_sibling_binary};
#[cfg(windows)]
use crate::tray_host::TrayHost;
use crate::tray_menu::max_snooze_minutes;

#[cfg(feature = "dev")]
pub use crate::shell_os::render_tray_preview_png;
pub use crate::shell_os::{
    autostart_plan, autostart_spec, autostart_spec_for_platform, current_autostart_plan,
    escape_desktop_exec, escape_plist_xml,
};
pub use crate::tray_menu::{build_tray_menu, menu_divider_after};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TrayAction {
    StatusBanner,
    OpenApprovalPrompt { request_id: String },
    OpenMainUi { route: RouteId },
    OpenActivity,
    OpenPrivacy,
    SnoozeApprovals { minutes: u16 },
    KillSwitchStepUp { resume: bool },
    RunDiagnostics,
    CheckHealth,
    QuitTray,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayMenuEntry {
    pub id: String,
    pub label: String,
    pub label_ref: MessageRef,
    pub enabled: bool,
    pub action: TrayAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartSpec {
    pub os_target: String,
    pub path_hint: String,
    pub payload: String,
}

/// Who starts the tray at sign-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "owner", rename_all = "snake_case")]
pub enum AutostartPlan {
    /// The tray carries its own autostart entry.
    Tray(AutostartSpec),
    /// The package's startup task starts the tray; a person turns it off in Windows Settings.
    Package { package_full_name: String },
}

#[derive(Clone, Debug)]
pub struct NotificationBudgetTracker {
    cooldown_s: i64,
    last_sent_at: BTreeMap<String, i64>,
}

pub trait TrayShell {
    fn sync_tray(&mut self, tray: &TrayVm, menu: &[TrayMenuEntry]) -> Result<(), TrayError>;
    fn emit_notification(&mut self, notice: &NotificationVm) -> Result<(), TrayError>;
    fn launch_action(&mut self, action: &TrayAction, tier: RenderTier) -> Result<(), TrayError>;
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
enum NativeIcon {
    Disabled,
    Starting,
    Running(TrayHost),
}

pub struct NativeOsTrayShell {
    profile: Profile,
    endpoint_override: Option<String>,
    last_menu: Vec<TrayMenuEntry>,
    snoozed_until_epoch_s: Option<i64>,
    last_health_status: Option<String>,
    should_quit: bool,
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    native_icon: NativeIcon,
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
            snoozed_until_epoch_s: None,
            last_health_status: None,
            should_quit: false,
            #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
            native_icon: NativeIcon::Disabled,
        }
    }

    /// Shows a persistent icon in the notification area (long-running watch mode only).
    pub fn enable_native_icon(&mut self) {
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        if matches!(self.native_icon, NativeIcon::Disabled) {
            self.native_icon = NativeIcon::Starting;
        }
    }

    /// Reports the active native desktop integration surface when running on Linux.
    #[must_use]
    pub fn native_status(&self) -> Option<&'static str> {
        #[cfg(target_os = "linux")]
        if let NativeIcon::Running(host) = &self.native_icon {
            return Some(host.status());
        }
        None
    }

    /// Presents device status and any pending approval review actions from a Linux launcher entry.
    #[cfg(target_os = "linux")]
    pub fn show_desktop_status(
        &mut self,
        tray: &TrayVm,
        menu: &[TrayMenuEntry],
        tier: RenderTier,
    ) -> Result<(), TrayError> {
        let locale = detect_locale();
        let state = tray.surface_state.label(locale);
        let waiting = tray.pending_count.to_string();
        let summary = say(
            locale,
            MessageKey::TrayLinuxStatus,
            &[
                ("state", &state),
                ("summary", &tray.status_line),
                ("waiting", &waiting),
            ],
        );
        println!("{summary}");
        if let Some(action) = crate::linux_notifications::show_status(&summary, menu)? {
            self.launch_action(&action, tier)?;
        }
        Ok(())
    }

    /// Waits up to `wait` for a menu click and returns its action; sleeps where no native icon exists.
    pub fn wait_for_action(&mut self, wait: std::time::Duration) -> Option<TrayAction> {
        #[cfg(any(windows, target_os = "macos"))]
        if let NativeIcon::Running(host) = &self.native_icon {
            let id = host.next_click(wait)?;
            return self
                .last_menu
                .iter()
                .find(|entry| entry.id == id && entry.enabled)
                .map(|entry| entry.action.clone());
        }
        #[cfg(target_os = "linux")]
        if let NativeIcon::Running(host) = &self.native_icon {
            return host.next_click(wait).map(|entry| entry.action);
        }
        std::thread::sleep(wait);
        None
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
    /// `cooldown_s` is `endpoint.prompts.block_toast_cooldown_s` from `contracts/limits.toml`.
    #[must_use]
    pub fn new(cooldown_s: u64) -> Self {
        Self {
            cooldown_s: i64::try_from(cooldown_s).unwrap_or(i64::MAX),
            last_sent_at: BTreeMap::new(),
        }
    }

    /// Suppresses repeats of one coalesce key inside the cooldown window.
    pub fn filter_due(&mut self, notices: Vec<NotificationVm>, now_s: i64) -> Vec<NotificationVm> {
        let mut out = Vec::new();
        for item in notices {
            if let Some(prev) = self.last_sent_at.get(&item.coalesce_key)
                && now_s.saturating_sub(*prev) < self.cooldown_s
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
        let now_s = current_wall_epoch_s();
        if self
            .snoozed_until_epoch_s
            .is_some_and(|until| until <= now_s)
        {
            self.snoozed_until_epoch_s = None;
        }
        #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
        {
            let locale = detect_locale();
            let tooltip = say(
                locale,
                MessageKey::TrayMenuStatus,
                &[
                    ("state", &tray.surface_state.label(locale)),
                    ("summary", &tray.status_line),
                ],
            );
            if matches!(self.native_icon, NativeIcon::Starting) {
                self.native_icon = NativeIcon::Running(TrayHost::start(&tooltip)?);
            }
            if let NativeIcon::Running(host) = &mut self.native_icon {
                host.update(tray, &tooltip, menu, locale)?;
            }
        }
        Ok(())
    }

    fn emit_notification(&mut self, notice: &NotificationVm) -> Result<(), TrayError> {
        if notice.kind != NotificationKind::DaemonHealth && self.is_snoozed(current_wall_epoch_s())
        {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let NativeIcon::Running(host) = &self.native_icon {
            return host.notify(notice);
        }
        dispatch_os_notification(notice)
    }

    fn launch_action(&mut self, action: &TrayAction, tier: RenderTier) -> Result<(), TrayError> {
        match action {
            TrayAction::OpenApprovalPrompt { request_id } => {
                validate_cli_identifier("approval request", request_id)?;
                let bin = resolve_sibling_binary("grdr-approve", self.profile)?;
                let mut cmd = Command::new(bin);
                cmd.args(["--locale", detect_locale().code(), "--request", request_id]);
                spawn_checked(&mut cmd, "grdr-approve")
            }
            TrayAction::OpenMainUi { route } => {
                let route = route.as_id();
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
                    route: RouteId::Activity,
                },
                tier,
            ),
            TrayAction::OpenPrivacy => self.launch_action(
                &TrayAction::OpenMainUi {
                    route: RouteId::SettingsPrivacy,
                },
                tier,
            ),
            TrayAction::KillSwitchStepUp { resume } => {
                let bin = resolve_sibling_binary("grdr-approve", self.profile)?;
                let mut cmd = Command::new(bin);
                cmd.args(kill_switch_approval_args(detect_locale(), *resume));
                spawn_checked(&mut cmd, "grdr-approve")
            }
            TrayAction::RunDiagnostics => {
                let cli_bin = resolve_sibling_binary("grdr", self.profile)?;
                let mut cmd = Command::new(cli_bin);
                cmd.arg("doctor");
                spawn_checked(&mut cmd, "grdr diagnostics")
            }
            TrayAction::SnoozeApprovals { minutes } => {
                let max_snooze = max_snooze_minutes(&tray_limits()?);
                if *minutes == 0 || *minutes > max_snooze {
                    return Err(TrayError::InvalidDeepLink(format!(
                        "invalid snooze window {minutes}m (expected 1..={max_snooze})"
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

fn tray_limits() -> Result<EmbeddedLimits, TrayError> {
    embedded_limits().map_err(|e| TrayError::DaemonIpc(format!("embedded limits unavailable: {e}")))
}

fn current_wall_epoch_s() -> i64 {
    SystemClock::new()
        .now_wall()
        .map(|t| t.as_second())
        .unwrap_or(0)
}
