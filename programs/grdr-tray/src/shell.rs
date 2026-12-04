// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::process::Command;

use grdr_os_clock::{Clock, SystemClock};
use grdr_strings::{Locale, MessageKey};
use grdr_ui_model::{
    MessageRef, NotificationKind, NotificationVm, PauseState, RenderTier, TrayVm, detect_locale,
    kill_switch_approval_args, say,
};
use grdr_wire::limits::{EmbeddedLimits, embedded_limits};
use grdr_wire::messages::LocalCommandKind;
use grdr_wire::peer_auth::Profile;
use serde::{Deserialize, Serialize};

use crate::ipc::TrayError;
use crate::ipc_transport::send_local_command;
use crate::shell_os::{dispatch_os_notification, resolve_sibling_binary};

#[cfg(feature = "dev")]
pub use crate::shell_os::render_tray_preview_png;
pub use crate::shell_os::{
    autostart_spec, autostart_spec_for_platform, escape_desktop_exec, escape_plist_xml,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TrayAction {
    StatusBanner,
    OpenApprovalPrompt { request_id: String },
    OpenMainUi { route: String },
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

pub struct NativeOsTrayShell {
    profile: Profile,
    endpoint_override: Option<String>,
    last_menu: Vec<TrayMenuEntry>,
    last_surface_summary: Option<String>,
    snoozed_until_epoch_s: Option<i64>,
    last_health_status: Option<String>,
    should_quit: bool,
    #[cfg(windows)]
    host: Option<crate::tray_host::TrayHost>,
    #[cfg(windows)]
    native_icon: bool,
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
            #[cfg(windows)]
            host: None,
            #[cfg(windows)]
            native_icon: false,
        }
    }

    /// Shows a persistent icon in the notification area (long-running watch mode only).
    pub fn enable_native_icon(&mut self) {
        #[cfg(windows)]
        {
            self.native_icon = true;
        }
    }

    /// Waits up to `wait` for a menu click and returns its action; sleeps where no native icon exists.
    pub fn wait_for_action(&mut self, wait: std::time::Duration) -> Option<TrayAction> {
        #[cfg(windows)]
        if let Some(host) = &self.host {
            let id = host.next_click(wait)?;
            return self
                .last_menu
                .iter()
                .find(|entry| entry.id == id && entry.enabled)
                .map(|entry| entry.action.clone());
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
        let locale = detect_locale();
        self.last_surface_summary = Some(say(
            locale,
            MessageKey::TrayMenuStatus,
            &[
                ("state", &tray.surface_state.label(locale)),
                ("summary", &tray.status_line),
            ],
        ));
        let now_s = current_wall_epoch_s();
        if self
            .snoozed_until_epoch_s
            .is_some_and(|until| until <= now_s)
        {
            self.snoozed_until_epoch_s = None;
        }
        #[cfg(windows)]
        {
            if !self.native_icon {
                return Ok(());
            }
            let tooltip = self.last_surface_summary.clone().unwrap_or_default();
            if self.host.is_none() {
                self.host = Some(crate::tray_host::TrayHost::start(&tooltip)?);
            }
            if let Some(host) = self.host.as_mut() {
                host.update(tray.surface_state, &tooltip, menu, menu_divider_after)?;
            }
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
            TrayAction::OpenApprovalPrompt { request_id } => {
                validate_cli_identifier("approval request", request_id)?;
                let bin = resolve_sibling_binary("grdr-approve", self.profile)?;
                let mut cmd = Command::new(bin);
                cmd.args(["--locale", detect_locale().code(), "--request", request_id]);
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

fn limit_usize(raw: u64) -> usize {
    usize::try_from(raw).unwrap_or(usize::MAX)
}

fn max_snooze_minutes(limits: &EmbeddedLimits) -> u16 {
    u16::try_from(limits.tray_snooze_long_min).unwrap_or(u16::MAX)
}

fn snooze_options(limits: &EmbeddedLimits) -> [u16; 3] {
    [
        limits.tray_snooze_short_min,
        limits.tray_snooze_medium_min,
        limits.tray_snooze_long_min,
    ]
    .map(|m| u16::try_from(m).unwrap_or(u16::MAX))
}

fn entry(
    id: impl Into<String>,
    locale: Locale,
    message: MessageRef,
    enabled: bool,
    action: TrayAction,
) -> TrayMenuEntry {
    TrayMenuEntry {
        id: id.into(),
        label: message.render(locale),
        label_ref: message,
        enabled,
        action,
    }
}

/// Builds the tray menu in canonical order (`design/28` section 7). Every label is a language
/// token carried as a `MessageRef`; an item that is off says why.
#[must_use]
pub fn build_tray_menu(
    tray: &TrayVm,
    locale: Locale,
    agent_caller: bool,
    limits: &EmbeddedLimits,
) -> Vec<TrayMenuEntry> {
    let frozen = tray.pause_state == PauseState::Paused;
    let state = tray.surface_state.label(locale);
    let mut entries = vec![entry(
        "status",
        locale,
        MessageRef::new(
            MessageKey::TrayMenuStatus,
            &[("state", &state), ("summary", &tray.status_line)],
        ),
        false,
        TrayAction::StatusBanner,
    )];

    for item in tray
        .pending_approvals
        .iter()
        .take(limit_usize(limits.tray_max_pending_menu_items))
    {
        entries.push(entry(
            format!("pending-{}", item.id),
            locale,
            MessageRef::new(
                MessageKey::TrayMenuReviewRequest,
                &[("rule", &item.rule_title), ("agent", &item.agent_name)],
            ),
            !agent_caller,
            TrayAction::OpenApprovalPrompt {
                request_id: item.id.clone(),
            },
        ));
    }

    entries.push(entry(
        "open-brand",
        locale,
        MessageRef::new(MessageKey::TrayMenuOpen, &[]),
        true,
        TrayAction::OpenMainUi {
            route: "home".to_owned(),
        },
    ));
    entries.push(entry(
        "my-activity",
        locale,
        MessageRef::new(
            MessageKey::TrayMenuActivity,
            &[("summary", &tray.recent_summary)],
        ),
        true,
        TrayAction::OpenActivity,
    ));
    entries.push(entry(
        "privacy-data",
        locale,
        MessageRef::new(MessageKey::TrayMenuPrivacy, &[]),
        true,
        TrayAction::OpenPrivacy,
    ));

    let snooze_off = if agent_caller {
        Some(MessageKey::TrayMenuSnoozeOffAgent)
    } else if frozen {
        Some(MessageKey::TrayMenuSnoozeOffFrozen)
    } else {
        None
    };
    let options = snooze_options(limits);
    if let Some(reason) = snooze_off {
        entries.push(entry(
            "snooze-off",
            locale,
            MessageRef::new(reason, &[]),
            false,
            TrayAction::SnoozeApprovals {
                minutes: options.iter().copied().min().unwrap_or_default(),
            },
        ));
    } else {
        for minutes in options {
            entries.push(entry(
                format!("snooze-{minutes}"),
                locale,
                MessageRef::new(
                    MessageKey::TrayMenuSnooze,
                    &[("minutes", &minutes.to_string())],
                ),
                true,
                TrayAction::SnoozeApprovals { minutes },
            ));
        }
    }

    let (kill_key, kill_enabled) = match (agent_caller, frozen) {
        (true, _) => (MessageKey::TrayMenuFreezeOffAgent, false),
        (false, true) => (MessageKey::TrayMenuResume, true),
        (false, false) => (MessageKey::TrayMenuFreeze, true),
    };
    entries.push(entry(
        "kill-switch",
        locale,
        MessageRef::new(kill_key, &[]),
        kill_enabled,
        TrayAction::KillSwitchStepUp { resume: frozen },
    ));
    entries.push(entry(
        "run-diagnostics",
        locale,
        MessageRef::new(MessageKey::TrayMenuDiagnostics, &[]),
        true,
        TrayAction::RunDiagnostics,
    ));
    entries.push(entry(
        "check-health",
        locale,
        MessageRef::new(MessageKey::TrayMenuHealth, &[]),
        true,
        TrayAction::CheckHealth,
    ));
    entries.push(entry(
        "quit-tray",
        locale,
        MessageRef::new(MessageKey::TrayMenuQuit, &[]),
        true,
        TrayAction::QuitTray,
    ));

    entries
}

/// Where the tray menu draws a separator, shared by the native icon and the preview render.
#[must_use]
pub fn menu_divider_after(idx: usize, entry: &TrayMenuEntry) -> bool {
    idx == 0 || entry.id == "privacy-data" || entry.id == "kill-switch"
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
