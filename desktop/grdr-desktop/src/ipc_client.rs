// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::words::tr_with;
use grdr_agents::{AgentCatalogue, discover_local_agents as discover_agents_fs};
use grdr_model::AssuranceLevel;
use grdr_schema::special_actions::{SpecialActionClass, special_action_class};
use grdr_strings::MessageKey;
use grdr_ui_model::{
    HookState,
    AgentScanState, AgentStatusVm, ControlMode, InstallProfile, LiveAgentInput, LiveSyncInput,
    RouteId, detect_locale, failure_text, kill_switch_approval_args, resolve_agent_icon_key, say,
    with_code,
};
use grdr_wire::messages::LocalCommandKind;
use grdr_wire::peer_auth::Profile;

/// The variable programs started from here read to show their dialogs in the same language.
const LOCALE_ENV: &str = "GRDR_LOCALE";

use crate::ipc_decode::validate_cli_identifier;
use crate::ipc_snapshot::query_live_snapshot;

use crate::ipc_transport::{
    current_os_kind, detect_hostname, detect_profile, send_local_command, to_wire_profile,
};

#[derive(Clone, Debug)]
pub enum DaemonUpdate {
    Live(Box<LiveSyncInput>),
    Unreachable {
        reason: String,
        discovered_agents: Vec<AgentStatusVm>,
        agent_scan: AgentScanState,
    },
}

#[must_use]
pub fn discover_local_agents() -> (Vec<LiveAgentInput>, Vec<AgentStatusVm>) {
    let Ok(catalogue) = AgentCatalogue::embedded() else {
        return (Vec::new(), Vec::new());
    };
    let model_profile = match detect_profile() {
        InstallProfile::Protected => grdr_model::InstallProfile::Protected,
        InstallProfile::User => grdr_model::InstallProfile::User,
    };
    let report = discover_agents_fs(model_profile, "grdr-hook", &grdr_peer_os::OsLocalFs);
    let manifests: BTreeMap<String, _> = catalogue
        .agents()
        .iter()
        .map(|m| (m.id.clone(), m))
        .collect();

    let mut live = Vec::new();
    let mut offline = Vec::new();
    for entry in report.agents {
        let meta = manifests.get(&entry.id);
        let kind = meta.map_or_else(|| entry.kind.clone(), |m| m.kind.clone());
        let surfaces = meta.map_or_else(Vec::new, |m| m.surfaces.clone());
        let icon_key = resolve_agent_icon_key(&kind, &surfaces);
        let level_code = match entry.assurance_level {
            AssuranceLevel::Al0Inventoried => "AL0",
            AssuranceLevel::Al1Observed => "AL1",
            AssuranceLevel::Al2Guided => "AL2",
            AssuranceLevel::Al3Contained => "AL3",
            AssuranceLevel::Al4Enforced => "AL4",
        };
        let hook_configured = entry.hook_installed
            || matches!(
                entry.assurance_level,
                AssuranceLevel::Al2Guided
                    | AssuranceLevel::Al3Contained
                    | AssuranceLevel::Al4Enforced
            );
        let hook = if entry.protection == grdr_model::HookProtection::NeedsRepair {
            HookState::NeedsRepair
        } else if hook_configured {
            HookState::Installed
        } else {
            HookState::Missing
        };
        let sandbox_active = matches!(
            entry.assurance_level,
            AssuranceLevel::Al3Contained | AssuranceLevel::Al4Enforced
        );
        live.push(LiveAgentInput {
            id: entry.id.clone(),
            harness_id: entry.id.clone(),
            display_name: entry.name.clone(),
            catalogue_kind: kind.clone(),
            surfaces,
            assurance_level: level_code.to_owned(),
            hook,
            sandbox_active,
            active_sessions: 0,
        });
        offline.push(AgentStatusVm {
            id: entry.id.clone(),
            harness_id: entry.id,
            name: entry.name,
            icon_key,
            assurance_level: level_code.to_owned(),
            hook_health: if hook == HookState::NeedsRepair {
                say(
                    detect_locale(),
                    MessageKey::UiModelHooksNeedsRepair,
                    &[("agent", &kind)],
                )
            } else if hook_configured {
                say(detect_locale(), MessageKey::UiAgentHooksFoundOffline, &[])
            } else {
                say(detect_locale(), MessageKey::UiAgentScanOnly, &[])
            },
            control_mode: if sandbox_active {
                ControlMode::Boundary
            } else if hook_configured {
                ControlMode::Request
            } else {
                ControlMode::Observe
            },
            active_sessions: 0,
        });
    }
    (live, offline)
}

/// Local agent scan result, cached between polls so a slow filesystem walk never delays status.
struct AgentScan {
    live: Vec<LiveAgentInput>,
    offline: Vec<AgentStatusVm>,
}

fn publish(shared: &Mutex<Option<DaemonUpdate>>, waker: &rune::Waker, update: DaemonUpdate) {
    if let Ok(mut guard) = shared.lock() {
        *guard = Some(update);
    }
    waker();
}

pub fn spawn_polling_thread(
    shared: Arc<Mutex<Option<DaemonUpdate>>>,
    waker: rune::Waker,
    agent_caller: bool,
) {
    let limits = match grdr_wire::limits::embedded_limits() {
        Ok(limits) => limits,
        Err(err) => {
            publish(
                &shared,
                &waker,
                DaemonUpdate::Unreachable {
                    reason: format!("GRDR-DESK-0002: embedded limits unavailable: {err}"),
                    discovered_agents: Vec::new(),
                    agent_scan: AgentScanState::Complete,
                },
            );
            return;
        }
    };
    let connected_ms = limits.desktop_poll_connected_ms;
    let max_backoff_ms = limits.desktop_poll_max_backoff_ms;
    if let Err(err) = std::thread::Builder::new()
        .name("grdr-desktop-ipc".to_owned())
        .spawn(move || {
            let profile = to_wire_profile(detect_profile());
            let mut delay_ms = connected_ms;
            let mut scan: Option<AgentScan> = None;
            loop {
                let update = poll_once(profile, scan.as_ref(), agent_caller);
                let connected = matches!(update, DaemonUpdate::Live(_));
                publish(&shared, &waker, update);
                let first_pass = scan.is_none();
                let (live, offline) = discover_local_agents();
                scan = Some(AgentScan { live, offline });
                if first_pass {
                    continue;
                }
                delay_ms = if connected {
                    connected_ms
                } else {
                    delay_ms.saturating_mul(2).min(max_backoff_ms)
                };
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
        })
    {
        eprintln!("GRDR-DESK-0001: failed starting daemon polling thread: {err}");
    }
}

#[must_use]
fn poll_once(profile: Profile, scan: Option<&AgentScan>, agent_caller: bool) -> DaemonUpdate {
    let device_os = current_os_kind();
    let device_name = detect_hostname();
    let live_agents = scan.map_or_else(Vec::new, |s| s.live.clone());
    let agent_scan = scan.map_or(AgentScanState::Scanning, |_| AgentScanState::Complete);
    match query_live_snapshot(
        profile,
        device_os,
        &device_name,
        live_agents,
        agent_scan,
        agent_caller,
    ) {
        Ok(sync) => DaemonUpdate::Live(Box::new(sync)),
        Err(reason) => DaemonUpdate::Unreachable {
            reason,
            discovered_agents: scan.map_or_else(Vec::new, |s| s.offline.clone()),
            agent_scan,
        },
    }
}

/// Why an effect did not happen. `Said` is a sentence the app wrote, shown as it is; `Raw` is text
/// from a transport or a child process, shown only as one sentence and its quoted code.
#[derive(Debug)]
pub enum EffectFailure {
    Said(String),
    Raw(String),
}

impl From<String> for EffectFailure {
    fn from(raw: String) -> Self {
        Self::Raw(raw)
    }
}

impl EffectFailure {
    pub(crate) fn said(key: MessageKey) -> Self {
        Self::Said(say(detect_locale(), key, &[]))
    }

    /// The words the banner shows for this failure.
    #[must_use]
    pub fn notice(&self, locale: grdr_strings::Locale) -> String {
        match self {
            Self::Said(sentence) => sentence.clone(),
            Self::Raw(raw) => failure_text(locale, raw),
        }
    }
}

pub fn launch_approval_prompt(
    profile: InstallProfile,
    request_id: &str,
) -> Result<String, EffectFailure> {
    validate_cli_identifier("approval request", request_id)?;
    let bin = crate::ipc_transport::resolve_sibling_binary("grdr", profile)?;
    let mut child = Command::new(bin)
        .env(LOCALE_ENV, detect_locale().code())
        .args(["approvals", "approve", "--", request_id])
        .spawn()
        .map_err(|_| EffectFailure::said(MessageKey::UiFailLaunch))?;
    if let Some(status) = child
        .try_wait()
        .map_err(|_| EffectFailure::said(MessageKey::UiFailLaunch))?
        && !status.success()
    {
        return Err(EffectFailure::said(MessageKey::UiFailDialogExited));
    }
    Ok(tr_with(
        MessageKey::DesktopNoticeOpenedApproval,
        &[("id", request_id)],
    ))
}

/// The `grdr mode set` word for an approved target mode; a mode that is not one of the four is
/// refused, never turned into another.
pub(crate) fn rule_mode_arg(target_value: &str) -> Result<&'static str, EffectFailure> {
    match target_value.to_ascii_lowercase().as_str() {
        "off" => Ok("off"),
        "watch" => Ok("watch"),
        "ask" => Ok("ask"),
        "block" => Ok("block"),
        _ => Err(EffectFailure::said(MessageKey::UiFailUnknownMode)),
    }
}

pub fn launch_widening_confirmation(
    profile: InstallProfile,
    target_id: &str,
    target_value: &str,
) -> Result<String, EffectFailure> {
    let bin = crate::ipc_transport::resolve_sibling_binary("grdr", profile)?;
    let mut cmd = Command::new(bin);
    cmd.env(LOCALE_ENV, detect_locale().code());
    if special_action_class(target_id) == Some(SpecialActionClass::KillSwitch) {
        return toggle_kill_switch_remote(profile, true);
    } else if target_id == "install_profile" {
        cmd.args(["protection", "lower-profile"]);
    } else {
        let rule_key = target_id.strip_prefix("rule:").unwrap_or(target_id);
        validate_cli_identifier("rule", rule_key)?;
        let mode_arg = rule_mode_arg(target_value)?;
        cmd.args(["mode", "set", "--rule", rule_key, "--mode", mode_arg]);
    }
    let mut child = cmd
        .spawn()
        .map_err(|_| EffectFailure::said(MessageKey::UiFailLaunch))?;
    if let Some(status) = child
        .try_wait()
        .map_err(|_| EffectFailure::said(MessageKey::UiFailLaunch))?
        && !status.success()
    {
        return Err(EffectFailure::said(MessageKey::UiFailDialogExited));
    }
    Ok(tr_with(
        MessageKey::DesktopNoticeRequestedConfirmation,
        &[("target", target_id), ("value", target_value)],
    ))
}

pub fn apply_rule_mode_remote(
    profile: InstallProfile,
    rule_id: &str,
    mode: grdr_ui_model::ModeLevel,
) -> Result<String, EffectFailure> {
    validate_cli_identifier("rule", rule_id)?;
    let mode_arg = match mode {
        grdr_ui_model::ModeLevel::Off => "off",
        grdr_ui_model::ModeLevel::Watch => "watch",
        grdr_ui_model::ModeLevel::Ask => "ask",
        grdr_ui_model::ModeLevel::Block => "block",
    };
    let bin = crate::ipc_transport::resolve_sibling_binary("grdr", profile)?;
    let output = Command::new(bin)
        .args(["mode", "set", "--rule", rule_id, "--mode", mode_arg])
        .output()
        .map_err(|_| EffectFailure::said(MessageKey::UiFailLaunch))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let reason = if detail.is_empty() {
            format!("grdr mode set failed ({})", output.status)
        } else {
            detail
        };
        return Err(EffectFailure::Raw(reason));
    }
    Ok(tr_with(
        MessageKey::DesktopNoticeAppliedMode,
        &[
            ("mode", &grdr_ui_model::mode_label(detect_locale(), mode)),
            ("rule", rule_id),
        ],
    ))
}

pub fn launch_web_console(
    profile: InstallProfile,
    route: RouteId,
) -> Result<String, EffectFailure> {
    let safe_route = route.as_id();
    let bin = crate::ipc_transport::resolve_sibling_binary("grdr", profile)?;
    let mut child = Command::new(bin)
        .args(["console", "open", "--route", safe_route])
        .spawn()
        .map_err(|_| EffectFailure::said(MessageKey::UiFailLaunch))?;
    if let Some(status) = child
        .try_wait()
        .map_err(|_| EffectFailure::said(MessageKey::UiFailLaunch))?
        && !status.success()
    {
        return Err(EffectFailure::said(MessageKey::UiFailLaunch));
    }
    Ok(tr_with(
        MessageKey::DesktopNoticeOpeningConsole,
        &[("route", safe_route)],
    ))
}

/// Opens the OS approval for freezing, or for resuming, every agent action on this device.
pub fn toggle_kill_switch_remote(
    profile: InstallProfile,
    pause: bool,
) -> Result<String, EffectFailure> {
    let bin = crate::ipc_transport::resolve_approver_binary(profile)?;
    let args = kill_switch_approval_args(detect_locale(), !pause);
    let mut child = Command::new(bin)
        .args(args)
        .spawn()
        .map_err(|_| EffectFailure::said(MessageKey::UiFailLaunch))?;
    if let Some(status) = child
        .try_wait()
        .map_err(|_| EffectFailure::said(MessageKey::UiFailLaunch))?
        && !status.success()
    {
        return Err(EffectFailure::said(MessageKey::UiFailDialogExited));
    }
    Ok(say(
        detect_locale(),
        if pause {
            MessageKey::TrayFreezeCall
        } else {
            MessageKey::TrayResumeCall
        },
        &[],
    ))
}

pub fn run_diagnostics_probe(profile: InstallProfile) -> String {
    let wire_profile = to_wire_profile(profile);
    match send_local_command(
        wire_profile,
        LocalCommandKind::Ping,
        String::new(),
        Vec::new(),
        0,
    ) {
        Ok(resp) if resp.ok => say(detect_locale(), MessageKey::UiDiagRunning, &[]),
        Ok(resp) => with_code(
            detect_locale(),
            &say(detect_locale(), MessageKey::UiDiagRefused, &[]),
            &resp.error_code,
        ),
        Err(err) => with_code(
            detect_locale(),
            &say(detect_locale(), MessageKey::UiDiagUnreachable, &[]),
            &err,
        ),
    }
}

#[cfg(test)]
mod mode_tests {
    use super::*;

    #[test]
    fn only_the_four_modes_are_accepted() {
        assert_eq!(rule_mode_arg("Ask").ok(), Some("ask"));
        assert_eq!(rule_mode_arg("BLOCK").ok(), Some("block"));
        assert!(rule_mode_arg("watchonly").is_err());
        assert!(rule_mode_arg("").is_err());
        assert!(rule_mode_arg("User").is_err());
    }
}
