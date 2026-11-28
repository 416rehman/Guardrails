// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use grdr_agents::{AgentCatalogue, discover_local_agents as discover_agents_fs};
use grdr_model::{AssuranceLevel, DecisionReceipt, Verdict};
use grdr_ui_model::{
    AgentStatusVm, ControlMode, InstallProfile, LiveAgentInput, LiveConditionInput,
    LiveReceiptInput, LiveSyncInput, OsKind, resolve_agent_icon_key,
};
use grdr_wire::messages::{DaemonHealthSummary, LocalCommandKind, WireEnforcementMode};
use grdr_wire::peer_auth::Profile;

use crate::ipc_decode::{parse_status_payload, validate_cli_identifier};

use crate::ipc_transport::{
    current_os_kind, detect_hostname, detect_profile, send_local_command, to_wire_profile,
};

const MAX_POLL_WAIT_FALLBACK: u64 = 2_500;

#[derive(Clone, Debug)]
pub enum DaemonUpdate {
    Live(Box<LiveSyncInput>),
    Unreachable {
        reason: String,
        discovered_agents: Vec<AgentStatusVm>,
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
        let sandbox_active = matches!(
            entry.assurance_level,
            AssuranceLevel::Al3Contained | AssuranceLevel::Al4Enforced
        );
        live.push(LiveAgentInput {
            id: entry.id.clone(),
            harness_id: entry.id.clone(),
            display_name: entry.name.clone(),
            catalogue_kind: kind,
            surfaces,
            assurance_level: level_code.to_owned(),
            hook_configured,
            sandbox_active,
            active_sessions: 0,
        });
        offline.push(AgentStatusVm {
            id: entry.id.clone(),
            harness_id: entry.id,
            name: entry.name,
            icon_key,
            assurance_level: level_code.to_owned(),
            hook_health: if hook_configured {
                "Hook files found (daemon offline)".to_owned()
            } else {
                "Read-only scan".to_owned()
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

pub fn spawn_polling_thread(shared: Arc<Mutex<Option<DaemonUpdate>>>, waker: rune::Waker) {
    let (connected_ms, max_backoff_ms) = grdr_wire::limits::embedded_limits()
        .map_or((MAX_POLL_WAIT_FALLBACK, 30_000), |l| {
            (l.desktop_poll_connected_ms, l.desktop_poll_max_backoff_ms)
        });
    if let Err(err) = std::thread::Builder::new()
        .name("grdr-desktop-ipc".to_owned())
        .spawn(move || {
            let profile = to_wire_profile(detect_profile());
            let mut delay_ms = connected_ms;
            loop {
                let update = poll_once(profile);
                let connected = matches!(update, DaemonUpdate::Live(_));
                if let Ok(mut guard) = shared.lock() {
                    *guard = Some(update);
                }
                waker();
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
pub fn poll_once(profile: Profile) -> DaemonUpdate {
    let (live_agents, offline_agents) = discover_local_agents();
    let device_os = current_os_kind();
    let device_name = detect_hostname();
    match query_live_snapshot(profile, device_os, &device_name, live_agents) {
        Ok(sync) => DaemonUpdate::Live(Box::new(sync)),
        Err(reason) => DaemonUpdate::Unreachable {
            reason,
            discovered_agents: offline_agents,
        },
    }
}

pub fn launch_approval_prompt(profile: InstallProfile, receipt_id: &str) -> Result<String, String> {
    validate_cli_identifier("receipt", receipt_id)?;
    let bin = crate::ipc_transport::resolve_sibling_binary("grdr", profile)?;
    let mut child = Command::new(bin)
        .args(["approvals", "approve", "--", receipt_id])
        .spawn()
        .map_err(|e| format!("Unable to open approval prompt ({e})"))?;
    if let Some(status) = child
        .try_wait()
        .map_err(|e| format!("Failed checking approval process ({e})"))?
        && !status.success()
    {
        return Err(format!("Approval prompt exited early ({status})"));
    }
    Ok(format!("Opened approval prompt for {receipt_id}"))
}

pub fn launch_widening_confirmation(
    profile: InstallProfile,
    target_id: &str,
    target_value: &str,
) -> Result<String, String> {
    let bin = crate::ipc_transport::resolve_sibling_binary("grdr", profile)?;
    let mut cmd = Command::new(bin);
    if target_id == "protection.pause" {
        cmd.args(["protection", "pause"]);
    } else if target_id == "install_profile" {
        cmd.args(["protection", "lower-profile"]);
    } else {
        let rule_key = target_id.strip_prefix("rule:").unwrap_or(target_id);
        validate_cli_identifier("rule", rule_key)?;
        let mode_arg = match target_value.to_ascii_lowercase().as_str() {
            "off" | "user" => "off",
            "watch" | "watchonly" => "watch",
            "ask" => "ask",
            _ => "watch",
        };
        cmd.args(["mode", "set", "--rule", rule_key, "--mode", mode_arg]);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Unable to launch confirmation dialog ({e})"))?;
    if let Some(status) = child
        .try_wait()
        .map_err(|e| format!("Failed checking confirmation process ({e})"))?
        && !status.success()
    {
        return Err(format!("Confirmation dialog exited early ({status})"));
    }
    Ok(format!(
        "Requested OS confirmation to change {target_id} -> {target_value}"
    ))
}

pub fn apply_rule_mode_remote(
    profile: InstallProfile,
    rule_id: &str,
    mode: grdr_ui_model::ModeLevel,
) -> Result<String, String> {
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
        .map_err(|e| format!("Unable to persist rule mode ({e})"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let reason = if detail.is_empty() {
            format!("grdr mode set failed ({})", output.status)
        } else {
            detail
        };
        return Err(reason);
    }
    Ok(format!(
        "Applied {} mode cleanly to {rule_id}",
        mode.as_str()
    ))
}

pub fn launch_web_console(profile: InstallProfile, route: &str) -> Result<String, String> {
    let safe_route = match route {
        "home" | "first-run" | "activity" | "rules" | "privacy" | "settings" | "sessions" => route,
        _ => return Err(format!("Refused unrecognized console route `{route}`")),
    };
    let bin = crate::ipc_transport::resolve_sibling_binary("grdr", profile)?;
    let mut child = Command::new(bin)
        .args(["console", "open", "--route", safe_route])
        .spawn()
        .map_err(|e| format!("Unable to launch console helper ({e})"))?;
    if let Some(status) = child
        .try_wait()
        .map_err(|e| format!("Failed checking console helper ({e})"))?
        && !status.success()
    {
        return Err(format!("Console helper exited early ({status})"));
    }
    Ok(format!("Opening local web console at /{safe_route}"))
}

pub fn revoke_grant_remote(profile: InstallProfile, grant_id: &str) -> Result<String, String> {
    validate_cli_identifier("grant", grant_id)?;
    let wire_profile = to_wire_profile(profile);
    match send_local_command(
        wire_profile,
        LocalCommandKind::RevokeGrant,
        grant_id.to_owned(),
        Vec::new(),
        0,
    ) {
        Ok(resp) if resp.ok => Ok(format!("Revoked grant {grant_id}")),
        Ok(resp) => Err(format!("Grant revocation rejected: {}", resp.message)),
        Err(err) => Err(format!("Daemon offline during grant revocation ({err})")),
    }
}

pub fn toggle_kill_switch_remote(profile: InstallProfile, pause: bool) -> Result<String, String> {
    if pause {
        return launch_widening_confirmation(
            profile,
            "protection.pause",
            "Pause local endpoint protection",
        );
    }
    let wire_profile = to_wire_profile(profile);
    match send_local_command(
        wire_profile,
        LocalCommandKind::SetKillSwitch,
        "off".to_owned(),
        Vec::new(),
        0,
    ) {
        Ok(resp) if resp.ok => Ok("Protection resumed".to_owned()),
        Ok(resp) => Err(format!("Protection resume rejected: {}", resp.message)),
        Err(err) => Err(format!("Daemon offline during protection resume ({err})")),
    }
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
        Ok(resp) if resp.ok => "Local daemon IPC peer authentication healthy".to_owned(),
        Ok(resp) => format!("Daemon diagnostic warning: {}", resp.message),
        Err(err) => format!("Diagnostics check: {err}"),
    }
}

fn query_live_snapshot(
    profile: Profile,
    device_os: OsKind,
    device_name: &str,
    agents: Vec<LiveAgentInput>,
) -> Result<LiveSyncInput, String> {
    let status = send_local_command(
        profile,
        LocalCommandKind::Status,
        String::new(),
        Vec::new(),
        1,
    )?;
    if !status.ok {
        return Err(format!("{}: {}", status.error_code, status.message));
    }
    let health: DaemonHealthSummary = status
        .health
        .ok_or_else(|| "daemon status response omitted health summary".to_owned())?;
    let install_profile = match profile {
        Profile::Protected => InstallProfile::Protected,
        Profile::User | Profile::Inherited => InstallProfile::User,
    };

    let receipts_resp = send_local_command(
        profile,
        LocalCommandKind::ListReceipts,
        String::new(),
        Vec::new(),
        64,
    )?;
    let raw_receipts: Vec<DecisionReceipt> =
        if receipts_resp.ok && !receipts_resp.payload.is_empty() {
            serde_json::from_slice(&receipts_resp.payload)
                .map_err(|e| format!("decode receipts: {e}"))?
        } else {
            Vec::new()
        };

    let receipt_kill_active = raw_receipts
        .last()
        .is_some_and(|r| r.rule_id.as_deref() == Some("system.kill-switch"));
    let receipts: Vec<LiveReceiptInput> = raw_receipts
        .into_iter()
        .map(|r| {
            let verdict_kind = match r.verdict {
                Verdict::Allow => "allow",
                Verdict::Modify => "modify",
                Verdict::StepUp => "step_up",
                Verdict::Defer => "ask",
                Verdict::Deny => "block",
            };
            let rule_id = r
                .rule_id
                .clone()
                .unwrap_or_else(|| "essentials.policy".to_owned());
            LiveReceiptInput {
                receipt_id: r.receipt_id,
                reference: r.attempt_id,
                session_id: r.session_id,
                agent_name: r.agent_name,
                action_class: format!("{:?}", r.action_class),
                verdict_kind: verdict_kind.to_owned(),
                decision_code: format!("{:?}", r.verdict),
                rule_id,
                rule_title: r.reason,
                target_preview: r.target,
                day_label: "Today".to_owned(),
            }
        })
        .collect();

    let mut conditions = Vec::new();
    if !health.degraded_reason.trim().is_empty() {
        conditions.push(LiveConditionInput {
            code: "daemon-degraded".to_owned(),
            severity: "warning".to_owned(),
            summary: health.degraded_reason.clone(),
            remediation: "Run diagnostics to inspect local service logs.".to_owned(),
        });
    }
    if health.spool_bytes > 0 {
        conditions.push(LiveConditionInput {
            code: "spool-backlog".to_owned(),
            severity: "info".to_owned(),
            summary: format!("{} byte(s) queued in local audit spool", health.spool_bytes),
            remediation: "Events flush once local audit catches up.".to_owned(),
        });
    }
    let kill_switch_active =
        receipt_kill_active || health.enforcement_mode == WireEnforcementMode::Off as i32;

    let (rules, grants) = parse_status_payload(&status.payload, install_profile);
    Ok(LiveSyncInput {
        install_profile,
        device_os,
        device_name: device_name.to_owned(),
        daemon_version: format!("pid-{}", health.pid),
        organization_name: health
            .uplink_alive
            .then(|| "Managed organization".to_owned()),
        kill_switch_active,
        daemon_degraded_reason: (!health.degraded_reason.trim().is_empty())
            .then_some(health.degraded_reason),
        stale_bundle: false,
        spool_backlog: health.spool_bytes,
        uptime_seconds: 0,
        agents,
        receipts,
        grants,
        rules,
        conditions,
        last_sync_label: "live local IPC".to_owned(),
    })
}
