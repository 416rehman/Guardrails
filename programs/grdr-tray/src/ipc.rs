// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use grdr_agents::{AgentCatalogue, discover_local_agents};
use grdr_model::eval::essentials_pack;
use grdr_model::{AssuranceLevel, KillSwitchState, Mode, Verdict};
use grdr_store_local::LocalStore;
use grdr_store_local::daemon_codecs::decode_receipt_list_json;
use grdr_ui_model::{
    AgentStatusVm, AppVm, ControlMode, InstallProfile, LiveAgentInput, LiveConditionInput,
    LiveGrantInput, LiveReceiptInput, LiveSyncInput, ModeLevel, NotificationCandidate,
    NotificationKind, OsKind, RuleRowVm, resolve_agent_icon_key,
};
use grdr_wire::messages::{DaemonHealthSummary, LocalCommandKind, WireEnforcementMode};
use grdr_wire::peer_auth::Profile;
use thiserror::Error;

pub use crate::ipc_transport::{
    current_os_kind, default_data_dir, detect_hostname, detect_profile, send_local_command,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrayError {
    #[error("GRDR-TRAY-0001: invalid deep link URL: {0}")]
    InvalidDeepLink(String),
    #[error("GRDR-TRAY-0002: local daemon IPC error: {0}")]
    DaemonIpc(String),
}

#[derive(Clone, Debug)]
pub struct TrayPollResult {
    pub app: AppVm,
    pub notification_candidates: Vec<NotificationCandidate>,
    pub daemon_connected: bool,
}

pub fn poll_daemon_or_offline(
    profile: Profile,
    endpoint_override: Option<&str>,
    agent_caller: bool,
) -> TrayPollResult {
    let os_kind = current_os_kind();
    let host = detect_hostname();
    let install_profile = match profile {
        Profile::Protected => InstallProfile::Protected,
        Profile::User | Profile::Inherited => InstallProfile::User,
    };
    let (live_agents, offline_agents) = scan_local_agents(profile);

    match query_daemon_snapshot(profile, endpoint_override, os_kind, &host, live_agents) {
        Ok((snapshot, candidates)) => {
            let mut app = AppVm::loading(install_profile, os_kind, host);
            app.agent_caller = agent_caller;
            grdr_ui_model::hydrate_from_live(&mut app, snapshot);
            TrayPollResult {
                app,
                notification_candidates: candidates,
                daemon_connected: true,
            }
        }
        Err(err) => {
            let mut app = AppVm::unreachable(
                install_profile,
                os_kind,
                host,
                err.to_string(),
                offline_agents,
            );
            app.agent_caller = agent_caller;
            TrayPollResult {
                app,
                notification_candidates: vec![NotificationCandidate {
                    rule_id: "daemon.unreachable".to_owned(),
                    target_digest: "local".to_owned(),
                    session_id: "host".to_owned(),
                    kind: NotificationKind::DaemonHealth,
                    reference: "daemon-offline".to_owned(),
                    is_shown_in_prompt: false,
                    rule_title: "Guardrails daemon is unreachable".to_owned(),
                }],
                daemon_connected: false,
            }
        }
    }
}

fn scan_local_agents(profile: Profile) -> (Vec<LiveAgentInput>, Vec<AgentStatusVm>) {
    let Ok(catalogue) = AgentCatalogue::embedded() else {
        return (Vec::new(), Vec::new());
    };
    let model_profile = match profile {
        Profile::Protected => grdr_model::InstallProfile::Protected,
        Profile::User | Profile::Inherited => grdr_model::InstallProfile::User,
    };
    let report = discover_local_agents(model_profile, "grdr-hook", &grdr_peer_os::OsLocalFs);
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

fn query_daemon_snapshot(
    profile: Profile,
    endpoint_override: Option<&str>,
    device_os: OsKind,
    device_name: &str,
    agents: Vec<LiveAgentInput>,
) -> Result<(LiveSyncInput, Vec<NotificationCandidate>), TrayError> {
    let status = send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::Status,
        String::new(),
        Vec::new(),
        1,
    )?;
    if !status.ok {
        return Err(TrayError::DaemonIpc(format!(
            "{}: {}",
            status.error_code, status.message
        )));
    }
    let health: DaemonHealthSummary = status
        .health
        .ok_or_else(|| TrayError::DaemonIpc("daemon omitted health summary".to_owned()))?;
    let install_profile = match profile {
        Profile::Protected => InstallProfile::Protected,
        Profile::User | Profile::Inherited => InstallProfile::User,
    };

    let receipts_resp = send_local_command(
        profile,
        endpoint_override,
        LocalCommandKind::ListReceipts,
        String::new(),
        Vec::new(),
        64,
    )?;
    let raw_receipts = if receipts_resp.ok && !receipts_resp.payload.is_empty() {
        decode_receipt_list_json(&receipts_resp.payload)
            .map_err(|e| TrayError::DaemonIpc(format!("decode receipts: {e}")))?
    } else {
        Vec::new()
    };

    let mut receipts = Vec::with_capacity(raw_receipts.len());
    let mut candidates = Vec::new();
    let receipt_kill_active = raw_receipts
        .last()
        .is_some_and(|r| r.rule_id.as_deref() == Some("system.kill-switch"));
    for r in raw_receipts {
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
        let decision_code = format!("{:?}", r.verdict);
        if matches!(r.verdict, Verdict::StepUp | Verdict::Deny) {
            candidates.push(NotificationCandidate {
                rule_id: rule_id.clone(),
                target_digest: format!("sha256:{}", grdr_crypto::sha256_hex(r.target.as_bytes())),
                session_id: r.session_id.clone(),
                kind: if r.verdict == Verdict::StepUp {
                    NotificationKind::ApprovalWaiting
                } else {
                    NotificationKind::ActionBlocked
                },
                reference: r.receipt_id.clone(),
                is_shown_in_prompt: false,
                rule_title: rule_id.clone(),
            });
        }
        receipts.push(LiveReceiptInput {
            receipt_id: r.receipt_id,
            reference: r.attempt_id,
            session_id: r.session_id,
            agent_name: r.agent_name,
            action_class: format!("{:?}", r.action_class),
            verdict_kind: verdict_kind.to_owned(),
            decision_code,
            rule_id: rule_id.clone(),
            rule_title: r.reason,
            target_preview: r.target,
            day_label: "Today".to_owned(),
        });
    }

    let mut conditions = Vec::new();
    if !health.degraded_reason.trim().is_empty() {
        conditions.push(LiveConditionInput {
            code: "daemon-degraded".to_owned(),
            severity: "warning".to_owned(),
            summary: health.degraded_reason.clone(),
            remediation: "Run grdr doctor to inspect local engine state.".to_owned(),
        });
    }
    if health.spool_bytes > 0 {
        conditions.push(LiveConditionInput {
            code: "spool-backlog".to_owned(),
            severity: "info".to_owned(),
            summary: format!("{} byte(s) queued in local audit spool", health.spool_bytes),
            remediation: "Audit records flush automatically once connected.".to_owned(),
        });
    }
    let data_dir = default_data_dir(profile);
    let snap_opt = if profile != Profile::Protected {
        LocalStore::open(data_dir.join("snapshot-store"))
            .ok()
            .and_then(|store| store.load_snapshot().ok().flatten())
    } else {
        None
    };
    let kill_switch_active = snap_opt.as_ref().map_or(
        receipt_kill_active || health.enforcement_mode == WireEnforcementMode::Off as i32,
        |s| !matches!(s.kill_switch, KillSwitchState::Inactive),
    );
    let (rules, grants) = project_rules_and_grants(snap_opt.as_ref(), install_profile);
    let sync = LiveSyncInput {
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
        last_sync_label: "live IPC".to_owned(),
    };
    Ok((sync, candidates))
}

fn map_model_mode(mode: Mode) -> ModeLevel {
    match mode {
        Mode::Off => ModeLevel::Off,
        Mode::Watch => ModeLevel::Watch,
        Mode::Ask => ModeLevel::Ask,
        Mode::Block => ModeLevel::Block,
    }
}

fn project_rules_and_grants(
    snap: Option<&grdr_store_local::PersistedDaemonSnapshot>,
    profile: InstallProfile,
) -> (Vec<RuleRowVm>, Vec<LiveGrantInput>) {
    let packs = snap
        .filter(|s| !s.packs.is_empty())
        .map(|s| s.packs.clone())
        .unwrap_or_else(|| vec![essentials_pack()]);
    let mut rules = Vec::new();
    for pack in packs {
        for r in pack.rules {
            let mut target_parts = r.matcher.target_prefixes.clone();
            target_parts.extend(r.matcher.target_contains.clone());
            let target_pattern = if target_parts.is_empty() {
                "all matching actions".to_owned()
            } else {
                target_parts.join(", ")
            };
            let mode = map_model_mode(r.mode);
            let floor_mode = if r.locked { mode } else { ModeLevel::Off };
            let effective_note = if r.locked {
                if profile == InstallProfile::Protected {
                    "Boundary on protected endpoints".to_owned()
                } else {
                    "Baseline floor active".to_owned()
                }
            } else {
                format!("Active {} policy rule", mode.as_str())
            };
            rules.push(RuleRowVm {
                id: r.id,
                pack_id: pack.id.clone(),
                title: r.title,
                description: r.description,
                target_pattern,
                mode,
                floor_mode,
                locked: r.locked,
                effective_note,
            });
        }
    }
    let grants = snap
        .map(|s| {
            s.grants
                .iter()
                .map(|g| LiveGrantInput {
                    grant_id: g.grant_id.clone(),
                    rule_id: g.rule_id.clone(),
                    scope_label: format!("{:?}", g.scope),
                    target_preview: g.target_pattern.clone(),
                    expires_label: g
                        .expires_at
                        .map_or_else(|| "Session".to_owned(), |ts| ts.to_string()),
                })
                .collect()
        })
        .unwrap_or_default();
    (rules, grants)
}
