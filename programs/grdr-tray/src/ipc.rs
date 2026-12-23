// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::path::Path;

use grdr_agents::{AgentCatalogue, discover_local_agents};
use grdr_model::{AssuranceLevel, GrantScope, Mode, Verdict};
use grdr_store_local::daemon_codecs::decode_receipt_list_json;
use grdr_strings::MessageKey;
use grdr_ui_model::{
    HookState,
    AgentScanState, AgentStatusVm, AppVm, ControlMode, InstallProfile, LiveAgentInput,
    LiveConditionInput, LiveGrantInput, LiveReceiptInput, LiveSyncInput, ModeLevel,
    NotificationCandidate, NotificationKind, OsKind, RuleRowVm, decision_code, degraded_text,
    grant_expiry_label, grant_scope_label, local_day, resolve_agent_icon_key, rule_effective_note,
    rule_title_in,
};
use grdr_ui_model::{detect_locale, say};
use grdr_wire::data_dirs::state_dir;
use grdr_wire::host_refusal::read_host_refusal;
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{DaemonHealthSummary, LocalCommandKind, WireEnforcementMode};
use grdr_wire::peer_auth::Profile;
use serde::Deserialize;
use thiserror::Error;

pub use crate::ipc_transport::{
    current_os_kind, detect_hostname, detect_profile, send_local_command,
};

#[derive(Deserialize)]
struct StatusRuleWire {
    id: String,
    pack_id: String,
    title: String,
    description: String,
    target_pattern: String,
    mode: Mode,
    floor_mode: Mode,
    locked: bool,
}

#[derive(Deserialize)]
struct StatusGrantWire {
    grant_id: String,
    rule_id: String,
    scope: GrantScope,
    target_pattern: String,
    expires_at_unix_s: Option<i64>,
}

#[derive(Default, Deserialize)]
struct StatusSnapshotWire {
    #[serde(default)]
    rules: Vec<StatusRuleWire>,
    #[serde(default)]
    grants: Vec<StatusGrantWire>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrayError {
    #[error("GRDR-TRAY-0001: invalid deep link URL: {0}")]
    InvalidDeepLink(String),
    #[error("GRDR-TRAY-0002: local daemon IPC error: {0}")]
    DaemonIpc(String),
    #[error("GRDR-TRAY-0003: desktop integration failed: {0}")]
    Desktop(&'static str),
    #[error("GRDR-TRAY-0002: brand metadata error: {0}")]
    BrandMetadata(String),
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

    match query_daemon_snapshot(
        profile,
        endpoint_override,
        os_kind,
        &host,
        live_agents,
        agent_caller,
    ) {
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
                unreachable_reason(&state_dir(profile), &err),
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
                    rule_title: say(detect_locale(), MessageKey::UiNoticeServiceUnreachable, &[]),
                    requested_by: grdr_model::RequesterContainment::Standard,
                }],
                daemon_connected: false,
            }
        }
    }
}

/// Why the daemon does not answer: the refusal it left behind when it declined to run on this
/// host, else the connection error.
pub fn unreachable_reason(state_dir: &Path, err: &TrayError) -> String {
    read_host_refusal(state_dir).map_or_else(
        || err.to_string(),
        |refusal| grdr_strings::sanitize_untrusted_text(&refusal.display()),
    )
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

fn query_daemon_snapshot(
    profile: Profile,
    endpoint_override: Option<&str>,
    device_os: OsKind,
    device_name: &str,
    agents: Vec<LiveAgentInput>,
    agent_caller: bool,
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
    let limits = embedded_limits()
        .map_err(|e| TrayError::DaemonIpc(format!("embedded limits unavailable: {e}")))?;
    let receipt_fetch_limit = u32::try_from(limits.desktop_receipt_fetch_limit).unwrap_or(u32::MAX);

    let (raw_receipts, approvals) = if agent_caller {
        (Vec::new(), Vec::new())
    } else {
        let receipts_reply = send_local_command(
            profile,
            endpoint_override,
            LocalCommandKind::ListReceipts,
            String::new(),
            Vec::new(),
            receipt_fetch_limit,
        )?;
        let receipts = if receipts_reply.ok && !receipts_reply.payload.is_empty() {
            decode_receipt_list_json(&receipts_reply.payload)
                .map_err(|e| TrayError::DaemonIpc(format!("decode receipts: {e}")))?
        } else {
            Vec::new()
        };
        let reply = send_local_command(
            profile,
            endpoint_override,
            LocalCommandKind::ListApprovals,
            String::new(),
            Vec::new(),
            0,
        )?;
        if !reply.ok {
            return Err(TrayError::DaemonIpc(reply.message));
        }
        let approvals: Vec<grdr_model::LocalApproval> = serde_json::from_slice(&reply.payload)
            .map_err(|e| TrayError::DaemonIpc(format!("decode approvals: {e}")))?;
        (receipts, approvals)
    };
    let locale = detect_locale();
    let status_doc: StatusSnapshotWire =
        serde_json::from_slice(&status.payload).unwrap_or_default();
    let (rules, grants) = project_rules_and_grants(status_doc, install_profile);
    let mut receipts = Vec::with_capacity(raw_receipts.len());
    let mut candidates: Vec<_> = approvals
        .iter()
        .map(|approval| NotificationCandidate {
            rule_id: approval.request.rule_id.clone(),
            target_digest: approval.action_digest.clone(),
            session_id: approval.request.session_id.clone(),
            kind: NotificationKind::ApprovalWaiting,
            reference: approval.request.id.clone(),
            is_shown_in_prompt: false,
            rule_title: approval.request.rule_title.clone(),
            requested_by: approval.requested_by,
        })
        .collect();
    for r in raw_receipts {
        let verdict_kind = match r.verdict {
            Verdict::Allow => "allow",
            Verdict::Modify => "modify",
            Verdict::StepUp => "step_up",
            Verdict::Defer => "ask",
            Verdict::Deny => "block",
        };
        let rule_id = r.rule_id.clone().unwrap_or_default();
        let decision_code = decision_code(r.verdict).to_owned();
        if r.verdict == Verdict::Deny {
            candidates.push(NotificationCandidate {
                rule_id: rule_id.clone(),
                target_digest: format!("sha256:{}", grdr_crypto::sha256_hex(r.target.as_bytes())),
                session_id: r.session_id.clone(),
                kind: NotificationKind::ActionBlocked,
                reference: r.receipt_id.clone(),
                is_shown_in_prompt: false,
                rule_title: rule_title_in(locale, &rules, &rule_id),
                requested_by: grdr_model::RequesterContainment::Standard,
            });
        }
        receipts.push(LiveReceiptInput {
            receipt_id: r.receipt_id,
            reference: r.attempt_id,
            session_id: r.session_id,
            agent_name: r.agent_name,
            action_class: r.action_class,
            verdict_kind: verdict_kind.to_owned(),
            decision_code,
            rule_id: rule_id.clone(),
            rule_title: rule_title_in(locale, &rules, &rule_id),
            target_preview: r.target,
            day_label: local_day(r.decided_at),
        });
    }

    let mut conditions = Vec::new();
    if !health.degraded_reason.trim().is_empty() {
        conditions.push(LiveConditionInput {
            code: "daemon-degraded".to_owned(),
            severity: "warning".to_owned(),
            summary: degraded_text(locale, &health.degraded_reason).detail,
            remediation: say(locale, MessageKey::UiConditionFixDiagnostics, &[]),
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
    let degraded_reason = if health.degraded_reason.trim().is_empty() {
        (health.enforcement_mode == WireEnforcementMode::Off as i32)
            .then(|| say(detect_locale(), MessageKey::ConditionEnforcementOff, &[]))
    } else {
        Some(health.degraded_reason.clone())
    };
    let sync = LiveSyncInput {
        install_profile,
        device_os,
        device_name: device_name.to_owned(),
        daemon_version: health.daemon_version.clone(),
        organization_name: health
            .uplink_alive
            .then(|| say(detect_locale(), MessageKey::ManagedOrgUnnamed, &[])),
        kill_switch_active: health.kill_switch_active,
        daemon_degraded_reason: degraded_reason,
        stale_bundle: health.stale_bundle,
        active_pack_ids: health.active_pack_ids.clone(),
        spool_backlog: health.spool_bytes,
        receipts_total: health.receipts_total,
        cluster_cap: usize::try_from(limits.desktop_cluster_cap).unwrap_or(usize::MAX),
        agents,
        agent_scan: AgentScanState::Complete,
        receipts,
        approvals,
        grants,
        rules,
        conditions,
        last_sync_label: "live".to_owned(),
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
    parsed: StatusSnapshotWire,
    profile: InstallProfile,
) -> (Vec<RuleRowVm>, Vec<LiveGrantInput>) {
    let locale = detect_locale();
    let rules = parsed
        .rules
        .into_iter()
        .map(|r| {
            let mode = map_model_mode(r.mode);
            let floor_mode = map_model_mode(r.floor_mode);
            let effective_note =
                rule_effective_note(locale, r.locked, profile == InstallProfile::Protected, mode);
            RuleRowVm {
                id: r.id,
                pack_id: r.pack_id,
                title: r.title,
                description: r.description,
                target_pattern: r.target_pattern,
                mode,
                floor_mode,
                locked: r.locked,
                effective_note,
            }
        })
        .collect();
    let grants = parsed
        .grants
        .into_iter()
        .map(|g| LiveGrantInput {
            grant_id: g.grant_id,
            rule_id: g.rule_id,
            scope_label: grant_scope_label(locale, g.scope),
            target_preview: g.target_pattern,
            expires_label: grant_expiry_label(locale, g.scope, g.expires_at_unix_s),
        })
        .collect();
    (rules, grants)
}
