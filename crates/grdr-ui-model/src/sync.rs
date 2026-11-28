// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::{Locale, sanitize_untrusted_text};
use serde::{Deserialize, Serialize};

use crate::sync_project::{
    LiveReceiptInput, build_home_summary, build_home_tiles, build_setup_steps,
    compute_boundary_pct, default_empty_velocity, default_privacy_vm, project_receipts,
};
use crate::{
    ActiveGrantVm, ActivityVm, AgentStatusVm, AppVm, ControlMode, DaemonConnectionState,
    FirstRunVm, HealthConditionVm, HomeVm, InstallProfile, OsKind, PagingStore, PauseState,
    Preferences, RulePreset, RuleRowVm, RulesVm, Screen, SettingsVm, ViewState,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveAgentInput {
    pub id: String,
    pub harness_id: String,
    pub display_name: String,
    pub catalogue_kind: String,
    pub surfaces: Vec<String>,
    pub assurance_level: String,
    pub hook_configured: bool,
    pub sandbox_active: bool,
    pub active_sessions: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveGrantInput {
    pub grant_id: String,
    pub rule_id: String,
    pub scope_label: String,
    pub target_preview: String,
    pub expires_label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveConditionInput {
    pub code: String,
    pub severity: String,
    pub summary: String,
    pub remediation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSyncInput {
    pub install_profile: InstallProfile,
    pub device_os: OsKind,
    pub device_name: String,
    pub daemon_version: String,
    pub organization_name: Option<String>,
    pub kill_switch_active: bool,
    pub daemon_degraded_reason: Option<String>,
    pub stale_bundle: bool,
    pub spool_backlog: u64,
    pub uptime_seconds: u64,
    pub agents: Vec<LiveAgentInput>,
    pub receipts: Vec<LiveReceiptInput>,
    pub grants: Vec<LiveGrantInput>,
    pub rules: Vec<RuleRowVm>,
    pub conditions: Vec<LiveConditionInput>,
    pub last_sync_label: String,
}

/// Resolves an icon key from P14 catalogue kind and surface metadata rather than vendor names.
#[must_use]
pub fn resolve_agent_icon_key(catalogue_kind: &str, surfaces: &[String]) -> String {
    let kind = catalogue_kind.trim().to_ascii_lowercase();
    if surfaces
        .iter()
        .any(|s| s.eq_ignore_ascii_case("browser") || s.eq_ignore_ascii_case("cloud"))
        || kind == "cloud"
    {
        return "globe".to_owned();
    }
    if surfaces.iter().any(|s| s.eq_ignore_ascii_case("mcp")) {
        return "route".to_owned();
    }
    if surfaces
        .iter()
        .any(|s| s.eq_ignore_ascii_case("ide") || s.eq_ignore_ascii_case("editor"))
        || kind == "ide"
    {
        return "layers".to_owned();
    }
    if surfaces
        .iter()
        .any(|s| s.eq_ignore_ascii_case("terminal") || s.eq_ignore_ascii_case("cli"))
        || kind == "cli"
    {
        return "nav.tester".to_owned();
    }
    "nav.inventory".to_owned()
}

/// Builds an initial connecting or unreachable view model using real host and local scan facts.
#[must_use]
pub fn build_offline_vm(
    install_profile: InstallProfile,
    device_os: OsKind,
    device_name: String,
    view_state: ViewState,
    reason: Option<String>,
    agents: Vec<AgentStatusVm>,
) -> AppVm {
    let locale = Locale::EnUs;
    let agent_count = agents.len();
    let boundary_pct = compute_boundary_pct(&agents);
    let summary_line = match view_state {
        ViewState::Loading => "Connecting to the local Guardrails daemon.".to_owned(),
        ViewState::Unreachable => {
            if agent_count == 0 {
                "Daemon offline. No local agents detected yet.".to_owned()
            } else if agent_count == 1 {
                "Daemon offline. 1 local agent detected via read-only scan.".to_owned()
            } else {
                format!("Daemon offline. {agent_count} local agents detected via read-only scan.")
            }
        }
        _ => view_state
            .banner_summary()
            .unwrap_or("Local telemetry unavailable.")
            .to_owned(),
    };
    let connection_state = match view_state {
        ViewState::Loading => DaemonConnectionState::Connecting,
        ViewState::ReadOnlyAgent => DaemonConnectionState::ReadOnlyAgent,
        _ => DaemonConnectionState::Offline,
    };
    let conditions = reason
        .as_ref()
        .map(|detail| {
            vec![HealthConditionVm {
                code: "daemon-unreachable".to_owned(),
                severity: "warning".to_owned(),
                summary: sanitize_untrusted_text(detail),
                remediation: "Start the daemon or run diagnostics.".to_owned(),
            }]
        })
        .unwrap_or_default();

    AppVm {
        screen: Screen::Home,
        view_state,
        connection_state,
        agent_caller: false,
        preferences: Preferences::default(),
        pending_widening: None,
        first_run: FirstRunVm {
            view_state,
            status_detail: reason.clone(),
            steps: build_setup_steps(&agents, install_profile, false, 0),
            selected_profile: install_profile,
        },
        home: HomeVm {
            view_state,
            status_detail: reason.as_deref().map(sanitize_untrusted_text),
            install_profile,
            device_os,
            device_name: sanitize_untrusted_text(&device_name),
            daemon_version: "offline".to_owned(),
            summary_line,
            boundary_pct,
            calls_total: 0,
            calls_summary: if view_state == ViewState::Loading {
                "Connecting to local daemon...".to_owned()
            } else {
                "Unavailable while daemon is unreachable".to_owned()
            },
            velocity_days: default_empty_velocity(),
            health_conditions: conditions,
            pending_approvals: Vec::new(),
            agents,
            tiles: build_home_tiles(view_state, boundary_pct, 0, 0),
        },
        activity: ActivityVm {
            view_state,
            status_detail: reason.as_deref().map(sanitize_untrusted_text),
            filter: None,
            sessions: PagingStore::new(Vec::new()),
            selected_session_id: None,
            inspected_receipt_ref: None,
            review_clusters: Vec::new(),
        },
        rules: RulesVm {
            view_state,
            status_detail: reason.clone(),
            preset: RulePreset::Recommended,
            rules: Vec::new(),
            pending_widening_rule_id: None,
        },
        privacy: default_privacy_vm(locale, view_state, reason.clone(), None),
        settings: SettingsVm {
            view_state,
            status_detail: reason,
            install_profile,
            organization_name: None,
            diagnostic_code: None,
            active_grants: Vec::new(),
            pending_widening: None,
            pause_state: PauseState::Active,
            last_sync_label: "not yet synced".to_owned(),
        },
    }
}

/// Projects live daemon IPC responses and local discovery records onto `AppVm`.
pub fn hydrate_from_live(app: &mut AppVm, input: LiveSyncInput) {
    let locale = app.preferences.locale;
    let view_state = if app.agent_caller {
        ViewState::ReadOnlyAgent
    } else if input.daemon_degraded_reason.is_some() {
        ViewState::Degraded
    } else if input.stale_bundle {
        ViewState::Stale
    } else if input.spool_backlog > 0 {
        ViewState::Lagging
    } else if input.receipts.is_empty() && input.agents.is_empty() {
        ViewState::Empty
    } else if input.receipts.is_empty() {
        ViewState::Partial
    } else {
        ViewState::Ready
    };

    let agents: Vec<AgentStatusVm> = input
        .agents
        .iter()
        .map(|a| {
            let control_mode = if a.sandbox_active {
                ControlMode::Boundary
            } else if a.hook_configured {
                ControlMode::Request
            } else {
                ControlMode::Observe
            };
            let hook_health = match control_mode {
                ControlMode::Boundary => "Hooks and sandbox active",
                ControlMode::Request => "Hooks active (requests checked)",
                ControlMode::Observe => "Hooks not yet verified",
            };
            AgentStatusVm {
                id: a.id.clone(),
                harness_id: a.harness_id.clone(),
                name: sanitize_untrusted_text(&a.display_name),
                icon_key: resolve_agent_icon_key(&a.catalogue_kind, &a.surfaces),
                assurance_level: a.assurance_level.clone(),
                hook_health: hook_health.to_owned(),
                control_mode,
                active_sessions: a.active_sessions,
            }
        })
        .collect();

    let (sessions, review_clusters, pending_approvals, velocity_days, ask_total, blocked_total) =
        project_receipts(locale, &input.device_name, &input.receipts);
    let calls_total = input.receipts.len() as u64;
    let boundary_pct = compute_boundary_pct(&agents);
    let summary_line = build_home_summary(
        input.install_profile,
        input.kill_switch_active,
        &agents,
        input.daemon_degraded_reason.as_deref(),
    );
    let sanitized_detail = input
        .daemon_degraded_reason
        .as_deref()
        .map(sanitize_untrusted_text);
    let sanitized_org = input
        .organization_name
        .as_deref()
        .map(sanitize_untrusted_text);
    let calls_summary = format!("{calls_total} total · {ask_total} ask · {blocked_total} blocked");

    let conditions: Vec<HealthConditionVm> = input
        .conditions
        .iter()
        .map(|c| HealthConditionVm {
            code: sanitize_untrusted_text(&c.code),
            severity: sanitize_untrusted_text(&c.severity),
            summary: sanitize_untrusted_text(&c.summary),
            remediation: sanitize_untrusted_text(&c.remediation),
        })
        .collect();

    app.view_state = view_state;
    app.connection_state = if app.agent_caller {
        DaemonConnectionState::ReadOnlyAgent
    } else {
        DaemonConnectionState::Connected
    };
    app.first_run = FirstRunVm {
        view_state,
        status_detail: sanitized_detail.clone(),
        steps: build_setup_steps(
            &agents,
            input.install_profile,
            !input.receipts.is_empty(),
            input.grants.len(),
        ),
        selected_profile: input.install_profile,
    };
    app.home = HomeVm {
        view_state,
        status_detail: sanitized_detail.clone(),
        install_profile: input.install_profile,
        device_os: input.device_os,
        device_name: sanitize_untrusted_text(&input.device_name),
        daemon_version: sanitize_untrusted_text(&input.daemon_version),
        summary_line,
        boundary_pct,
        calls_total,
        calls_summary,
        velocity_days,
        health_conditions: conditions,
        pending_approvals,
        agents,
        tiles: build_home_tiles(view_state, boundary_pct, ask_total, blocked_total),
    };
    let selected_id = app
        .activity
        .selected_session_id
        .clone()
        .filter(|id| sessions.iter().any(|s| s.id == *id))
        .or_else(|| sessions.first().map(|s| s.id.clone()));
    app.activity = ActivityVm {
        view_state: if sessions.is_empty() {
            ViewState::Empty
        } else {
            view_state
        },
        status_detail: sanitized_detail.clone(),
        filter: app.activity.filter.clone(),
        sessions: PagingStore::new(sessions),
        selected_session_id: selected_id,
        inspected_receipt_ref: app.activity.inspected_receipt_ref.clone(),
        review_clusters,
    };
    app.rules.view_state = if input.rules.is_empty() {
        ViewState::Empty
    } else {
        view_state
    };
    app.rules.status_detail = sanitized_detail.clone();
    if !input.rules.is_empty() {
        app.rules.rules = input
            .rules
            .into_iter()
            .map(|r| RuleRowVm {
                id: sanitize_untrusted_text(&r.id),
                pack_id: sanitize_untrusted_text(&r.pack_id),
                title: sanitize_untrusted_text(&r.title),
                description: sanitize_untrusted_text(&r.description),
                target_pattern: sanitize_untrusted_text(&r.target_pattern),
                mode: r.mode,
                floor_mode: r.floor_mode,
                locked: r.locked,
                effective_note: sanitize_untrusted_text(&r.effective_note),
            })
            .collect();
    }
    app.privacy = default_privacy_vm(
        locale,
        view_state,
        sanitized_detail.clone(),
        sanitized_org.clone(),
    );
    app.settings.view_state = view_state;
    app.settings.status_detail = sanitized_detail;
    app.settings.install_profile = input.install_profile;
    app.settings.organization_name = sanitized_org;
    app.settings.pause_state = if input.kill_switch_active {
        PauseState::Paused
    } else {
        PauseState::Active
    };
    app.settings.active_grants = input
        .grants
        .into_iter()
        .map(|g| ActiveGrantVm {
            grant_id: sanitize_untrusted_text(&g.grant_id),
            rule_id: sanitize_untrusted_text(&g.rule_id),
            scope_label: sanitize_untrusted_text(&g.scope_label),
            target_preview: sanitize_untrusted_text(&g.target_preview),
            expires_label: sanitize_untrusted_text(&g.expires_label),
        })
        .collect();
    app.settings.last_sync_label = sanitize_untrusted_text(&input.last_sync_label);
}
