// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_strings::{MessageKey, sanitize_untrusted_text};
use serde::{Deserialize, Serialize};

use crate::sync_project::{
    LiveReceiptInput, SetupFacts, TileFacts, build_home_summary, build_home_tiles,
    build_setup_steps, compute_boundary_pct, default_privacy_vm, empty_velocity, project_receipts,
};
use crate::{
    ActiveGrantVm, ActivityVm, AgentScanState, AgentStatusVm, AppVm, ControlMode,
    DaemonConnectionState, FirstRunVm, HealthConditionVm, HomeVm, InstallProfile, OsKind,
    PagingStore, PauseState, Preferences, RuleRowVm, RulesVm, Screen, SettingsVm, ViewState,
};
use crate::{degraded_text, derive_preset, detect_locale, offline_detail, say};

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
    /// `None` while the daemon does not report a version.
    pub daemon_version: Option<String>,
    pub organization_name: Option<String>,
    pub kill_switch_active: bool,
    pub daemon_degraded_reason: Option<String>,
    /// `None` while the daemon does not report whether its rules are stale.
    pub stale_bundle: Option<bool>,
    pub spool_backlog: u64,
    /// Receipts the daemon holds in total; `receipts` is only the newest window of them.
    pub receipts_total: u64,
    /// Most review clusters the screens keep (`endpoint.ui.desktop_cluster_cap`).
    pub cluster_cap: usize,
    pub agents: Vec<LiveAgentInput>,
    pub agent_scan: AgentScanState,
    pub receipts: Vec<LiveReceiptInput>,
    pub approvals: Vec<grdr_model::LocalApproval>,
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
    let locale = detect_locale();
    let reason = reason
        .map(|text| offline_detail(locale, &text))
        .filter(|detail| !detail.is_empty());
    let agent_count = agents.len();
    let boundary_pct = compute_boundary_pct(&agents);
    let agent_scan = if view_state == ViewState::Loading {
        AgentScanState::Scanning
    } else {
        AgentScanState::Complete
    };
    let summary_line = match (view_state, agent_count) {
        (ViewState::Loading, _) => say(locale, MessageKey::UiSummaryConnecting, &[]),
        (ViewState::Unreachable, 0) => say(locale, MessageKey::UiSummaryOfflineNone, &[]),
        (ViewState::Unreachable, 1) => say(locale, MessageKey::UiSummaryOfflineOne, &[]),
        (ViewState::Unreachable, count) => say(
            locale,
            MessageKey::UiSummaryOfflineMany,
            &[("count", &count.to_string())],
        ),
        _ => view_state
            .banner_summary(locale)
            .unwrap_or_else(|| say(locale, MessageKey::UiModelTelemetryUnavailable, &[])),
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
                remediation: say(locale, MessageKey::UiModelRemediationOffline, &[]),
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
            steps: build_setup_steps(
                locale,
                &SetupFacts {
                    agents_found: agent_count,
                    profile: install_profile,
                    has_receipts: false,
                    grant_count: 0,
                    rules_reported: false,
                },
            ),
            recommended_profile: InstallProfile::Protected,
            selected_profile: InstallProfile::Protected,
            profile_picked: false,
        },
        home: HomeVm {
            view_state,
            agent_scan,
            status_detail: reason.as_deref().map(sanitize_untrusted_text),
            install_profile,
            device_os,
            device_name: sanitize_untrusted_text(&device_name),
            daemon_version: "offline".to_owned(),
            agents_summary: summary_line.clone(),
            summary_line,
            boundary_pct,
            calls_total: 0,
            calls_summary: say(
                locale,
                if view_state == ViewState::Loading {
                    MessageKey::UiCallsConnecting
                } else {
                    MessageKey::UiCallsUnavailable
                },
                &[],
            ),
            velocity_days: empty_velocity(locale),
            health_conditions: conditions,
            pending_approvals: Vec::new(),
            agents,
            tiles: build_home_tiles(
                locale,
                &TileFacts {
                    view_state,
                    agent_scan,
                    boundary_pct,
                    agents_seen: agent_count,
                    active_packs: &[],
                },
            ),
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
            preset: None,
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
            pause_confirm_from: None,
            last_sync_label: say(locale, MessageKey::UiModelSyncNever, &[]),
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
    } else if input.stale_bundle == Some(true) {
        ViewState::Stale
    } else if input.spool_backlog > 0 {
        ViewState::Lagging
    } else if input.agent_scan == AgentScanState::Scanning {
        ViewState::Partial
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
            let hook_health = say(
                locale,
                match control_mode {
                    ControlMode::Boundary => MessageKey::UiModelHooksBoundary,
                    ControlMode::Request => MessageKey::UiModelHooksRequest,
                    ControlMode::Observe => MessageKey::UiModelHooksObserve,
                },
                &[],
            );
            AgentStatusVm {
                id: a.id.clone(),
                harness_id: a.harness_id.clone(),
                name: sanitize_untrusted_text(&a.display_name),
                icon_key: resolve_agent_icon_key(&a.catalogue_kind, &a.surfaces),
                assurance_level: a.assurance_level.clone(),
                hook_health,
                control_mode,
                active_sessions: a.active_sessions,
            }
        })
        .collect();

    let (sessions, review_clusters, velocity_days, ask_total, blocked_total) = project_receipts(
        locale,
        &input.device_name,
        &input.receipts,
        input.cluster_cap,
        &input.rules,
    );
    let pending_approvals = input
        .approvals
        .into_iter()
        .filter_map(|approval| {
            let request = approval.request;
            let grdr_model::ApprovalState::Pending { expires_at } = request.state else {
                return None;
            };
            Some(crate::PendingApprovalVm {
                id: sanitize_untrusted_text(&request.id),
                receipt_id: sanitize_untrusted_text(&request.receipt_id),
                rule_id: sanitize_untrusted_text(&request.rule_id),
                rule_title: sanitize_untrusted_text(&request.rule_title),
                agent_name: sanitize_untrusted_text(&request.agent_name),
                device_name: sanitize_untrusted_text(&request.device_name),
                target_quoted: sanitize_untrusted_text(&request.target),
                required_grade: crate::approval_grade_label(locale, request.required_grade),
                expires_at: Some(expires_at),
            })
        })
        .collect();
    let window = u64::try_from(input.receipts.len()).unwrap_or(u64::MAX);
    let calls_total = input.receipts_total.max(window);
    let boundary_pct = compute_boundary_pct(&agents);
    let agents_seen = agents.len();
    let degraded = input
        .daemon_degraded_reason
        .as_deref()
        .map(|reason| degraded_text(locale, reason));
    let (summary_line, agents_summary) = build_home_summary(
        locale,
        input.install_profile,
        input.kill_switch_active,
        &agents,
        degraded.as_ref().map(|text| text.sentence.as_str()),
        input.agent_scan,
    );
    let sanitized_detail = degraded.as_ref().map(|text| text.detail.clone());
    let sanitized_org = input
        .organization_name
        .as_deref()
        .map(sanitize_untrusted_text);
    let (ask_text, blocked_text) = (ask_total.to_string(), blocked_total.to_string());
    let calls_summary = if calls_total > window {
        say(
            locale,
            MessageKey::UiCallsHeldWindow,
            &[
                ("window", &window.to_string()),
                ("ask", &ask_text),
                ("blocked", &blocked_text),
            ],
        )
    } else {
        say(
            locale,
            MessageKey::UiCallsHeld,
            &[("ask", &ask_text), ("blocked", &blocked_text)],
        )
    };
    let active_packs: Vec<String> = {
        let mut ids: Vec<String> = input
            .rules
            .iter()
            .map(|r| sanitize_untrusted_text(&r.pack_id))
            .collect();
        ids.sort();
        ids.dedup();
        ids
    };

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
    let picked = app.first_run.profile_picked && !app.agent_caller;
    let selected_profile = if app.agent_caller {
        input.install_profile
    } else if picked {
        app.first_run.selected_profile
    } else {
        InstallProfile::Protected
    };
    app.first_run = FirstRunVm {
        view_state,
        status_detail: sanitized_detail.clone(),
        steps: build_setup_steps(
            locale,
            &SetupFacts {
                agents_found: agents_seen,
                profile: input.install_profile,
                has_receipts: !input.receipts.is_empty(),
                grant_count: input.grants.len(),
                rules_reported: !input.rules.is_empty(),
            },
        ),
        recommended_profile: InstallProfile::Protected,
        selected_profile,
        profile_picked: picked,
    };
    app.home = HomeVm {
        view_state,
        agent_scan: input.agent_scan,
        status_detail: sanitized_detail.clone(),
        install_profile: input.install_profile,
        device_os: input.device_os,
        device_name: sanitize_untrusted_text(&input.device_name),
        daemon_version: input
            .daemon_version
            .as_deref()
            .map_or_else(|| "unavailable".to_owned(), sanitize_untrusted_text),
        summary_line,
        agents_summary,
        boundary_pct,
        calls_total,
        calls_summary,
        velocity_days,
        health_conditions: conditions,
        pending_approvals,
        agents,
        tiles: build_home_tiles(
            locale,
            &TileFacts {
                view_state,
                agent_scan: input.agent_scan,
                boundary_pct,
                agents_seen,
                active_packs: &active_packs,
            },
        ),
    };
    let selected_id = app
        .activity
        .selected_session_id
        .clone()
        .filter(|id| sessions.iter().any(|s| s.id == *id))
        .or_else(|| sessions.first().map(|s| s.id.clone()));
    app.activity = ActivityVm {
        view_state: if sessions.is_empty() && view_state != ViewState::ReadOnlyAgent {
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
    app.rules.view_state = if input.rules.is_empty() && view_state != ViewState::ReadOnlyAgent {
        ViewState::Unavailable
    } else {
        view_state
    };
    app.rules.status_detail = sanitized_detail.clone();
    app.rules.preset = derive_preset(&input.rules);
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
    let reported_pause = if input.kill_switch_active {
        PauseState::Paused
    } else {
        PauseState::Active
    };
    let confirming = app.settings.pause_state == PauseState::PendingConfirm
        && app.settings.pause_confirm_from == Some(reported_pause);
    if !confirming {
        app.settings.pause_state = reported_pause;
        app.settings.pause_confirm_from = None;
    }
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
