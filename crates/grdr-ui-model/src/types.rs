// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_messages::BlockCard;
use grdr_strings::Locale;
use serde::{Deserialize, Serialize};

use crate::route_id::RouteId;
use crate::sync::LiveSyncInput;

pub const PAGING_MOUNT_CAP: usize = 500;
pub const PAGING_SLICE_SIZE: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Screen {
    FirstRun,
    Home,
    MyActivity,
    Rules,
    Privacy,
    Settings,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewState {
    #[default]
    Ready,
    Loading,
    Empty,
    Partial,
    Stale,
    Lagging,
    Unreachable,
    Unavailable,
    Error,
    Degraded,
    ReadOnlyAgent,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsKind {
    #[default]
    Unknown,
    MacOs,
    Windows,
    Linux,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenderTier {
    #[default]
    Full,
    Lite,
    Web,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallProfile {
    #[default]
    Protected,
    User,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeChoice {
    #[default]
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContrastMode {
    #[default]
    Standard,
    High,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotionMode {
    #[default]
    Standard,
    Reduced,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModeLevel {
    Off = 0,
    #[default]
    Watch = 1,
    Ask = 2,
    Block = 3,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RulePreset {
    #[default]
    Recommended,
    Stricter,
    WatchOnly,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonConnectionState {
    #[default]
    Connecting,
    Connected,
    Reconnecting,
    Offline,
    ReadOnlyAgent,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseState {
    #[default]
    Active,
    PendingConfirm,
    Paused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlMode {
    Boundary,
    Request,
    Observe,
}

/// Whether an agent's Guardrails hook is in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookState {
    Missing,
    Installed,
    /// Installed but out of date, for example after an upgrade.
    NeedsRepair,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceSurfaceState {
    Protected,
    RequestsOnly,
    ScanOnly,
    Degraded,
    SafeMode,
    Stale,
    Snoozed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationKind {
    ApprovalWaiting,
    ActionBlocked,
    DaemonHealth,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalChoice {
    #[default]
    Deny,
    AllowOnce,
    AllowSession,
    AllowOneHour,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preferences {
    pub theme: ThemeChoice,
    pub contrast: ContrastMode,
    pub motion: MotionMode,
    pub render_tier: RenderTier,
    pub locale: Locale,
    pub time_zone: String,
    pub show_technical_detail: bool,
}

/// Paged store capped at 500 mounted rows with 200-row slice reads (`design/28` section 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagingStore<T> {
    pub(crate) items: Vec<T>,
    pub(crate) cursor: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupStepVm {
    pub id: String,
    pub label: String,
    pub detail: String,
    pub state: SetupStepState,
}

/// A setup step is done, still to do, or something this screen cannot read; an unread step is
/// never shown as done.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupStepState {
    Done,
    Pending,
    NotChecked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstRunVm {
    pub view_state: ViewState,
    pub status_detail: Option<String>,
    pub steps: Vec<SetupStepVm>,
    /// What the setup screen offers as the starting choice in a writable view.
    pub recommended_profile: InstallProfile,
    pub selected_profile: InstallProfile,
    /// True once the person has chosen a profile, so a refresh keeps their choice.
    pub profile_picked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalVm {
    pub id: String,
    pub receipt_id: String,
    pub rule_id: String,
    pub rule_title: String,
    pub agent_name: String,
    pub device_name: String,
    pub target_quoted: String,
    pub required_grade: String,
    pub expires_at: Option<jiff::Timestamp>,
    #[serde(default)]
    pub requested_by: grdr_model::RequesterContainment,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatusVm {
    pub id: String,
    pub harness_id: String,
    pub name: String,
    pub icon_key: String,
    pub assurance_level: String,
    pub hook_health: String,
    pub control_mode: ControlMode,
    pub active_sessions: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsightTileVm {
    pub id: String,
    /// A meaning key of `contracts/interface/icons.toml`.
    pub icon_key: String,
    pub headline: String,
    pub metric: String,
    pub comparison: String,
    pub action_label: String,
    pub target_screen: Screen,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VelocityDayVm {
    pub day_label: String,
    pub allowed: u32,
    pub asked: u32,
    pub blocked: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthConditionVm {
    pub code: String,
    pub severity: String,
    pub summary: String,
    pub remediation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WideningProposalVm {
    pub target_id: String,
    pub title: String,
    pub detail: String,
    pub from_label: String,
    pub to_label: String,
    /// The value the approval confirms, never shown to the person.
    pub target_value: String,
    pub requires_step_up: bool,
    pub time_lock_seconds: Option<u64>,
}

/// Whether the local agent scan has produced its result yet; an unfinished scan is not zero agents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentScanState {
    Scanning,
    Complete,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeVm {
    pub view_state: ViewState,
    pub agent_scan: AgentScanState,
    pub status_detail: Option<String>,
    pub install_profile: InstallProfile,
    pub device_os: OsKind,
    pub device_name: String,
    pub daemon_version: String,
    pub summary_line: String,
    pub agents_summary: String,
    pub boundary_pct: u8,
    pub calls_total: u64,
    pub calls_summary: String,
    pub velocity_days: Vec<VelocityDayVm>,
    pub health_conditions: Vec<HealthConditionVm>,
    pub pending_approvals: Vec<PendingApprovalVm>,
    pub agents: Vec<AgentStatusVm>,
    pub tiles: Vec<InsightTileVm>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRowVm {
    pub id: String,
    pub agent_name: String,
    pub device_name: String,
    pub verdict_summary: String,
    pub blocked_count: u32,
    pub ask_count: u32,
    pub block_card: Option<BlockCard>,
}

/// Whether a review cluster is an action that waits for a person or one that was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterVerdict {
    Held,
    Blocked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewClusterVm {
    pub id: String,
    pub rule_id: String,
    pub rule_title: String,
    /// The action class, in the viewer's words.
    pub bucket_label: String,
    pub verdict: ClusterVerdict,
    pub occurrence_count: u32,
    pub target_preview: String,
    pub receipt_ref: String,
    pub decided: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityVm {
    pub view_state: ViewState,
    pub status_detail: Option<String>,
    pub filter: Option<String>,
    pub sessions: PagingStore<SessionRowVm>,
    pub selected_session_id: Option<String>,
    pub inspected_receipt_ref: Option<String>,
    pub review_clusters: Vec<ReviewClusterVm>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleRowVm {
    pub id: String,
    pub pack_id: String,
    pub title: String,
    pub description: String,
    pub target_pattern: String,
    pub mode: ModeLevel,
    pub floor_mode: ModeLevel,
    pub locked: bool,
    pub effective_note: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesVm {
    pub view_state: ViewState,
    pub status_detail: Option<String>,
    /// `None` until the service reports its rules; a preset is never shown before then.
    pub preset: Option<RulePreset>,
    pub rules: Vec<RuleRowVm>,
    pub pending_widening_rule_id: Option<String>,
}

impl RulesVm {
    /// The service reported its rule list; an empty list means it has not.
    #[must_use]
    pub fn reported(&self) -> bool {
        !self.rules.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyVm {
    pub view_state: ViewState,
    pub status_detail: Option<String>,
    pub disclosure_header: String,
    pub capture_scope: String,
    pub local_retention_days: Option<u16>,
    pub telemetry_destination: String,
    pub managed_org: Option<String>,
    pub privacy_profile_label: String,
    pub legal_hold_count: Option<usize>,
    pub reidentification_reads: Option<u64>,
    pub quarterly_disclosures: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveGrantVm {
    pub grant_id: String,
    pub rule_id: String,
    pub scope_label: String,
    pub target_preview: String,
    pub expires_label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsVm {
    pub view_state: ViewState,
    pub status_detail: Option<String>,
    pub install_profile: InstallProfile,
    pub organization_name: Option<String>,
    pub diagnostic_code: Option<String>,
    pub active_grants: Vec<ActiveGrantVm>,
    pub pending_widening: Option<WideningProposalVm>,
    pub pause_state: PauseState,
    /// Daemon-reported state that held when the confirmation began; a background refresh keeps
    /// `PendingConfirm` until the daemon reports something else.
    pub pause_confirm_from: Option<PauseState>,
    pub last_sync_label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayVm {
    pub surface_state: DeviceSurfaceState,
    pub pending_count: usize,
    pub install_profile: InstallProfile,
    pub render_tier: RenderTier,
    pub status_line: String,
    pub pending_approvals: Vec<PendingApprovalVm>,
    pub recent_summary: String,
    pub privacy_summary: String,
    pub health_conditions: Vec<HealthConditionVm>,
    pub pause_state: PauseState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationVm {
    pub coalesce_key: String,
    pub kind: NotificationKind,
    pub title: String,
    pub reference: String,
    pub deep_link: String,
    pub count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppVm {
    pub screen: Screen,
    pub view_state: ViewState,
    pub connection_state: DaemonConnectionState,
    pub agent_caller: bool,
    pub preferences: Preferences,
    pub pending_widening: Option<WideningProposalVm>,
    pub first_run: FirstRunVm,
    pub home: HomeVm,
    pub activity: ActivityVm,
    pub rules: RulesVm,
    pub privacy: PrivacyVm,
    pub settings: SettingsVm,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "intent", rename_all = "snake_case")]
pub enum Intent {
    Navigate(Screen),
    ToggleTheme,
    ToggleContrast,
    ToggleMotion,
    SelectLocale(Locale),
    ToggleTechnicalDetail,
    SelectInstallProfile(InstallProfile),
    ConfirmWidening,
    DismissWidening,
    ConfirmProtection,
    SelectSession(String),
    FilterActivity(Option<String>),
    SelectRulePreset(RulePreset),
    SetRuleMode {
        rule_id: String,
        next_mode: ModeLevel,
    },
    OpenApproval {
        request_id: String,
    },
    RevokeGrant {
        grant_id: String,
    },
    TriggerPauseProtection,
    ConfirmPauseProtection,
    TriggerDiagnostics,
    CopyText {
        text: String,
    },
    OpenWebConsole {
        route: RouteId,
    },
    InspectReceipt {
        reference: String,
    },
    DismissWhyCard,
    TriageReviewCluster {
        cluster_id: String,
        action: String,
    },
    ApplyLiveSnapshot(Box<LiveSyncInput>),
    MarkUnreachable {
        reason: String,
        discovered_agents: Vec<AgentStatusVm>,
        agent_scan: AgentScanState,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum Effect {
    ApplyLocalRuleMode {
        rule_id: String,
        mode: ModeLevel,
    },
    ApplyInstallProfile {
        profile: InstallProfile,
    },
    ProposeWidening {
        rule_id: String,
        target_mode: ModeLevel,
    },
    ConfirmWideningStepUp {
        target_id: String,
        target_value: String,
    },
    LaunchApprove {
        request_id: String,
    },
    RevokeGrant {
        grant_id: String,
    },
    TogglePauseProtection {
        pause: bool,
    },
    RunDiagnostics,
    CopyText {
        text: String,
    },
    OpenWebConsole {
        route: RouteId,
    },
    InspectWhyCard {
        reference: String,
    },
    ApplyReviewDecision {
        cluster_id: String,
        action: String,
    },
    NotifyReadOnly {
        reason: String,
    },
}
