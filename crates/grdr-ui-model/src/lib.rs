// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod approval_args;
#[cfg(feature = "demo")]
mod demo;
mod lens;
mod lens_api;
mod lens_error;
mod lens_filter;
mod lens_patch;
mod lens_range;
mod lens_rules;
mod lens_schema;
mod lens_url;
mod message;
mod present;
mod reduce;
mod route_id;
mod screen_route;
pub mod sync;
mod sync_defaults;
mod sync_project;
mod types;

pub use approval_args::{FREEZE_TARGET, RESUME_TARGET, kill_switch_approval_args};
pub use lens::{ActivityLocation, Focus, Lens, Scope};
pub use lens_api::handle as handle_lens_request;
pub use lens_error::{
    CODE_LENS_FILTER, CODE_LENS_UNAVAILABLE, CODE_LENS_VALUE, FilterIssue, LensError,
};
pub use lens_filter::{FilterCheck, canonical_filter, check_filter};
pub use lens_patch::LensPatch;
pub use lens_range::{Compare, Window};
pub use lens_rules::LensRules;
pub use lens_schema::{LENS_SCHEMA_ID, location_schema};
pub use message::{
    MessageRef, detect_locale, fill, format_clock, format_duration, format_list, locale_from_tag,
    say, set_active_locale, set_os_locale_tag,
};
pub use present::{
    DegradedText, action_class_id, action_label, action_label_key, approval_expiry_label,
    approval_grade_label, assurance_label, decision_code, degraded_text, derive_preset,
    failure_text, grant_expiry_label, grant_scope_label, mode_label, offline_detail,
    rule_effective_note, rule_target_label, rule_title_in, with_code,
};
pub use reduce::{WATCH_ONLY_PRESET_ID, reduce, rollback_failed_effect};
pub use route_id::{Renderer as RouteRenderer, RouteId};
pub use sync::{
    LiveAgentInput, LiveConditionInput, LiveGrantInput, LiveSyncInput, build_offline_vm,
    hydrate_from_live,
};
pub use sync_defaults::resolve_agent_icon_key;
pub use sync_project::{
    LiveReceiptInput, NotificationCandidate, coalesce_notifications, local_day, pack_display_name,
};
pub use types::*;

use grdr_strings::{Locale, MessageKey, lookup};

impl ViewState {
    /// The short status word for this state, in the person's language.
    #[must_use]
    pub fn short_label(self, locale: Locale) -> String {
        let key = match self {
            Self::Ready => MessageKey::UiModelStateReady,
            Self::Loading => MessageKey::UiModelStateLoading,
            Self::Empty => MessageKey::UiModelStateEmpty,
            Self::Partial => MessageKey::UiModelStatePartial,
            Self::Stale => MessageKey::UiModelStateStale,
            Self::Lagging => MessageKey::UiModelStateLagging,
            Self::Unreachable => MessageKey::UiModelStateUnreachable,
            Self::Unavailable => MessageKey::UiModelStateUnavailable,
            Self::Error => MessageKey::UiModelStateError,
            Self::Degraded => MessageKey::UiModelStateDegraded,
            Self::ReadOnlyAgent => MessageKey::UiModelStateReadOnly,
        };
        say(locale, key, &[])
    }

    /// The banner sentence for this state, or `None` while everything is live.
    #[must_use]
    pub fn banner_summary(self, locale: Locale) -> Option<String> {
        let key = match self {
            Self::Ready => return None,
            Self::Loading => MessageKey::UiModelBannerLoading,
            Self::Empty => MessageKey::UiModelBannerEmpty,
            Self::Partial => MessageKey::UiModelBannerPartial,
            Self::Stale => MessageKey::UiModelBannerStale,
            Self::Lagging => MessageKey::UiModelBannerLagging,
            Self::Unreachable => MessageKey::UiModelBannerUnreachable,
            Self::Unavailable => MessageKey::UiModelBannerUnavailable,
            Self::Error => MessageKey::UiModelBannerError,
            Self::Degraded => MessageKey::UiModelBannerDegraded,
            Self::ReadOnlyAgent => MessageKey::UiModelBannerReadOnly,
        };
        Some(say(locale, key, &[]))
    }

    #[must_use]
    pub fn is_attention(self) -> bool {
        !matches!(self, Self::Ready | Self::Loading | Self::Empty)
    }
}

impl OsKind {
    #[must_use]
    pub fn from_os_str(raw: &str) -> Self {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.contains("mac") || lower.contains("darwin") {
            Self::MacOs
        } else if lower.contains("win") {
            Self::Windows
        } else if lower.contains("linux") {
            Self::Linux
        } else {
            Self::Unknown
        }
    }

    #[must_use]
    pub fn label(self, locale: Locale) -> String {
        match self {
            Self::MacOs => "macOS".to_owned(),
            Self::Windows => "Windows".to_owned(),
            Self::Linux => "Linux".to_owned(),
            Self::Unknown => say(locale, MessageKey::UiModelOsHost, &[]),
        }
    }

    #[must_use]
    pub fn icon_key(self) -> &'static str {
        match self {
            Self::MacOs | Self::Windows | Self::Linux => "nav.inventory",
            Self::Unknown => "hard-drive",
        }
    }
}

impl ModeLevel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Watch => "Watch",
            Self::Ask => "Ask",
            Self::Block => "Block",
        }
    }

    #[must_use]
    pub fn is_widening(self, target: Self) -> bool {
        (target as u8) < (self as u8)
    }
}

impl ApprovalChoice {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Deny => "Deny",
            Self::AllowOnce => "Allow once",
            Self::AllowSession => "Allow for this session",
            Self::AllowOneHour => "Allow for one hour",
        }
    }
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            theme: ThemeChoice::Light,
            contrast: ContrastMode::Standard,
            motion: MotionMode::Standard,
            render_tier: RenderTier::Full,
            locale: Locale::EnUs,
            time_zone: "UTC".to_owned(),
            show_technical_detail: false,
        }
    }
}

impl<T: Clone> PagingStore<T> {
    #[must_use]
    pub fn new(mut items: Vec<T>) -> Self {
        if items.len() > PAGING_MOUNT_CAP {
            items.truncate(PAGING_MOUNT_CAP);
        }
        Self { items, cursor: 0 }
    }

    #[must_use]
    pub fn total(&self) -> usize {
        self.items.len()
    }

    #[must_use]
    pub fn current_page(&self) -> Vec<T> {
        let end = self
            .cursor
            .saturating_add(PAGING_SLICE_SIZE)
            .min(self.items.len());
        self.items
            .get(self.cursor..end)
            .map_or_else(Vec::new, |slice| slice.to_vec())
    }

    pub fn next_page(&mut self) {
        let next = self.cursor.saturating_add(PAGING_SLICE_SIZE);
        if next < self.items.len() {
            self.cursor = next;
        }
    }
}

impl DeviceSurfaceState {
    #[must_use]
    pub fn label(self, locale: Locale) -> String {
        let key = match self {
            Self::Protected => MessageKey::ProfileProtectedStatus,
            Self::RequestsOnly => MessageKey::ProfileUserRequestsOnly,
            Self::Degraded => MessageKey::DegradedStatus,
            Self::SafeMode => MessageKey::SafeModeStatus,
            Self::Stale => MessageKey::StaleStatus,
            Self::Snoozed => MessageKey::PausedStatus,
            Self::ScanOnly => MessageKey::ScanOnlyStatus,
        };
        lookup(locale, key)
    }
}

impl AppVm {
    /// Creates an initial connecting view model without synthetic demo metrics.
    #[must_use]
    pub fn loading(
        install_profile: InstallProfile,
        device_os: OsKind,
        device_name: String,
    ) -> Self {
        build_offline_vm(
            install_profile,
            device_os,
            device_name,
            ViewState::Loading,
            None,
            Vec::new(),
        )
    }

    /// Creates an unreachable view model hydrated from local read-only agent discovery.
    #[must_use]
    pub fn unreachable(
        install_profile: InstallProfile,
        device_os: OsKind,
        device_name: String,
        reason: String,
        discovered_agents: Vec<AgentStatusVm>,
    ) -> Self {
        build_offline_vm(
            install_profile,
            device_os,
            device_name,
            ViewState::Unreachable,
            Some(reason),
            discovered_agents,
        )
    }

    #[must_use]
    pub fn surface_state(&self) -> DeviceSurfaceState {
        match self.settings.pause_state {
            PauseState::Paused => DeviceSurfaceState::Snoozed,
            _ => match self.home.view_state {
                ViewState::Unreachable | ViewState::Unavailable | ViewState::Error => {
                    DeviceSurfaceState::ScanOnly
                }
                ViewState::Degraded => DeviceSurfaceState::Degraded,
                ViewState::Stale => DeviceSurfaceState::Stale,
                _ => match self.home.install_profile {
                    InstallProfile::Protected => DeviceSurfaceState::Protected,
                    InstallProfile::User => DeviceSurfaceState::RequestsOnly,
                },
            },
        }
    }

    /// Headline key for a state that must not be shown as healthy, if the device is in one.
    #[must_use]
    pub fn limited_protection_headline(&self) -> Option<MessageKey> {
        match self.surface_state() {
            DeviceSurfaceState::Snoozed => Some(MessageKey::HomeHeadlinePaused),
            DeviceSurfaceState::Degraded | DeviceSurfaceState::SafeMode => {
                Some(MessageKey::HomeHeadlineDegraded)
            }
            DeviceSurfaceState::Stale => Some(MessageKey::HomeHeadlineStale),
            DeviceSurfaceState::Protected
            | DeviceSurfaceState::RequestsOnly
            | DeviceSurfaceState::ScanOnly => None,
        }
    }

    #[must_use]
    pub fn tray_vm(&self) -> TrayVm {
        let surface_state = self.surface_state();
        TrayVm {
            surface_state,
            pending_count: self.home.pending_approvals.len(),
            install_profile: self.home.install_profile,
            render_tier: self.preferences.render_tier,
            status_line: self.home.agents_summary.clone(),
            pending_approvals: self.home.pending_approvals.clone(),
            recent_summary: self.home.calls_summary.clone(),
            privacy_summary: self.privacy.disclosure_header.clone(),
            health_conditions: self.home.health_conditions.clone(),
            pause_state: self.settings.pause_state,
        }
    }
}
