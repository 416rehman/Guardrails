// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

mod approval_args;
#[cfg(feature = "demo")]
mod demo;
mod message;
mod present;
mod reduce;
pub mod sync;
mod sync_project;
mod types;

pub use approval_args::{FREEZE_TARGET, RESUME_TARGET, kill_switch_approval_args};
pub use message::{
    MessageRef, detect_locale, fill, format_clock, format_duration, format_list, locale_from_tag,
    say, set_active_locale, set_os_locale_tag,
};
pub use present::{
    DegradedText, action_class_id, action_label, action_label_key, approval_expiry_label,
    approval_grade_label, decision_code, degraded_text, derive_preset, failure_text,
    grant_expiry_label, grant_scope_label, mode_label, offline_detail, rule_effective_note,
    rule_target_label, rule_title_in, with_code,
};
pub use reduce::{WATCH_ONLY_PRESET_ID, reduce, rollback_failed_effect};
pub use sync::{
    LiveAgentInput, LiveConditionInput, LiveGrantInput, LiveSyncInput, build_offline_vm,
    hydrate_from_live, resolve_agent_icon_key,
};
pub use sync_project::{
    LiveReceiptInput, NotificationCandidate, coalesce_notifications, local_day, pack_display_name,
};
pub use types::*;

use grdr_strings::{Locale, MessageKey, lookup};

impl ViewState {
    #[must_use]
    pub fn short_label(self) -> &'static str {
        match self {
            Self::Ready => "Live",
            Self::Loading => "Connecting",
            Self::Empty => "No activity yet",
            Self::Partial => "Partial view",
            Self::Stale => "Stale bundle",
            Self::Lagging => "Audit lagging",
            Self::Unreachable => "Service offline",
            Self::Unavailable => "Unavailable",
            Self::Error => "Error",
            Self::Degraded => "Degraded",
            Self::ReadOnlyAgent => "Read-only",
        }
    }

    #[must_use]
    pub fn banner_summary(self) -> Option<&'static str> {
        match self {
            Self::Ready => None,
            Self::Loading => Some("Connecting to the local protection service."),
            Self::Empty => Some("Connected. No agent actions recorded yet."),
            Self::Partial => Some("Showing local discovery while live data catches up."),
            Self::Stale => Some("Rules or update signatures are overdue for refresh."),
            Self::Lagging => Some("Local audit spool has pending backlog items."),
            Self::Unreachable => {
                Some("The protection service is offline. Showing the last known local state.")
            }
            Self::Unavailable => Some("This diagnostic view is not available on this host."),
            Self::Error => Some("Could not read the service status. Run diagnostics."),
            Self::Degraded => Some("Protection is degraded. Check health conditions."),
            Self::ReadOnlyAgent => Some("Viewing from an agent session. Changes are locked."),
        }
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
    pub fn label(self) -> &'static str {
        match self {
            Self::MacOs => "macOS",
            Self::Windows => "Windows",
            Self::Linux => "Linux",
            Self::Unknown => "Host",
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
