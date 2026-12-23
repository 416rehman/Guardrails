// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use grdr_strings::{Locale, MessageKey};
use grdr_ui_model::{MessageRef, PauseState, RouteId, TrayVm};
use grdr_wire::limits::EmbeddedLimits;

use crate::shell::{TrayAction, TrayMenuEntry};

fn limit_usize(raw: u64) -> usize {
    usize::try_from(raw).unwrap_or(usize::MAX)
}

pub(crate) fn max_snooze_minutes(limits: &EmbeddedLimits) -> u16 {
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

/// Lists pending approvals before navigation and device controls.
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
        let key = if item.requested_by == grdr_model::RequesterContainment::Contained {
            MessageKey::TrayMenuReviewRequestSandboxed
        } else {
            MessageKey::TrayMenuReviewRequest
        };
        entries.push(entry(
            format!("pending-{}", item.id),
            locale,
            MessageRef::new(
                key,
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
            route: RouteId::Home,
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
