// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_messages::{AgentNoticeInput, AgentVerb, NextStepKind, build_block_card};
use grdr_model::ActionClass;
use grdr_model::eval::essentials_pack;
use grdr_strings::{Locale, MessageKey, lookup, sanitize_untrusted_text};
use jiff::civil::{Date, Weekday};
use jiff::tz::TimeZone;
use jiff::{Span, Timestamp};

use crate::{action_class_id, action_label, detect_locale, format_list, say};
use serde::{Deserialize, Serialize};

use crate::{
    AgentScanState, AgentStatusVm, ClusterVerdict, ControlMode, InsightTileVm, InstallProfile,
    NotificationKind, NotificationVm, PendingApprovalVm, PrivacyVm, ReviewClusterVm, RuleRowVm,
    Screen, SessionRowVm, SetupStepState, SetupStepVm, VelocityDayVm, ViewState,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveReceiptInput {
    pub receipt_id: String,
    pub reference: String,
    pub session_id: String,
    pub agent_name: String,
    pub action_class: ActionClass,
    pub verdict_kind: String,
    pub decision_code: String,
    pub rule_id: String,
    pub rule_title: String,
    pub target_preview: String,
    pub day_label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationCandidate {
    pub rule_id: String,
    pub target_digest: String,
    pub session_id: String,
    pub kind: NotificationKind,
    pub reference: String,
    pub is_shown_in_prompt: bool,
    pub rule_title: String,
}

pub(crate) type ReceiptProjection = (
    Vec<SessionRowVm>,
    Vec<ReviewClusterVm>,
    Vec<PendingApprovalVm>,
    Vec<VelocityDayVm>,
    u64,
    u64,
);

/// Coalesces notification candidates without exposing any local content strings (`P8`).
#[must_use]
pub fn coalesce_notifications(candidates: &[NotificationCandidate]) -> Vec<NotificationVm> {
    let locale = detect_locale();
    let mut grouped: BTreeMap<String, NotificationVm> = BTreeMap::new();
    for item in candidates {
        if item.is_shown_in_prompt {
            continue;
        }
        let kind_tag = match item.kind {
            NotificationKind::ApprovalWaiting => "approval",
            NotificationKind::ActionBlocked => "block",
            NotificationKind::DaemonHealth => "health",
        };
        let key = format!(
            "{kind_tag}:{}:{}:{}",
            item.rule_id, item.target_digest, item.session_id
        );
        if let Some(existing) = grouped.get_mut(&key) {
            existing.count = existing.count.saturating_add(1);
            continue;
        }
        let title_key = match item.kind {
            NotificationKind::ApprovalWaiting => MessageKey::UiNoticeApprovalWaiting,
            NotificationKind::ActionBlocked => MessageKey::UiNoticeActionBlocked,
            NotificationKind::DaemonHealth => MessageKey::UiNoticeServiceCondition,
        };
        let title = say(
            locale,
            title_key,
            &[("rule", &sanitize_untrusted_text(&item.rule_title))],
        );
        let deep_link = match item.kind {
            NotificationKind::ApprovalWaiting => format!("grdr://approval/{}", item.reference),
            NotificationKind::ActionBlocked => format!("grdr://open/activity/{}", item.reference),
            NotificationKind::DaemonHealth => "grdr://open/settings".to_owned(),
        };
        grouped.insert(
            key.clone(),
            NotificationVm {
                coalesce_key: key,
                kind: item.kind,
                title,
                reference: item.reference.clone(),
                deep_link,
                count: 1,
            },
        );
    }
    grouped.into_values().collect()
}

pub(crate) fn compute_boundary_pct(agents: &[AgentStatusVm]) -> u8 {
    if agents.is_empty() {
        return 0;
    }
    let boundary = agents
        .iter()
        .filter(|a| a.control_mode == ControlMode::Boundary)
        .count();
    let pct = boundary.saturating_mul(100) / agents.len();
    u8::try_from(pct.min(100)).unwrap_or(100)
}

/// The home summary line, and the agents sentence on its own (the tray shows that one beside the
/// device state, so the profile is never said twice).
pub(crate) fn build_home_summary(
    locale: Locale,
    profile: InstallProfile,
    kill_switch: bool,
    agents: &[AgentStatusVm],
    degraded: Option<&str>,
    agent_scan: AgentScanState,
) -> (String, String) {
    if kill_switch {
        let line = say(locale, MessageKey::UiSummaryFrozen, &[]);
        return (line.clone(), line);
    }
    if let Some(reason) = degraded {
        let line = say(
            locale,
            MessageKey::UiSummaryDegraded,
            &[("reason", &sanitize_untrusted_text(reason))],
        );
        return (line.clone(), line);
    }
    let profile_label = say(
        locale,
        match profile {
            InstallProfile::Protected => MessageKey::CommonModeProtected,
            InstallProfile::User => MessageKey::CommonModeUser,
        },
        &[],
    );
    let agents_summary = if agent_scan == AgentScanState::Scanning {
        say(locale, MessageKey::UiSummaryScanning, &[])
    } else if agents.is_empty() {
        say(locale, MessageKey::UiSummaryNoAgents, &[])
    } else {
        let unguarded: Vec<String> = agents
            .iter()
            .filter(|a| a.control_mode != ControlMode::Boundary)
            .map(|a| a.name.clone())
            .collect();
        if unguarded.is_empty() {
            say(locale, MessageKey::UiSummaryAllInside, &[])
        } else {
            say(
                locale,
                MessageKey::UiSummaryAwaiting,
                &[("agents", &format_list(locale, &unguarded))],
            )
        }
    };
    let line = say(
        locale,
        MessageKey::UiSummaryLine,
        &[("profile", &profile_label), ("agents", &agents_summary)],
    );
    (line, agents_summary)
}

pub(crate) fn project_receipts(
    locale: Locale,
    device_name: &str,
    receipts: &[LiveReceiptInput],
    cluster_cap: usize,
    rules: &[RuleRowVm],
) -> ReceiptProjection {
    let mut sess_map: BTreeMap<String, SessionRowVm> = BTreeMap::new();
    let mut day_map: BTreeMap<String, VelocityDayVm> = BTreeMap::new();
    let mut approvals = Vec::new();
    let mut clusters = Vec::new();
    let mut ask_total: u64 = 0;
    let mut blocked_total: u64 = 0;

    for r in receipts {
        let rule_title = rules
            .iter()
            .find(|rule| rule.id == r.rule_id)
            .map_or_else(|| r.rule_title.clone(), |rule| rule.title.clone());
        let lower_verdict = r.verdict_kind.to_ascii_lowercase();
        let is_ask = lower_verdict.contains("step") || lower_verdict.contains("ask");
        let is_deny = lower_verdict.contains("deny") || lower_verdict.contains("block");
        if is_ask {
            ask_total = ask_total.saturating_add(1);
        } else if is_deny {
            blocked_total = blocked_total.saturating_add(1);
        }

        let day = day_map
            .entry(r.day_label.clone())
            .or_insert_with(|| VelocityDayVm {
                day_label: r.day_label.clone(),
                allowed: 0,
                asked: 0,
                blocked: 0,
            });
        if is_ask {
            day.asked = day.asked.saturating_add(1);
        } else if is_deny {
            day.blocked = day.blocked.saturating_add(1);
        } else {
            day.allowed = day.allowed.saturating_add(1);
        }

        let entry = sess_map
            .entry(r.session_id.clone())
            .or_insert_with(|| SessionRowVm {
                id: r.session_id.clone(),
                agent_name: sanitize_untrusted_text(&r.agent_name),
                device_name: device_name.to_owned(),
                verdict_summary: say(locale, MessageKey::UiSessionAllowed, &[]),
                blocked_count: 0,
                ask_count: 0,
                block_card: None,
            });
        if is_ask {
            entry.ask_count = entry.ask_count.saturating_add(1);
        }
        if is_deny {
            entry.blocked_count = entry.blocked_count.saturating_add(1);
            let notice = AgentNoticeInput {
                brand: lookup(locale, MessageKey::BrandName),
                verb: AgentVerb::Blocked,
                action_class: action_class_id(r.action_class).to_owned(),
                status_code: r.decision_code.clone(),
                rule_id: r.rule_id.clone(),
                reference: r.reference.clone(),
                reason: sanitize_untrusted_text(&rule_title),
                next_step: NextStepKind::Blocked,
            };
            entry.block_card = Some(build_block_card(
                locale,
                AgentVerb::Blocked,
                &r.rule_id,
                rules
                    .iter()
                    .find(|rule| rule.id == r.rule_id)
                    .map_or("", |rule| rule.pack_id.as_str()),
                &r.target_preview,
                &notice,
            ));
        }
        entry.verdict_summary = say(
            locale,
            MessageKey::UiSessionCounts,
            &[
                ("blocked", &entry.blocked_count.to_string()),
                ("ask", &entry.ask_count.to_string()),
            ],
        );

        if is_ask {
            approvals.push(PendingApprovalVm {
                id: r.receipt_id.clone(),
                rule_id: r.rule_id.clone(),
                rule_title: sanitize_untrusted_text(&rule_title),
                agent_name: sanitize_untrusted_text(&r.agent_name),
                device_name: device_name.to_owned(),
                target_quoted: sanitize_untrusted_text(&r.target_preview),
                approver_label: lookup(locale, MessageKey::ApproverSelf),
                required_grade: say(locale, MessageKey::UiApprovalPresence, &[]),
            });
        }
        if (is_ask || is_deny) && clusters.len() < cluster_cap {
            clusters.push(ReviewClusterVm {
                id: format!("cluster-{}", r.reference),
                rule_id: r.rule_id.clone(),
                rule_title: sanitize_untrusted_text(&rule_title),
                bucket_label: action_label(locale, r.action_class),
                verdict: if is_ask {
                    ClusterVerdict::Held
                } else {
                    ClusterVerdict::Blocked
                },
                occurrence_count: 1,
                target_preview: sanitize_untrusted_text(&r.target_preview),
                receipt_ref: r.reference.clone(),
                decided: false,
            });
        }
    }

    let velocity = velocity_window(locale, today_local(), &day_map);
    (
        sess_map.into_values().collect(),
        clusters,
        approvals,
        velocity,
        ask_total,
        blocked_total,
    )
}

/// The number of local days the Home chart covers.
const CHART_DAYS: usize = 7;

/// The local calendar day of a receipt, as `YYYY-MM-DD`: the key the chart groups by.
#[must_use]
pub fn local_day(timestamp: Timestamp) -> String {
    TimeZone::system().to_datetime(timestamp).date().to_string()
}

fn weekday_key(day: Weekday) -> MessageKey {
    match day {
        Weekday::Monday => MessageKey::UiDayMon,
        Weekday::Tuesday => MessageKey::UiDayTue,
        Weekday::Wednesday => MessageKey::UiDayWed,
        Weekday::Thursday => MessageKey::UiDayThu,
        Weekday::Friday => MessageKey::UiDayFri,
        Weekday::Saturday => MessageKey::UiDaySat,
        Weekday::Sunday => MessageKey::UiDaySun,
    }
}

/// The last seven local days ending `today`, oldest first, each with its weekday name in the
/// viewer's language and the counts recorded for it (zero for a quiet day).
pub(crate) fn velocity_window(
    locale: Locale,
    today: Date,
    counts: &BTreeMap<String, VelocityDayVm>,
) -> Vec<VelocityDayVm> {
    (0..CHART_DAYS)
        .rev()
        .filter_map(|back| {
            let back = i64::try_from(back).ok()?;
            today.checked_sub(Span::new().days(back)).ok()
        })
        .map(|date| {
            let counted = counts.get(&date.to_string());
            VelocityDayVm {
                day_label: say(locale, weekday_key(date.weekday()), &[]),
                allowed: counted.map_or(0, |c| c.allowed),
                asked: counted.map_or(0, |c| c.asked),
                blocked: counted.map_or(0, |c| c.blocked),
            }
        })
        .collect()
}

pub(crate) fn today_local() -> Date {
    TimeZone::system().to_datetime(Timestamp::now()).date()
}

pub(crate) fn empty_velocity(locale: Locale) -> Vec<VelocityDayVm> {
    velocity_window(locale, today_local(), &BTreeMap::new())
}

pub(crate) struct SetupFacts {
    pub agents_found: usize,
    pub profile: InstallProfile,
    pub has_receipts: bool,
    pub grant_count: usize,
    pub rules_reported: bool,
}

pub(crate) fn build_setup_steps(locale: Locale, facts: &SetupFacts) -> Vec<SetupStepVm> {
    let done_if = |done: bool| {
        if done {
            SetupStepState::Done
        } else {
            SetupStepState::Pending
        }
    };
    let profile_name = say(
        locale,
        match facts.profile {
            InstallProfile::Protected => MessageKey::CommonModeProtected,
            InstallProfile::User => MessageKey::CommonModeUser,
        },
        &[],
    );
    let (pack_state, pack_detail) = if facts.rules_reported {
        (SetupStepState::Done, MessageKey::UiSetupPackKnown)
    } else {
        (SetupStepState::NotChecked, MessageKey::UiSetupPackUnknown)
    };
    let stepup_detail = if cfg!(windows) {
        MessageKey::UiSetupStepupWindows
    } else if cfg!(target_os = "macos") {
        MessageKey::UiSetupStepupMacos
    } else {
        MessageKey::UiSetupStepupOther
    };
    vec![
        SetupStepVm {
            id: "scan-agents".to_owned(),
            label: say(locale, MessageKey::UiSetupScanLabel, &[]),
            detail: if facts.agents_found == 1 {
                say(locale, MessageKey::UiSetupScanOne, &[])
            } else {
                say(
                    locale,
                    MessageKey::UiSetupScanMany,
                    &[("count", &facts.agents_found.to_string())],
                )
            },
            state: done_if(facts.agents_found > 0),
        },
        SetupStepVm {
            id: "baseline-pack".to_owned(),
            label: say(locale, MessageKey::UiSetupPackLabel, &[]),
            detail: say(locale, pack_detail, &[]),
            state: pack_state,
        },
        SetupStepVm {
            id: "local-receipts".to_owned(),
            label: say(locale, MessageKey::UiSetupKeysLabel, &[]),
            detail: say(locale, MessageKey::UiSetupKeysUnknown, &[]),
            state: SetupStepState::NotChecked,
        },
        SetupStepVm {
            id: "turn-on-protection".to_owned(),
            label: say(locale, MessageKey::UiSetupProfileLabel, &[]),
            detail: say(
                locale,
                MessageKey::UiSetupProfileDetail,
                &[("profile", &profile_name)],
            ),
            state: done_if(facts.profile == InstallProfile::Protected && facts.has_receipts),
        },
        SetupStepVm {
            id: "canary-session".to_owned(),
            label: say(locale, MessageKey::UiSetupCanaryLabel, &[]),
            detail: say(locale, MessageKey::UiSetupCanaryDetail, &[]),
            state: done_if(facts.has_receipts),
        },
        SetupStepVm {
            id: "stepup-grade".to_owned(),
            label: say(locale, MessageKey::UiSetupStepupLabel, &[]),
            detail: say(locale, stepup_detail, &[]),
            state: done_if(facts.grant_count > 0),
        },
    ]
}

pub(crate) struct TileFacts<'a> {
    pub view_state: ViewState,
    pub agent_scan: AgentScanState,
    pub boundary_pct: u8,
    pub agents_seen: usize,
    pub active_packs: &'a [String],
}

/// The pack's display name where the pack is known; its id otherwise.
#[must_use]
pub fn pack_display_name(pack_id: &str) -> String {
    let essentials = essentials_pack();
    if essentials.id == pack_id {
        essentials.name
    } else {
        format!("\"{pack_id}\"")
    }
}

pub(crate) fn build_home_tiles(locale: Locale, facts: &TileFacts<'_>) -> Vec<InsightTileVm> {
    let offline = matches!(
        facts.view_state,
        ViewState::Loading | ViewState::Unreachable | ViewState::Unavailable | ViewState::Error
    );
    let scanning = facts.agent_scan == AgentScanState::Scanning;
    let unverified = facts.agents_seen > 0 && facts.boundary_pct == 0;
    let unavailable = say(locale, MessageKey::CommonStateUnavailable, &[]);
    let (assurance, assurance_note) = if offline {
        (
            unavailable.clone(),
            say(locale, MessageKey::UiTileAssuranceOffline, &[]),
        )
    } else if scanning {
        (
            "\u{2014}".to_owned(),
            say(locale, MessageKey::UiTileChecking, &[]),
        )
    } else if unverified {
        (
            say(locale, MessageKey::CommonStateNotVerified, &[]),
            say(locale, MessageKey::UiTileAssuranceNotVerifiedNote, &[]),
        )
    } else {
        (
            format!("{}%", facts.boundary_pct),
            say(locale, MessageKey::UiTileAssuranceNote, &[]),
        )
    };
    let (pack, pack_note) = if offline {
        (
            unavailable,
            say(locale, MessageKey::UiTileAssuranceOffline, &[]),
        )
    } else if facts.active_packs.is_empty() {
        (
            say(locale, MessageKey::CommonStateNotReported, &[]),
            say(locale, MessageKey::UiTilePackNotReportedNote, &[]),
        )
    } else {
        let names: Vec<String> = facts
            .active_packs
            .iter()
            .map(|id| pack_display_name(id))
            .collect();
        (
            names.join(", "),
            say(locale, MessageKey::UiTilePackNote, &[]),
        )
    };
    vec![
        InsightTileVm {
            id: "tile-boundary".to_owned(),
            icon_key: "security.shield".to_owned(),
            headline: say(locale, MessageKey::UiTileAssuranceHeadline, &[]),
            metric: assurance,
            comparison: assurance_note,
            action_label: say(locale, MessageKey::UiTileOpenSetup, &[]),
            target_screen: Screen::FirstRun,
        },
        InsightTileVm {
            id: "tile-rules".to_owned(),
            icon_key: "security.lock".to_owned(),
            headline: say(locale, MessageKey::UiTilePackHeadline, &[]),
            metric: pack,
            comparison: pack_note,
            action_label: say(locale, MessageKey::UiTileReviewRules, &[]),
            target_screen: Screen::Rules,
        },
    ]
}

pub(crate) fn default_privacy_vm(
    locale: Locale,
    view_state: ViewState,
    status_detail: Option<String>,
    managed_org: Option<String>,
) -> PrivacyVm {
    PrivacyVm {
        view_state,
        status_detail,
        disclosure_header: lookup(locale, MessageKey::PrivacyNoticeHeader),
        capture_scope: say(locale, MessageKey::UiPrivacyCaptureScope, &[]),
        local_retention_days: None,
        telemetry_destination: say(
            locale,
            if managed_org.is_some() {
                MessageKey::UiPrivacyDestOrg
            } else {
                MessageKey::UiPrivacyDestLocal
            },
            &[],
        ),
        privacy_profile_label: say(
            locale,
            if managed_org.is_some() {
                MessageKey::UiPrivacyProfileManaged
            } else {
                MessageKey::UiPrivacyProfileStandalone
            },
            &[],
        ),
        managed_org,
        legal_hold_count: None,
        reidentification_reads: None,
        quarterly_disclosures: Vec::new(),
    }
}
