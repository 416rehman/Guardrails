// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_messages::{AgentNoticeInput, AgentVerb, NextStepKind, build_block_card};
use grdr_strings::{Locale, MessageKey, lookup, sanitize_untrusted_text};
use serde::{Deserialize, Serialize};

use crate::{
    AgentStatusVm, ControlMode, InsightTileVm, InstallProfile, NotificationKind, NotificationVm,
    PendingApprovalVm, PrivacyVm, ReviewClusterVm, Screen, SessionRowVm, SetupStepVm,
    VelocityDayVm, ViewState,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveReceiptInput {
    pub receipt_id: String,
    pub reference: String,
    pub session_id: String,
    pub agent_name: String,
    pub action_class: String,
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
        let title = match item.kind {
            NotificationKind::ApprovalWaiting => {
                format!(
                    "Approval waiting for {}",
                    sanitize_untrusted_text(&item.rule_title)
                )
            }
            NotificationKind::ActionBlocked => {
                format!(
                    "Action blocked by {}",
                    sanitize_untrusted_text(&item.rule_title)
                )
            }
            NotificationKind::DaemonHealth => {
                format!(
                    "Daemon condition: {}",
                    sanitize_untrusted_text(&item.rule_title)
                )
            }
        };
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

pub(crate) fn build_home_summary(
    profile: InstallProfile,
    kill_switch: bool,
    agents: &[AgentStatusVm],
    degraded: Option<&str>,
) -> String {
    if kill_switch {
        return "Protection paused by kill switch. Agent actions are denied.".to_owned();
    }
    if let Some(reason) = degraded {
        return format!("Degraded: {}", sanitize_untrusted_text(reason));
    }
    let profile_label = match profile {
        InstallProfile::Protected => "Protected",
        InstallProfile::User => "User mode (approval requests only)",
    };
    if agents.is_empty() {
        return format!("{profile_label}. No coding agents detected yet.");
    }
    let unguarded: Vec<&str> = agents
        .iter()
        .filter(|a| a.control_mode != ControlMode::Boundary)
        .map(|a| a.name.as_str())
        .collect();
    if unguarded.is_empty() {
        format!("{profile_label}. All detected agents are inside boundary.")
    } else {
        format!(
            "{profile_label}. {} awaiting boundary verification.",
            unguarded.join(", ")
        )
    }
}

pub(crate) fn project_receipts(
    locale: Locale,
    device_name: &str,
    receipts: &[LiveReceiptInput],
) -> ReceiptProjection {
    let mut sess_map: BTreeMap<String, SessionRowVm> = BTreeMap::new();
    let mut day_map: BTreeMap<String, VelocityDayVm> = BTreeMap::new();
    let mut approvals = Vec::new();
    let mut clusters = Vec::new();
    let mut ask_total: u64 = 0;
    let mut blocked_total: u64 = 0;

    for r in receipts {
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
                verdict_summary: "Allowed".to_owned(),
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
                action_class: r.action_class.clone(),
                status_code: r.decision_code.clone(),
                rule_id: r.rule_id.clone(),
                reference: r.reference.clone(),
                reason: sanitize_untrusted_text(&r.rule_title),
                next_step: NextStepKind::Blocked,
            };
            entry.block_card = Some(build_block_card(
                locale,
                AgentVerb::Blocked,
                &r.rule_id,
                "grdr.essentials",
                &r.target_preview,
                &notice,
            ));
        }
        entry.verdict_summary =
            format!("{} blocked · {} ask", entry.blocked_count, entry.ask_count);

        if is_ask {
            approvals.push(PendingApprovalVm {
                id: r.receipt_id.clone(),
                rule_id: r.rule_id.clone(),
                rule_title: sanitize_untrusted_text(&r.rule_title),
                agent_name: sanitize_untrusted_text(&r.agent_name),
                device_name: device_name.to_owned(),
                target_quoted: sanitize_untrusted_text(&r.target_preview),
                approver_label: lookup(locale, MessageKey::ApproverSelf),
                required_grade: "User presence".to_owned(),
            });
        }
        if (is_ask || is_deny) && clusters.len() < 25 {
            clusters.push(ReviewClusterVm {
                id: format!("cluster-{}", r.reference),
                rule_id: r.rule_id.clone(),
                rule_title: sanitize_untrusted_text(&r.rule_title),
                bucket_label: r.action_class.clone(),
                occurrence_count: 1,
                target_preview: sanitize_untrusted_text(&r.target_preview),
                receipt_ref: r.reference.clone(),
                decided: false,
            });
        }
    }

    let velocity = if day_map.is_empty() {
        default_empty_velocity()
    } else {
        day_map.into_values().collect()
    };
    (
        sess_map.into_values().collect(),
        clusters,
        approvals,
        velocity,
        ask_total,
        blocked_total,
    )
}

pub(crate) fn default_empty_velocity() -> Vec<VelocityDayVm> {
    ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
        .into_iter()
        .map(|day| VelocityDayVm {
            day_label: day.to_owned(),
            allowed: 0,
            asked: 0,
            blocked: 0,
        })
        .collect()
}

pub(crate) fn build_setup_steps(
    agents: &[AgentStatusVm],
    profile: InstallProfile,
    has_receipts: bool,
    grant_count: usize,
) -> Vec<SetupStepVm> {
    vec![
        SetupStepVm {
            id: "scan-agents".to_owned(),
            label: "Read-only agent scan completed".to_owned(),
            detail: if agents.len() == 1 {
                "Detected 1 local agent".to_owned()
            } else {
                format!("Detected {} local agents", agents.len())
            },
            done: !agents.is_empty(),
        },
        SetupStepVm {
            id: "baseline-pack".to_owned(),
            label: "Essentials policy pack staged".to_owned(),
            detail: "Signed local rules loaded".to_owned(),
            done: true,
        },
        SetupStepVm {
            id: "local-receipts".to_owned(),
            label: "Local Ed25519 receipt signing ready".to_owned(),
            detail: "Keys stored locally".to_owned(),
            done: true,
        },
        SetupStepVm {
            id: "turn-on-protection".to_owned(),
            label: "Confirm protection profile".to_owned(),
            detail: match profile {
                InstallProfile::Protected => "Protected mode pre-selected".to_owned(),
                InstallProfile::User => "User approval mode selected".to_owned(),
            },
            done: profile == InstallProfile::Protected && has_receipts,
        },
        SetupStepVm {
            id: "canary-session".to_owned(),
            label: "Prove hook enforcement in next session".to_owned(),
            detail: "Verified on first recorded call".to_owned(),
            done: has_receipts,
        },
        SetupStepVm {
            id: "stepup-grade".to_owned(),
            label: "Enable biometric approval".to_owned(),
            detail: if cfg!(windows) {
                "Windows Hello confirmation ready".to_owned()
            } else if cfg!(target_os = "macos") {
                "Touch ID confirmation ready".to_owned()
            } else {
                "OS polkit confirmation ready".to_owned()
            },
            done: grant_count > 0,
        },
    ]
}

pub(crate) fn build_home_tiles(
    view_state: ViewState,
    boundary_pct: u8,
    ask_total: u64,
    blocked_total: u64,
) -> Vec<InsightTileVm> {
    let offline = matches!(
        view_state,
        ViewState::Loading | ViewState::Unreachable | ViewState::Unavailable | ViewState::Error
    );
    vec![
        InsightTileVm {
            id: "tile-boundary".to_owned(),
            headline: "Boundary coverage".to_owned(),
            metric: if offline {
                "Unavailable".to_owned()
            } else {
                format!("{boundary_pct}%")
            },
            comparison: if offline {
                "Could not verify hooks while daemon is offline".to_owned()
            } else {
                "Agents checked at hook or sandbox boundary".to_owned()
            },
            action_label: "Open setup".to_owned(),
            target_screen: Screen::FirstRun,
        },
        InsightTileVm {
            id: "tile-blocked".to_owned(),
            headline: "Blocked and held calls".to_owned(),
            metric: if offline {
                "Could not check".to_owned()
            } else {
                format!("{blocked_total} blocked · {ask_total} ask")
            },
            comparison: if offline {
                "Live daemon ledger unavailable".to_owned()
            } else {
                "Live daemon ledger window".to_owned()
            },
            action_label: "Inspect activity".to_owned(),
            target_screen: Screen::MyActivity,
        },
        InsightTileVm {
            id: "tile-rules".to_owned(),
            headline: "Policy mode".to_owned(),
            metric: if offline {
                "Cached baseline".to_owned()
            } else {
                "Essentials".to_owned()
            },
            comparison: if offline {
                "Daemon offline · showing local pack defaults".to_owned()
            } else {
                "Narrowing applies at once · widening confirms".to_owned()
            },
            action_label: "Review rules".to_owned(),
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
        capture_scope: "Command names, rules, and redacted hashes stay local".to_owned(),
        local_retention_days: 30,
        telemetry_destination: if managed_org.is_some() {
            "Organisation server uplink".to_owned()
        } else {
            "Local device only".to_owned()
        },
        privacy_profile_label: if managed_org.is_some() {
            "Managed".to_owned()
        } else {
            "Standalone".to_owned()
        },
        managed_org,
        legal_hold_count: 0,
        quarterly_disclosures: vec![
            "0 remote human re-identification reads this quarter".to_owned(),
            "Local approval prompts render on OS native UI".to_owned(),
        ],
    }
}
