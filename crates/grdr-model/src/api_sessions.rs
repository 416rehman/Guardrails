// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use crate::domain::{AssuranceLevel, Mode, Verdict};
use crate::policy::{ActionAttempt, DecisionReceipt};

use super::api::{SessionSummary, TurnSummary};

pub fn summarize_sessions(
    attempts: &[ActionAttempt],
    receipts: &[DecisionReceipt],
) -> Vec<SessionSummary> {
    let mut map: BTreeMap<String, SessionSummary> = BTreeMap::new();
    let mut turns_by_session: BTreeMap<String, std::collections::BTreeSet<u32>> = BTreeMap::new();

    for attempt in attempts {
        let entry = map
            .entry(attempt.session_id.clone())
            .or_insert_with(|| SessionSummary {
                id: attempt.session_id.clone(),
                device_id: attempt.device_id.clone(),
                device_name: attempt.device_name.clone(),
                agent_name: attempt.agent_name.clone(),
                user_id: attempt.user_id.clone(),
                user_display: attempt.user_display.clone(),
                turn_count: 1,
                parent_session_id: None,
                started_at: attempt.timestamp,
                last_activity: attempt.timestamp,
                total_actions: 0,
                blocked_count: 0,
                step_up_count: 0,
                watch_hits: 0,
                assurance_level: AssuranceLevel::Al2Guided,
                labels: Vec::new(),
            });
        if entry.user_id.is_none() && attempt.user_id.is_some() {
            entry.user_id = attempt.user_id.clone();
            entry.user_display = attempt.user_display.clone();
        }
        turns_by_session
            .entry(attempt.session_id.clone())
            .or_default()
            .insert(attempt.turn_index.max(1));
        if attempt.timestamp < entry.started_at {
            entry.started_at = attempt.timestamp;
        }
        if attempt.timestamp > entry.last_activity {
            entry.last_activity = attempt.timestamp;
        }
        entry.total_actions = entry.total_actions.saturating_add(1);
    }

    for (session_id, turns) in turns_by_session {
        if let Some(entry) = map.get_mut(&session_id) {
            entry.turn_count = turns.len().max(1);
        }
    }

    for receipt in receipts {
        if let Some(entry) = map.get_mut(&receipt.session_id) {
            match receipt.verdict {
                Verdict::Deny => entry.blocked_count = entry.blocked_count.saturating_add(1),
                Verdict::StepUp => entry.step_up_count = entry.step_up_count.saturating_add(1),
                Verdict::Allow if receipt.mode_applied == Some(Mode::Watch) => {
                    entry.watch_hits = entry.watch_hits.saturating_add(1);
                }
                _ => {}
            }
        }
    }

    let mut sessions: Vec<SessionSummary> = map.into_values().collect();
    sessions.sort_by_key(|session| std::cmp::Reverse(session.last_activity));
    sessions
}

pub fn summarize_session_turns(
    attempts: &[ActionAttempt],
    receipts: &[DecisionReceipt],
) -> Vec<TurnSummary> {
    let verdict_by_attempt: BTreeMap<&str, Verdict> = receipts
        .iter()
        .map(|r| (r.attempt_id.as_str(), r.verdict))
        .collect();
    let mut turns: BTreeMap<u32, TurnSummary> = BTreeMap::new();

    for attempt in attempts {
        let turn_num = attempt.turn_index.max(1);
        let verdict = verdict_by_attempt.get(attempt.id.as_str()).copied();
        let is_blocked = verdict == Some(Verdict::Deny);
        let is_asked = verdict == Some(Verdict::StepUp);
        let is_handoff = attempt.span_kind == crate::policy::SpanKind::SubagentSpawn;

        let summary = turns.entry(turn_num).or_insert_with(|| TurnSummary {
            turn_index: turn_num,
            trace_id: format!("trc_{}_{}", attempt.session_id, turn_num),
            span_count: 0,
            duration_ms: 0,
            blocked_count: 0,
            asked_count: 0,
            has_compaction: false,
            has_subagent_handoff: false,
            started_at: attempt.timestamp,
        });
        summary.span_count = summary.span_count.saturating_add(1);
        summary.duration_ms = summary.duration_ms.saturating_add(attempt.duration_ms);
        if is_blocked {
            summary.blocked_count = summary.blocked_count.saturating_add(1);
        }
        if is_asked {
            summary.asked_count = summary.asked_count.saturating_add(1);
        }
        if attempt.compaction || attempt.span_kind == crate::policy::SpanKind::Compaction {
            summary.has_compaction = true;
        }
        if is_handoff {
            summary.has_subagent_handoff = true;
        }
        if attempt.timestamp < summary.started_at {
            summary.started_at = attempt.timestamp;
        }
    }

    turns.into_values().collect()
}

pub fn slugify_id(raw: &str, max_len: usize, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        fallback.into()
    } else {
        trimmed.chars().take(max_len).collect()
    }
}
