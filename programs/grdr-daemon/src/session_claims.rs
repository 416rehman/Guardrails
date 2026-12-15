// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Claim-mismatch auditing, kill-switch/grant lineage binding, and session-scoped history lookups.

use std::collections::BTreeMap;

use grdr_model::{
    ActionAttempt, ActionClass, Finding, FindingClass, FindingLifecycle, FindingSeverity, Grant,
    KillSwitchState,
};
use grdr_wire::messages::DecideRequestFrame;
use jiff::Timestamp;

use crate::catalogue_guard::{CatalogueAgentSpec, agent_claim_matches_observed};
use crate::dir_guard::session_recorder_key;
use crate::engine_findings::append_daemon_finding;
use crate::p8_scrub::scrub_p8_text;
use crate::session_lineage::ResolvedCallerSession;
use crate::state::{CallerPrincipal, DaemonData};
use crate::types::DecisionOrigin;

const MAX_TRACKER_ENTRIES: usize = 4_096;
const MISMATCH_RULE_ID: &str = "attribution.session-claim-mismatch";

#[derive(Debug, Clone)]
pub(crate) struct ProcessSessionEntry {
    pub session_id: String,
    pub root_session_id: String,
    pub parent_session_id: Option<String>,
    pub ancestor_session_ids: Vec<String>,
    pub claimed_session_id: Option<String>,
    pub owner_scope: String,
    pub seq: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct ClaimBinding {
    pub session_id: String,
    pub root_session_id: String,
    pub owner_scope: String,
    pub seq: u64,
}

#[derive(Debug, Default)]
pub(crate) struct ProcessSessionTracker {
    seq: u64,
    pub(crate) by_process: BTreeMap<(u32, u64, String), ProcessSessionEntry>,
    pub(crate) claimed_to_session: BTreeMap<String, ClaimBinding>,
}

impl ProcessSessionTracker {
    pub(crate) fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    pub(crate) fn trim_if_full(&mut self) {
        if self.by_process.len() >= MAX_TRACKER_ENTRIES
            && let Some(oldest) = self
                .by_process
                .iter()
                .min_by_key(|(_, v)| v.seq)
                .map(|(k, _)| k.clone())
        {
            self.by_process.remove(&oldest);
        }
        if self.claimed_to_session.len() >= MAX_TRACKER_ENTRIES
            && let Some(oldest) = self
                .claimed_to_session
                .iter()
                .min_by_key(|(_, v)| v.seq)
                .map(|(k, _)| k.clone())
        {
            self.claimed_to_session.remove(&oldest);
        }
    }

    pub(crate) fn find_resolved_by_claim(&self, claimed: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(binding) = self.claimed_to_session.get(claimed) {
            out.push(binding.session_id.clone());
            if binding.root_session_id != binding.session_id {
                out.push(binding.root_session_id.clone());
            }
        }
        out
    }
}

pub(crate) fn kill_switch_block_reason(
    kill_switch: &KillSwitchState,
    session_id: &str,
    ancestor_session_ids: &[&str],
    device_id: &str,
    now: Timestamp,
) -> Option<String> {
    let active = kill_switch.is_active_for(session_id, device_id, now)
        || ancestor_session_ids
            .iter()
            .any(|ancestor| kill_switch.is_active_for(ancestor, device_id, now));
    if !active {
        return None;
    }
    Some(match kill_switch {
        KillSwitchState::Frozen { reason, .. } | KillSwitchState::Killed { reason, .. } => {
            if reason.trim().is_empty() {
                "kill switch active".to_string()
            } else {
                reason.clone()
            }
        }
        KillSwitchState::Inactive => "kill switch active".to_string(),
    })
}

pub(crate) fn grant_lineage_allows(
    grant: &Grant,
    resolved: Option<&ResolvedCallerSession>,
) -> bool {
    let Some(res) = resolved else {
        return true;
    };
    if res.claim_mismatch {
        return false;
    }
    if grant.session_id.trim().is_empty() {
        return true;
    }
    res.contains_lineage_session(&grant.session_id)
}

pub(crate) fn build_grant_attempt(
    guard: &DaemonData,
    req: &DecideRequestFrame,
    resolved: Option<&ResolvedCallerSession>,
    origin: DecisionOrigin,
    action_class: ActionClass,
    now: Timestamp,
) -> ActionAttempt {
    let claimed = crate::decision_outcome::claimed_session_for_payload(origin, resolved);
    let control_point =
        crate::decision_outcome::effective_model_control_point_for_session(origin, req, claimed);
    let resolved_target = grdr_wire::messages::decision_target(
        action_class,
        &req.target,
        &req.command_line,
        &req.summary,
    )
    .to_owned();
    let effective_session = resolved
        .map(|r| r.session_id.as_str())
        .unwrap_or_else(|| req.session_id.trim());
    ActionAttempt {
        id: req.request_id.clone(),
        session_id: effective_session.to_owned(),
        device_id: guard.device_id.clone(),
        device_name: guard.hostname.clone(),
        agent_name: req.agent.clone(),
        action_class,
        control_point,
        target: resolved_target,
        summary: req.summary.clone(),
        timestamp: now,
        ..ActionAttempt::default()
    }
}

pub(crate) fn query_history_entries_for_session(
    guard: &DaemonData,
    session_arg: &str,
    from_s: i64,
    now_s: i64,
    limit: usize,
) -> Result<Vec<grdr_store_local::recorder::RecordedEntry>, String> {
    let direct_key = session_recorder_key(&guard.device_id, session_arg);
    let mut entries = guard
        .recorder
        .query_events(from_s, now_s, Some(&direct_key), limit)
        .map_err(|e| e.to_string())?;
    if entries.is_empty() {
        let mut alt_sessions = guard.process_sessions.find_resolved_by_claim(session_arg);
        for receipt in &guard.recent_receipts {
            if receipt.claimed_session_id.as_deref() == Some(session_arg)
                || receipt.root_session_id.as_deref() == Some(session_arg)
            {
                alt_sessions.push(receipt.session_id.clone());
            }
        }
        alt_sessions.sort();
        alt_sessions.dedup();
        for sid in alt_sessions {
            let key = session_recorder_key(&guard.device_id, &sid);
            if let Ok(found) = guard
                .recorder
                .query_events(from_s, now_s, Some(&key), limit)
            {
                entries.extend(found);
            }
        }
        entries.truncate(limit);
    }
    Ok(entries)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_claims_and_record(
    guard: &mut DaemonData,
    req: &DecideRequestFrame,
    _caller: &CallerPrincipal,
    lookup_key: Option<(u32, u64, String)>,
    session_id: String,
    root_session_id: String,
    parent_session_id: Option<String>,
    ancestor_session_ids: Vec<String>,
    claimed_session_id: Option<String>,
    peer_boot_id: String,
    caller_principal: String,
    observed_spec: Option<(String, &'static CatalogueAgentSpec)>,
    now: Timestamp,
) -> ResolvedCallerSession {
    let mut mismatch_reasons: Vec<&'static str> = Vec::new();
    if let Some(ref claimed) = claimed_session_id {
        if claimed.starts_with("obs-")
            && claimed != &session_id
            && claimed != &root_session_id
            && parent_session_id.as_deref() != Some(claimed.as_str())
            && !ancestor_session_ids.iter().any(|anc| anc == claimed)
        {
            mismatch_reasons.push("claimed observed session id does not match process lineage");
        }
        if let Some(prev) = guard.process_sessions.claimed_to_session.get(claimed)
            && (prev.owner_scope != caller_principal
                || (prev.session_id != session_id && prev.root_session_id != root_session_id))
        {
            mismatch_reasons
                .push("claimed session id already bound to a different lineage or caller");
        }
        if let Some(ref lk) = lookup_key
            && let Some(prev_entry) = guard.process_sessions.by_process.get(lk)
        {
            if prev_entry.owner_scope != caller_principal {
                mismatch_reasons.push("caller principal differs from tracked process lineage");
            }
            if let Some(ref prior_claim) = prev_entry.claimed_session_id
                && prior_claim != claimed
            {
                mismatch_reasons.push("client changed claimed session id mid-lineage");
            }
        }
    }
    if let Some((_, spec)) = observed_spec
        && !req.agent.trim().is_empty()
        && !agent_claim_matches_observed(&req.agent, spec)
    {
        mismatch_reasons.push("claimed agent disagrees with observed process lineage");
    }

    let claim_mismatch = !mismatch_reasons.is_empty();
    let claim_mismatch_reason = if claim_mismatch {
        Some(mismatch_reasons.join("; "))
    } else {
        None
    };

    let observed_agent = observed_spec.as_ref().map(|(id, _)| id.clone());
    guard.process_sessions.trim_if_full();
    let seq = guard.process_sessions.next_seq();
    if let Some(lk) = lookup_key {
        guard
            .process_sessions
            .by_process
            .entry(lk)
            .or_insert_with(|| ProcessSessionEntry {
                session_id: session_id.clone(),
                root_session_id: root_session_id.clone(),
                parent_session_id: parent_session_id.clone(),
                ancestor_session_ids: ancestor_session_ids.clone(),
                claimed_session_id: claimed_session_id.clone(),
                owner_scope: caller_principal.clone(),
                seq,
            });
    }
    if let Some(ref claimed) = claimed_session_id
        && !claim_mismatch
    {
        guard
            .process_sessions
            .claimed_to_session
            .entry(claimed.clone())
            .or_insert_with(|| ClaimBinding {
                session_id: session_id.clone(),
                root_session_id: root_session_id.clone(),
                owner_scope: caller_principal.clone(),
                seq,
            });
    }

    if let Some(ref reason) = claim_mismatch_reason {
        let finding = Finding {
            organisation: None,
            id: format!("fnd_claim_{}", uuid::Uuid::now_v7().simple()),
            session_id: session_id.clone(),
            device_id: guard.device_id.clone(),
            device_name: guard.hostname.clone(),
            agent_name: observed_agent
                .clone()
                .unwrap_or_else(|| scrub_bounded(&req.agent, 64)),
            class: FindingClass::Tamper,
            finding_class_other: None,
            severity: FindingSeverity::Medium,
            lifecycle: FindingLifecycle::Open,
            rule_id: Some(MISMATCH_RULE_ID.to_owned()),
            title: "Session or agent claim differs from observed process lineage".to_owned(),
            summary: scrub_p8_text(reason),
            target: scrub_bounded(claimed_session_id.as_deref().unwrap_or("agent-claim"), 128),
            detected_at: now,
        };
        let _ = append_daemon_finding(&guard.state_dir, guard.dir_trust, &finding);
    }

    ResolvedCallerSession {
        session_id,
        root_session_id,
        parent_session_id,
        ancestor_session_ids,
        claimed_session_id,
        peer_boot_id,
        caller_principal,
        claim_mismatch,
    }
}

fn scrub_bounded(raw: &str, max_chars: usize) -> String {
    scrub_p8_text(raw)
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max_chars)
        .collect()
}
