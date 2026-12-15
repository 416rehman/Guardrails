// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::domain_sha256_hex;
use grdr_model::{APPROVAL_STREAK_LIMIT, ApprovalState, Grant, LocalClickApproval};
use grdr_store_local::{
    StoredApprovalStreak, StoredContainment, StoredLocalApproval, StoredPrincipal,
};
use jiff::Timestamp;

use crate::grant_ops::MAX_ACTIVE_GRANTS;
use crate::p8_scrub::scrub_p8_text;
use crate::receipt_audit::persist_snapshot;
use crate::state::{CallerPrincipal, DaemonData};

const STREAK_TTL_MULTIPLIER: u64 = 6;
const DEFAULT_STREAK_TTL_S: i64 = 3_600;
const PER_SESSION_DIVISOR: usize = 8;

pub(crate) fn has_control_or_bidi(raw: &str) -> bool {
    raw.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

pub(crate) fn valid_queue_identity(session_id: &str, rule_id: &str, max_bytes: usize) -> bool {
    !session_id.trim().is_empty()
        && session_id.len() <= max_bytes
        && !has_control_or_bidi(session_id)
        && !session_id.chars().any(char::is_whitespace)
        && scrub_p8_text(session_id) == session_id
        && !rule_id.is_empty()
        && rule_id.len() <= max_bytes
        && !has_control_or_bidi(rule_id)
        && !rule_id.chars().any(char::is_whitespace)
}

fn streak_ttl_s() -> i64 {
    grdr_wire::limits::embedded_limits().map_or(DEFAULT_STREAK_TTL_S, |limits| {
        i64::try_from(
            limits
                .local_approval_ttl_s
                .saturating_mul(STREAK_TTL_MULTIPLIER),
        )
        .unwrap_or(i64::MAX)
    })
}

pub(crate) fn streak_active(entry: &StoredApprovalStreak, now: Timestamp) -> bool {
    entry.count >= APPROVAL_STREAK_LIMIT
        && now.as_second().saturating_sub(entry.updated_at_unix_s) < streak_ttl_s()
}

/// The streak and capacity key of one owner's session. Containment is part of the owner, so a
/// contained caller's requests never count against, evict or freeze its account's standard ones.
fn session_key(
    owner: &StoredPrincipal,
    containment: StoredContainment,
    session_id: &str,
) -> String {
    let containment = match containment {
        StoredContainment::Standard => "standard",
        StoredContainment::Contained => "contained",
    };
    let identity = format!(
        "{:?}\0{}\0{containment}\0{session_id}",
        owner.uid,
        owner.windows_sid.as_deref().unwrap_or_default()
    );
    domain_sha256_hex("grdr.local.approval.session.v2", identity.as_bytes())
}

pub(crate) fn approval_session(entry: &StoredLocalApproval) -> String {
    session_key(
        &entry.owner,
        entry.owner.containment,
        &entry.approval.request.session_id,
    )
}

/// Whether this owner's session is frozen: by its own streak and, for a contained owner, also by
/// the standard streak of its account, so containment never lifts a freeze. Never the reverse.
fn session_frozen(
    streaks: &BTreeMap<String, StoredApprovalStreak>,
    owner: &StoredPrincipal,
    session_id: &str,
    now: Timestamp,
) -> bool {
    let active = |containment| {
        streaks
            .get(&session_key(owner, containment, session_id))
            .is_some_and(|entry| streak_active(entry, now))
    };
    active(owner.containment)
        || (owner.containment == StoredContainment::Contained
            && active(StoredContainment::Standard))
}

pub(crate) fn entry_frozen(
    streaks: &BTreeMap<String, StoredApprovalStreak>,
    entry: &StoredLocalApproval,
    now: Timestamp,
) -> bool {
    session_frozen(
        streaks,
        &entry.owner,
        &entry.approval.request.session_id,
        now,
    )
}

#[cfg(test)]
pub(crate) fn frozen(
    data: &DaemonData,
    caller: &CallerPrincipal,
    session_id: &str,
    now: Timestamp,
) -> bool {
    session_frozen(&data.approval_streaks, &caller.to_stored(), session_id, now)
}

pub(crate) fn any_frozen(
    data: &DaemonData,
    caller: &CallerPrincipal,
    session_ids: &[&str],
    now: Timestamp,
) -> bool {
    let stored_caller = caller.to_stored();
    session_ids
        .iter()
        .any(|session_id| session_frozen(&data.approval_streaks, &stored_caller, session_id, now))
}

pub(crate) fn reserve_session(
    streaks: &mut BTreeMap<String, StoredApprovalStreak>,
    approvals: &[StoredLocalApproval],
    entry: &StoredLocalApproval,
    sessions_max: usize,
    now: Timestamp,
) -> Result<(), String> {
    if sessions_max == 0 {
        return Err("GRDR-DAEM-0002: local approval session limit reached".to_owned());
    }
    let key = approval_session(entry);
    let now_s = now.as_second();
    let ttl_s = streak_ttl_s();
    if let Some(existing) = streaks.get_mut(&key) {
        if existing.count >= APPROVAL_STREAK_LIMIT
            && now_s.saturating_sub(existing.updated_at_unix_s) >= ttl_s
        {
            existing.count = 0;
        }
        existing.updated_at_unix_s = now_s;
        return Ok(());
    }
    let pending: BTreeSet<_> = approvals
        .iter()
        .filter(|item| matches!(item.approval.request.state, ApprovalState::Pending { .. }))
        .map(approval_session)
        .collect();
    if streaks.len() >= sessions_max {
        streaks.retain(|k, item| {
            now_s.saturating_sub(item.updated_at_unix_s) < ttl_s || pending.contains(k)
        });
    }
    while streaks.len() >= sessions_max {
        let evict = streaks
            .iter()
            .filter(|(k, item)| !streak_active(item, now) && !pending.contains(*k))
            .min_by_key(|(_, item)| (item.count, item.updated_at_unix_s))
            .or_else(|| {
                streaks
                    .iter()
                    .filter(|(_, item)| !streak_active(item, now))
                    .min_by_key(|(_, item)| (item.count, item.updated_at_unix_s))
            })
            .map(|(k, _)| k.clone());
        let Some(victim) = evict else {
            return Err("GRDR-DAEM-0002: local approval session limit reached".to_owned());
        };
        streaks.remove(&victim);
    }
    streaks.insert(
        key,
        StoredApprovalStreak {
            count: 0,
            updated_at_unix_s: now_s,
        },
    );
    Ok(())
}

pub(crate) fn record_outcome(
    streaks: &mut BTreeMap<String, StoredApprovalStreak>,
    entry: &StoredLocalApproval,
    now: Timestamp,
) {
    if let Some(record) = streaks.get_mut(&approval_session(entry)) {
        match entry.approval.request.state {
            ApprovalState::Denied { .. } | ApprovalState::Expired { .. } => {
                record.count = record.count.saturating_add(1).min(APPROVAL_STREAK_LIMIT);
                record.updated_at_unix_s = now.as_second();
            }
            ApprovalState::Approved { .. } if !streak_active(record, now) => {
                record.count = 0;
                record.updated_at_unix_s = now.as_second();
            }
            ApprovalState::Approved { .. } | ApprovalState::Pending { .. } => {}
        }
    }
}

fn is_active_grant_entry(entry: &StoredLocalApproval, grants: &[Grant], now: Timestamp) -> bool {
    matches!(
        &entry.approval.request.state,
        ApprovalState::Approved { grant_id, .. }
            if grants.iter().any(|g| &g.grant_id == grant_id && g.is_active(now))
    )
}

pub(crate) fn evict_for_capacity(
    approvals: &mut Vec<StoredLocalApproval>,
    grants: &[Grant],
    incoming: &StoredLocalApproval,
    queue_max: usize,
    now: Timestamp,
) -> Result<(), String> {
    if queue_max == 0 {
        return Err("GRDR-DAEM-0002: local approval queue is full".to_owned());
    }
    let session_cap = queue_max
        .checked_div(PER_SESSION_DIVISOR)
        .unwrap_or(1)
        .max(1);
    let target_session = approval_session(incoming);
    loop {
        let count = approvals
            .iter()
            .filter(|entry| {
                matches!(entry.approval.request.state, ApprovalState::Pending { .. })
                    && approval_session(entry) == target_session
            })
            .count();
        if count < session_cap {
            break;
        }
        let Some((idx, _)) = approvals
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                matches!(entry.approval.request.state, ApprovalState::Pending { .. })
                    && approval_session(entry) == target_session
            })
            .min_by_key(|(_, entry)| entry.approval.request.requested_at)
        else {
            break;
        };
        // Capacity eviction drops queued entries without fabricating timeout streak strikes.
        approvals.remove(idx);
    }

    let total_cap = queue_max.saturating_add(MAX_ACTIVE_GRANTS);
    loop {
        let non_active_len = approvals
            .iter()
            .filter(|entry| !is_active_grant_entry(entry, grants, now))
            .count();
        if non_active_len < queue_max && approvals.len() < total_cap {
            break;
        }
        if let Some(idx) = approvals.iter().position(|entry| {
            !matches!(entry.approval.request.state, ApprovalState::Pending { .. })
                && !is_active_grant_entry(entry, grants, now)
        }) {
            approvals.remove(idx);
            continue;
        }
        let mut session_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut owner_counts: BTreeMap<&StoredPrincipal, usize> = BTreeMap::new();
        for entry in approvals.iter() {
            if matches!(entry.approval.request.state, ApprovalState::Pending { .. }) {
                let sess_slot = session_counts.entry(approval_session(entry)).or_insert(0);
                *sess_slot = sess_slot.saturating_add(1);
                let owner_slot = owner_counts.entry(&entry.owner).or_insert(0);
                *owner_slot = owner_slot.saturating_add(1);
            }
        }
        let heaviest_idx = approvals
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                matches!(entry.approval.request.state, ApprovalState::Pending { .. })
            })
            .max_by_key(|(_, entry)| {
                let session_count = session_counts
                    .get(&approval_session(entry))
                    .copied()
                    .unwrap_or(0);
                let owner_count = owner_counts.get(&entry.owner).copied().unwrap_or(0);
                (
                    session_count,
                    owner_count,
                    std::cmp::Reverse(entry.approval.request.requested_at),
                )
            })
            .map(|(idx, _)| idx);
        let Some(idx) = heaviest_idx else {
            return Err("GRDR-DAEM-0002: local approval queue is full".to_owned());
        };
        approvals.remove(idx);
    }
    Ok(())
}

pub(crate) fn refresh_expired_with_persist(
    data: &mut DaemonData,
    now: Timestamp,
    persist: bool,
) -> Result<(), String> {
    let now_s = now.as_second();
    let ttl_s = streak_ttl_s();
    let has_expired_approval = data.approvals.iter().any(|entry| {
        matches!(entry.approval.request.state, ApprovalState::Pending { expires_at } if expires_at <= now)
    });
    let has_expired_streak = data
        .approval_streaks
        .values()
        .any(|s| now_s.saturating_sub(s.updated_at_unix_s) >= ttl_s);
    if !has_expired_approval && !has_expired_streak {
        return Ok(());
    }
    let mut approvals = data.approvals.clone();
    let mut streaks = data.approval_streaks.clone();
    for entry in &mut approvals {
        if let ApprovalState::Pending { expires_at } = entry.approval.request.state
            && expires_at <= now
        {
            entry.approval.request.state = ApprovalState::Expired {
                expired_at: expires_at,
            };
            record_outcome(&mut streaks, entry, now);
        }
    }
    let pending: BTreeSet<_> = approvals
        .iter()
        .filter(|entry| matches!(entry.approval.request.state, ApprovalState::Pending { .. }))
        .map(approval_session)
        .collect();
    streaks.retain(|k, item| {
        now_s.saturating_sub(item.updated_at_unix_s) < ttl_s || pending.contains(k)
    });
    commit_approvals(data, approvals, streaks, now, persist)
}

pub(crate) fn refresh_expired(data: &mut DaemonData, now: Timestamp) -> Result<(), String> {
    refresh_expired_with_persist(data, now, true)
}

pub(crate) fn save_approvals(
    data: &mut DaemonData,
    approvals: Vec<StoredLocalApproval>,
    streaks: BTreeMap<String, StoredApprovalStreak>,
    now: Timestamp,
) -> Result<(), String> {
    commit_approvals(data, approvals, streaks, now, true)
}

pub(crate) fn stage_approvals_in_memory(
    data: &mut DaemonData,
    approvals: Vec<StoredLocalApproval>,
    streaks: BTreeMap<String, StoredApprovalStreak>,
    now: Timestamp,
) {
    let _ = commit_approvals(data, approvals, streaks, now, false);
}

fn commit_approvals(
    data: &mut DaemonData,
    mut approvals: Vec<StoredLocalApproval>,
    streaks: BTreeMap<String, StoredApprovalStreak>,
    now: Timestamp,
    persist: bool,
) -> Result<(), String> {
    for entry in &mut approvals {
        if matches!(entry.approval.request.state, ApprovalState::Pending { .. })
            && entry_frozen(&streaks, entry, now)
        {
            entry.approval.click_approval = LocalClickApproval::SessionFrozen;
        }
    }
    let previous_approvals = std::mem::replace(&mut data.approvals, approvals);
    let previous_streaks = std::mem::replace(&mut data.approval_streaks, streaks);
    if persist && let Err(error) = persist_snapshot(data) {
        data.approvals = previous_approvals;
        data.approval_streaks = previous_streaks;
        return Err(error);
    }
    data.approval_targets.retain(|id, _| {
        data.approvals.iter().any(|entry| {
            entry.approval.request.id == *id
                && matches!(entry.approval.request.state, ApprovalState::Pending { .. })
                && entry.approval.click_approval == LocalClickApproval::RequiresUserPresence
        })
    });
    Ok(())
}
