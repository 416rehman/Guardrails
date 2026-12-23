// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Snapshot HMAC verification, receipt building, and note epoch parsing helpers.

use std::collections::BTreeSet;

use grdr_crypto::{constant_time_eq, domain_hmac_sha256};
use grdr_model::{
    APPROVAL_STREAK_LIMIT, ActionAttempt, ContainmentRecord, ContainmentState, DecisionReceipt,
    FindingLifecycle, FindingSeverity, GrantScope, Incident, Mode, Verdict,
};
use jiff::Timestamp;

use super::engine::Engine;
use super::engine_bundle::verify_grant_signature_for_bundle;
use super::engine_snapshot_ext::{
    append_extended_session_bytes, append_written_files_bytes, validate_extended_session_entry,
    validate_written_files_envelope,
};
use super::engine_types::{EngineOutput, EngineSnapshot, VerifiedBundle, push_len};
use super::{PolicyError, ReceiptDigestInput, compute_receipt_digest};
use crate::analyze::classify_attempt_with_cwd;
use crate::session::SessionRuleState;

pub(crate) fn compute_snapshot_mac(snap: &EngineSnapshot, snapshot_key: &[u8; 32]) -> String {
    let payload = canonical_snapshot_bytes(snap);
    let tag = domain_hmac_sha256(snapshot_key, "grdr.engine.snapshot.v2", &payload);
    grdr_crypto::encode_lower_hex(&tag)
}

pub(crate) fn verify_snapshot_mac(snap: &EngineSnapshot, snapshot_key: &[u8; 32]) -> bool {
    if *snapshot_key == [0u8; 32] {
        return false;
    }
    let expected = compute_snapshot_mac(snap, snapshot_key);
    constant_time_eq(expected.as_bytes(), snap.snapshot_mac.as_bytes())
}

fn canonical_snapshot_bytes(snap: &EngineSnapshot) -> Vec<u8> {
    let mut buf = String::new();
    push_len(&mut buf, &snap.bundle_hash);
    push_len(&mut buf, &snap.effective_hash);
    buf.push_str(&format!("{};", snap.session_state_seq));
    buf.push_str(&format!("C{};", snap.containments.len()));
    for record in &snap.containments {
        push_len(&mut buf, &record.id);
        push_len(&mut buf, record.action.as_str());
        push_len(&mut buf, record.scope.as_str());
        push_len(&mut buf, &record.target_id);
        push_len(&mut buf, &record.reason);
        push_len(&mut buf, &record.actor);
        push_len(&mut buf, record.origin.as_str());
        buf.push_str(&format!(
            "{}:{};",
            record.issued_at.as_nanosecond(),
            record.expires_at.map_or(0, |at| at.as_nanosecond()),
        ));
        push_len(&mut buf, record.state.as_str());
        match &record.state {
            ContainmentState::Pending => {}
            ContainmentState::InForce { enforced_at } => {
                buf.push_str(&format!("{};", enforced_at.as_nanosecond()));
            }
            ContainmentState::Released {
                released_at,
                released_by,
            } => {
                buf.push_str(&format!("{};", released_at.as_nanosecond()));
                push_len(&mut buf, released_by);
            }
            ContainmentState::Expired { expired_at } => {
                buf.push_str(&format!("{};", expired_at.as_nanosecond()));
            }
        }
        buf.push_str(&format!("A{};", record.device_acks.len()));
        for ack in &record.device_acks {
            push_len(&mut buf, &ack.device_id);
            buf.push_str(&format!("{};", ack.enforced_at.as_nanosecond()));
        }
    }
    buf.push_str(&format!("G{};", snap.grants.len()));
    for g in &snap.grants {
        push_len(&mut buf, &g.grant_id);
        push_len(&mut buf, &g.rule_id);
        push_len(&mut buf, &g.session_id);
        push_len(&mut buf, &g.device_id);
        push_len(&mut buf, &g.target_pattern);
        push_len(&mut buf, &g.note);
        push_len(&mut buf, g.key_id.as_deref().unwrap_or(""));
        push_len(&mut buf, g.signature.as_deref().unwrap_or(""));
        buf.push_str(&format!(
            "{:?}:{:?}:{:?}:{}:{:?}:{:?};",
            g.scope,
            g.action_class,
            g.grade,
            g.granted_at.as_nanosecond(),
            g.expires_at.map(|t| t.as_nanosecond()),
            g.remaining_uses,
        ));
    }
    buf.push_str(&format!("GE{};", snap.grant_label_epochs.len()));
    for (gid, ep) in &snap.grant_label_epochs {
        push_len(&mut buf, gid);
        buf.push_str(&format!("{ep};"));
    }
    buf.push_str(&format!("SE{};", snap.session_label_epochs.len()));
    for (sid, ep) in &snap.session_label_epochs {
        push_len(&mut buf, sid);
        buf.push_str(&format!("{ep};"));
    }
    buf.push_str(&format!("LT{};", snap.session_last_taint_at.len()));
    for (sid, ts) in &snap.session_last_taint_at {
        push_len(&mut buf, sid);
        buf.push_str(&format!("{};", ts.as_nanosecond()));
    }
    buf.push_str(&format!("SO{};", snap.spent_once_grants.len()));
    for (gid, ts) in &snap.spent_once_grants {
        push_len(&mut buf, gid);
        buf.push_str(&format!("{};", ts.as_nanosecond()));
    }
    buf.push_str(&format!("AS{};", snap.approval_streaks.len()));
    for (sid, st) in &snap.approval_streaks {
        push_len(&mut buf, sid);
        buf.push_str(&format!("{st};"));
    }
    buf.push_str(&format!("FR{};", snap.frozen_sessions.len()));
    for sid in &snap.frozen_sessions {
        push_len(&mut buf, sid);
    }
    buf.push_str(&format!("SS{};", snap.sessions.len()));
    for s in &snap.sessions {
        push_len(&mut buf, &s.session_id);
        buf.push_str(&format!(
            "{}:{}:{}:{}:{}:{}:{};",
            s.labels.len(),
            s.inherited_labels.len(),
            s.inherited_extra_labels.len(),
            s.denial_count,
            s.step_up_count,
            s.event_seq,
            s.approval_streak,
        ));
        for lbl in &s.labels {
            push_len(&mut buf, lbl.as_str());
        }
        for lbl in &s.inherited_labels {
            push_len(&mut buf, lbl.as_str());
        }
        for name in &s.inherited_extra_labels {
            push_len(&mut buf, name);
        }
        push_len(&mut buf, s.parent_session_id.as_deref().unwrap_or(""));
        push_len(&mut buf, s.root_session_id.as_deref().unwrap_or(""));
        append_extended_session_bytes(&mut buf, s);
    }
    append_written_files_bytes(&mut buf, &snap.shared_written_files);
    buf.into_bytes()
}

#[allow(
    clippy::too_many_arguments,
    reason = "receipt builder maps decision metadata fields into signed DecisionReceipt"
)]
pub(crate) fn build_receipt(
    attempt: &ActionAttempt,
    verdict: Verdict,
    would_be: Option<Verdict>,
    rule_id: Option<String>,
    pack_id: Option<String>,
    mode_applied: Option<Mode>,
    grant_id: Option<String>,
    claimed_session_id: Option<String>,
    root_session_id: Option<String>,
    reason: String,
    next_step: String,
    now: Timestamp,
) -> DecisionReceipt {
    let digest = compute_receipt_digest(&ReceiptDigestInput {
        attempt_id: &attempt.id,
        session_id: &attempt.session_id,
        agent_name: &attempt.agent_name,
        action_class: attempt.action_class,
        target: &attempt.target,
        verdict,
        rule_id: rule_id.as_deref(),
        decided_at: now,
    });
    let short_id: String = digest.chars().take(32).collect();
    DecisionReceipt {
        receipt_id: format!("rcp_{short_id}"),
        attempt_id: attempt.id.clone(),
        session_id: attempt.session_id.clone(),
        device_id: attempt.device_id.clone(),
        agent_name: attempt.agent_name.clone(),
        action_class: attempt.action_class,
        control_point: attempt.control_point,
        target: attempt.target.clone(),
        verdict,
        would_be,
        rule_id,
        pack_id,
        mode_applied,
        grant_id,
        reason,
        next_step,
        receipt_digest: digest,
        decided_at: now,
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id,
        root_session_id,
    }
}

pub(crate) fn parse_note_epoch(note: &str) -> Result<Option<u64>, PolicyError> {
    let Some(idx) = note.find("[epoch:") else {
        return Ok(None);
    };
    let tail = note.get(idx.saturating_add(7)..).unwrap_or("");
    let Some(end) = tail.find(']') else {
        return Err(PolicyError::ValidationFailed {
            rule_id: "grant".into(),
            detail: "malformed [epoch:N] marker in grant note".into(),
        });
    };
    let raw_num = tail.get(..end).unwrap_or("").trim();
    if raw_num.is_empty() || !raw_num.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PolicyError::ValidationFailed {
            rule_id: "grant".into(),
            detail: format!("invalid [epoch:{raw_num}] marker in grant note"),
        });
    }
    raw_num
        .parse::<u64>()
        .map(Some)
        .map_err(|e| PolicyError::ValidationFailed {
            rule_id: "grant".into(),
            detail: format!("invalid [epoch:{raw_num}] marker: {e}"),
        })
}

pub(crate) fn validate_containments(
    records: &[ContainmentRecord],
    max_records: usize,
    max_acks: usize,
    max_id_bytes: usize,
) -> Result<(), PolicyError> {
    if records.len() > max_records {
        return Err(PolicyError::SnapshotCorrupt {
            detail: format!(
                "containment count {} exceeds limit {max_records}",
                records.len()
            ),
        });
    }
    let mut seen_ids = BTreeSet::new();
    for record in records {
        if !seen_ids.insert(record.id.as_str()) {
            return Err(PolicyError::SnapshotCorrupt {
                detail: format!("duplicate containment id `{}` in snapshot", record.id),
            });
        }
        record
            .validate_invariants(max_acks, max_id_bytes)
            .map_err(|detail| PolicyError::SnapshotCorrupt { detail })?;
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "validates snapshot envelope against caller-provided bounds from contracts/limits.toml"
)]
pub(crate) fn validate_snapshot_envelope(
    bundle: &VerifiedBundle,
    snapshot: &EngineSnapshot,
    snapshot_key: &[u8; 32],
    max_grants: usize,
    max_sessions: usize,
    max_tombstones: usize,
    containment_limits: (usize, usize, usize),
) -> Result<(), PolicyError> {
    if *snapshot_key == [0u8; 32] {
        return Err(PolicyError::SnapshotCorrupt {
            detail: "snapshot_key must not be all zeros".into(),
        });
    }
    if bundle.bundle_hash != snapshot.bundle_hash {
        return Err(PolicyError::SnapshotCorrupt {
            detail: format!(
                "bundle hash mismatch: expected {}, got {}",
                bundle.bundle_hash, snapshot.bundle_hash
            ),
        });
    }
    if !verify_snapshot_mac(snapshot, snapshot_key) {
        return Err(PolicyError::SnapshotCorrupt {
            detail: "snapshot authentication tag mismatch".into(),
        });
    }
    if snapshot.grants.len() > max_grants
        || snapshot.sessions.len() > max_sessions
        || snapshot.spent_once_grants.len() > max_tombstones
        || snapshot.grant_label_epochs.len() > max_grants.saturating_mul(2)
        || snapshot.session_label_epochs.len() > max_sessions
        || snapshot.session_last_taint_at.len() > max_sessions
        || snapshot.approval_streaks.len() > max_sessions
        || snapshot.frozen_sessions.len() > max_sessions
    {
        return Err(PolicyError::SnapshotCorrupt {
            detail: "snapshot collection exceeds bounded limits".into(),
        });
    }
    validate_containments(
        &snapshot.containments,
        containment_limits.0,
        containment_limits.1,
        containment_limits.2,
    )?;
    let mut seen_grants = BTreeSet::new();
    for grant in &snapshot.grants {
        if !seen_grants.insert(grant.grant_id.as_str()) {
            return Err(PolicyError::SnapshotCorrupt {
                detail: format!("duplicate grant_id `{}` in snapshot", grant.grant_id),
            });
        }
        verify_grant_signature_for_bundle(grant, &bundle.trusted_keys)?;
        parse_note_epoch(&grant.note).map_err(|e| PolicyError::SnapshotCorrupt {
            detail: e.to_string(),
        })?;
        if (grant.scope == GrantScope::Once && grant.remaining_uses.is_none())
            || (grant.scope == GrantScope::OneHour && grant.expires_at.is_none())
        {
            return Err(PolicyError::SnapshotCorrupt {
                detail: format!(
                    "grant `{}` missing required expiry or remaining_uses",
                    grant.grant_id
                ),
            });
        }
    }
    let mut seen_sessions = BTreeSet::new();
    for entry in &snapshot.sessions {
        if !seen_sessions.insert(entry.session_id.as_str()) {
            return Err(PolicyError::SnapshotCorrupt {
                detail: format!("duplicate session_id `{}` in snapshot", entry.session_id),
            });
        }
        validate_extended_session_entry(entry)?;
    }
    validate_written_files_envelope(&snapshot.shared_written_files)?;
    Ok(())
}

pub(crate) fn build_streak_incident(
    session_id: String,
    next_streak: u32,
    seq: u64,
    labels: Vec<grdr_model::SessionLabel>,
    at: Timestamp,
) -> Incident {
    Incident {
        id: format!("inc_streak_{seq}"),
        session_id: session_id.clone(),
        device_id: "local".into(),
        device_name: "local".into(),
        agent_name: String::new(),
        title: "Repeated unapproved step-up attempts frozen".into(),
        summary: format!(
            "Session {session_id} hit {next_streak} consecutive denied/unanswered prompts."
        ),
        severity: FindingSeverity::High,
        lifecycle: FindingLifecycle::Contained,
        finding_ids: Vec::new(),
        finding_count: 0,
        labels,
        first_seen: at,
        last_seen: at,
    }
}

impl Engine {
    pub(crate) fn step_approval_outcome(
        &mut self,
        session_id: String,
        approved: bool,
        at: Timestamp,
    ) -> Result<EngineOutput, PolicyError> {
        if approved {
            self.approval_streaks.remove(&session_id);
            self.session_state_seq = self.session_state_seq.saturating_add(1);
            return Ok(EngineOutput::StateAdvanced {
                session_state_seq: self.session_state_seq,
            });
        }
        let next_streak = self
            .approval_streaks
            .get(&session_id)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        if !self.approval_streaks.contains_key(&session_id)
            && self.approval_streaks.len() >= self.max_tracked_sessions
            && let Some(evict) = self
                .approval_streaks
                .keys()
                .find(|sid| !self.frozen_sessions.contains(*sid))
                .cloned()
                .or_else(|| self.approval_streaks.keys().next().cloned())
        {
            self.approval_streaks.remove(&evict);
        }
        self.approval_streaks
            .insert(session_id.clone(), next_streak);
        self.session_state_seq = self.session_state_seq.saturating_add(1);
        if next_streak >= APPROVAL_STREAK_LIMIT {
            if !self.frozen_sessions.contains(&session_id)
                && self.frozen_sessions.len() >= self.max_tracked_sessions
            {
                return Err(PolicyError::ValidationFailed {
                    rule_id: "grdr.approval-streak".into(),
                    detail: "frozen session capacity exceeded".into(),
                });
            }
            self.frozen_sessions.insert(session_id.clone());
            self.verdict_cache.clear();
            let labels = self
                .sessions
                .get(&session_id)
                .map(|s| s.labels_vec())
                .unwrap_or_default();
            let incident = build_streak_incident(
                session_id.clone(),
                next_streak,
                self.session_state_seq,
                labels,
                at,
            );
            return Ok(EngineOutput::ApprovalStreakFrozen {
                session_id,
                incident,
                session_state_seq: self.session_state_seq,
            });
        }
        Ok(EngineOutput::StateAdvanced {
            session_state_seq: self.session_state_seq,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "records outcome alongside optional lineage parent/root and content digest"
    )]
    pub(crate) fn record_session_outcome(
        &mut self,
        state_key: &str,
        parent_session_id: Option<&str>,
        root_session_id: Option<&str>,
        attempt: &ActionAttempt,
        cwd: Option<&str>,
        content_sha256: Option<&str>,
        verdict: Verdict,
        label_epoch: u64,
        now: Timestamp,
    ) {
        let analysis = classify_attempt_with_cwd(attempt, cwd);
        if !self.allocate_session_slot(state_key, now) {
            self.session_state_seq = self.session_state_seq.saturating_add(1);
            return;
        }
        let written_opt = {
            let tuned_rules = self.session_rules.clone();
            let session_entry = self
                .sessions
                .entry(state_key.to_owned())
                .or_insert_with(|| SessionRuleState::with_rules(state_key, tuned_rules));
            if session_entry.parent_session_id.is_none()
                && let Some(parent) = parent_session_id
                && !parent.is_empty()
                && parent != state_key
            {
                session_entry.parent_session_id = Some(parent.to_owned());
            }
            if session_entry.root_session_id.is_none()
                && let Some(root) = root_session_id
                && !root.is_empty()
            {
                session_entry.root_session_id = Some(root.to_owned());
            }
            let labels_before = session_entry.effective_labels();
            let extra_before = session_entry.effective_extra_labels();
            let taint_epoch_before = session_entry.taint.taint_epoch;
            let breaker_before = session_entry.breaker_state;
            let written_opt = session_entry.record_outcome_with_org_policy(
                attempt,
                &analysis,
                verdict,
                Some(&self.shared_written_files),
                content_sha256,
                false,
                Some(&self.org_content_policy),
            );
            let enforcing_changed = session_entry.effective_labels() != labels_before
                || session_entry.effective_extra_labels() != extra_before
                || session_entry.taint.taint_epoch != taint_epoch_before
                || session_entry.breaker_state != breaker_before;
            (enforcing_changed, written_opt)
        };
        let mut shared_changed = false;
        if let Some((path, digest, props)) = written_opt.1 {
            shared_changed = self
                .shared_written_files
                .record(&path, digest.as_deref(), &props);
        }
        if written_opt.0 {
            self.session_label_epochs
                .insert(state_key.to_owned(), label_epoch.saturating_add(1));
            self.session_last_taint_at
                .entry(state_key.to_owned())
                .and_modify(|prev| *prev = (*prev).max(now))
                .or_insert(now);
            self.verdict_cache.clear();
        } else if shared_changed {
            self.verdict_cache.clear();
        }
        self.session_state_seq = self.session_state_seq.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{VerifiedBundle, essentials_pack};
    use grdr_model::{
        ApprovalGrade, ContainmentAction, ContainmentDeviceAck, ContainmentOrigin, IdentityMode,
        InstallProfile, KillScope,
    };

    fn test_bundle() -> VerifiedBundle {
        let packs = vec![essentials_pack()];
        let hash = VerifiedBundle::compute_bundle_hash(
            &packs,
            &[],
            IdentityMode::Pseudonymous,
            InstallProfile::Protected,
            false,
            ApprovalGrade::G3,
        );
        VerifiedBundle::new_verified(
            "snap-test".into(),
            hash,
            "1.0.0".into(),
            packs,
            Vec::new(),
            IdentityMode::Pseudonymous,
            InstallProfile::Protected,
            false,
            ApprovalGrade::G3,
            Vec::new(),
        )
        .expect("bundle")
    }

    fn base_record() -> ContainmentRecord {
        let now = Timestamp::from_second(1_700_000_000).expect("ts");
        let exp = Timestamp::from_second(1_700_003_600).expect("ts");
        let mut rec = ContainmentRecord::freeze(
            "cnt-1".into(),
            ContainmentOrigin::Server,
            (KillScope::Device, "dev-1".into()),
            "drill".into(),
            now,
            exp,
        );
        rec.actor = "responder".into();
        rec.state = ContainmentState::InForce { enforced_at: now };
        rec.device_acks.push(ContainmentDeviceAck {
            device_id: "dev-1".into(),
            enforced_at: now,
        });
        rec
    }

    #[test]
    fn snapshot_mac_rejects_tampered_state_origin_actor_and_acks() {
        let now = Timestamp::from_second(1_700_000_000).expect("ts");
        let key = [7u8; 32];
        let bundle = test_bundle();
        let mut engine = Engine::load(bundle.clone(), key, now).expect("engine");
        let mut entropy = crate::policy::DeterministicEntropy::from_seed_bytes(b"seed");
        engine
            .step(
                crate::policy::EngineInput::UpdateContainments {
                    containments: vec![base_record()],
                },
                &mut entropy,
                now,
            )
            .expect("set containments");
        let snap = engine.snapshot();
        assert!(verify_snapshot_mac(&snap, &key));

        let mut flipped_state = snap.clone();
        flipped_state.containments[0].state = ContainmentState::Released {
            released_at: now,
            released_by: "attacker".into(),
        };
        assert!(!verify_snapshot_mac(&flipped_state, &key));

        let mut flipped_origin = snap.clone();
        flipped_origin.containments[0].origin = ContainmentOrigin::Local;
        assert!(!verify_snapshot_mac(&flipped_origin, &key));

        let mut flipped_actor = snap.clone();
        flipped_actor.containments[0].actor = "attacker".into();
        assert!(!verify_snapshot_mac(&flipped_actor, &key));

        let mut flipped_ack = snap;
        flipped_ack.containments[0].device_acks[0].device_id = "dev-2".into();
        assert!(!verify_snapshot_mac(&flipped_ack, &key));
    }

    #[test]
    fn validate_snapshot_envelope_rejects_duplicate_and_inconsistent_containments() {
        let now = Timestamp::from_second(1_700_000_000).expect("ts");
        let key = [7u8; 32];
        let bundle = test_bundle();
        let engine = Engine::load(bundle.clone(), key, now).expect("engine");

        let mut dup = engine.snapshot();
        dup.containments = vec![base_record(), base_record()];
        dup.snapshot_mac = compute_snapshot_mac(&dup, &key);
        assert!(
            validate_snapshot_envelope(&bundle, &dup, &key, 16, 16, 16, (16, 16, 128)).is_err()
        );

        let mut bad_freeze = engine.snapshot();
        let mut rec = base_record();
        rec.action = ContainmentAction::Freeze;
        rec.expires_at = None;
        bad_freeze.containments = vec![rec];
        bad_freeze.snapshot_mac = compute_snapshot_mac(&bad_freeze, &key);
        assert!(
            validate_snapshot_envelope(&bundle, &bad_freeze, &key, 16, 16, 16, (16, 16, 128))
                .is_err()
        );
    }
}
