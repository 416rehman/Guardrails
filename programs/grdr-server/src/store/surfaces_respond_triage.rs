// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Weighted triage queue with 0.2% HMAC sampling and analyst canaries,
//! and second-person time-bounded finding suppressions (`docs/design/18`).

use serde::{Deserialize, Serialize};

use grdr_model::FindingLifecycle;
use grdr_review::queue::{ReviewCandidate, should_sample_lineage};
use grdr_review::verifier::{
    ExtendedReviewSettings, ExtendedReviewSignals, compute_extended_queue_score,
};

const WORTH_A_LOOK_THRESHOLD: u16 = 120;
const WORTH_A_LOOK_TARGET_BP: usize = 200;
const MAX_TRIAGE_QUEUE: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageBucket {
    WorthALook,
    Sample,
    Quiet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionStatus {
    PendingSecondPerson,
    Active,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageSessionEntry {
    pub session_id: String,
    pub org_id: String,
    pub score: u16,
    pub bucket: TriageBucket,
    pub has_deterministic_threat_or_tamper: bool,
    pub is_canary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingSuppression {
    pub suppression_id: String,
    #[serde(default)]
    pub org_id: String,
    pub finding_id: String,
    pub author_id: String,
    pub approver_id: Option<String>,
    pub prior_lifecycle: FindingLifecycle,
    pub expires_at_sec: i64,
    pub status: SuppressionStatus,
}

pub(crate) fn classify_and_enqueue_session(
    queue: &mut Vec<TriageSessionEntry>,
    org_id: &str,
    candidate: &ReviewCandidate,
    ext: &ExtendedReviewSignals,
    sample_key: &[u8; 32],
    is_canary: bool,
    has_deterministic_threat_or_tamper: bool,
) -> TriageSessionEntry {
    let settings = ExtendedReviewSettings::default();
    let score = compute_extended_queue_score(candidate, ext, &settings);

    let bucket =
        if is_canary || has_deterministic_threat_or_tamper || score >= WORTH_A_LOOK_THRESHOLD {
            TriageBucket::WorthALook
        } else if should_sample_lineage(sample_key, &candidate.root_session_id, 20) {
            TriageBucket::Sample
        } else {
            TriageBucket::Quiet
        };
    let entry = TriageSessionEntry {
        session_id: candidate.session_id.clone(),
        org_id: org_id.to_owned(),
        score,
        bucket,
        has_deterministic_threat_or_tamper,
        is_canary,
    };
    if queue.len() >= MAX_TRIAGE_QUEUE {
        let evict_idx = queue
            .iter()
            .position(|e| e.bucket == TriageBucket::Quiet)
            .unwrap_or(0);
        queue.remove(evict_idx);
    }
    queue.push(entry.clone());
    entry
}

#[must_use]
pub(crate) fn worth_a_look_within_cap(queue: &[TriageSessionEntry]) -> bool {
    if queue.is_empty() {
        return true;
    }
    let worth = queue
        .iter()
        .filter(|e| matches!(e.bucket, TriageBucket::WorthALook | TriageBucket::Sample))
        .count();
    let share_bp = worth
        .saturating_mul(10_000)
        .checked_div(queue.len())
        .unwrap_or(0);
    share_bp <= WORTH_A_LOOK_TARGET_BP
}
