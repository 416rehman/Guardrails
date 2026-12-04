// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_export::redaction::{default_secret_markers, strip_control_and_bidi};
use grdr_integrations::outbox::ExportStream;
use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_model::{
    ApprovalRequest, ApprovalState, AuditEntry, CodedError, DecisionReceipt, Finding,
    FindingLifecycle, FindingSeverity, Verdict,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::store::StoreData;
use crate::store::outbox::feed_log::{FeedLogRow, NewFeedRow};

/// The streams the server produces from its own records.
pub(crate) const FEED_STREAMS: [ExportStream; 4] = [
    ExportStream::Finding,
    ExportStream::Decision,
    ExportStream::Approval,
    ExportStream::Audit,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "record", rename_all = "snake_case")]
pub(crate) enum FeedRecord {
    Finding(Finding),
    Approval {
        request: ApprovalRequest,
        /// The person the requesting device belongs to; nothing is known when no user is bound.
        owner: Option<String>,
    },
    Decision(DecisionReceipt),
    Audit(AuditEntry),
}

/// One record at one revision, as seen in the server's store.
#[derive(Debug, Clone)]
pub(crate) struct FeedEvent {
    pub(crate) stream: ExportStream,
    pub(crate) record_id: String,
    pub(crate) revision: u64,
    pub(crate) occurred_at: Timestamp,
    pub(crate) record: FeedRecord,
}

impl FeedEvent {
    /// Ids come from devices and vendors, so control characters are dropped and the length is
    /// bounded before an id reaches an envelope, a dedup key or a syslog line.
    fn new(
        stream: ExportStream,
        raw_id: &str,
        revision: u64,
        occurred_at: Timestamp,
        record: FeedRecord,
    ) -> Self {
        Self {
            stream,
            record_id: strip_control_and_bidi(raw_id, default_secret_markers().max_redacted_chars),
            revision,
            occurred_at,
            record,
        }
    }

    /// Stable across retries and replays: the export envelope's dedup key.
    pub(crate) fn dedup_key(&self) -> String {
        dedup_key(self.stream, &self.record_id, self.revision)
    }

    pub(crate) fn severity(&self) -> Option<FindingSeverity> {
        match &self.record {
            FeedRecord::Finding(finding) => Some(finding.severity),
            _ => None,
        }
    }

    pub(crate) fn to_row(&self) -> Result<NewFeedRow, CodedError> {
        let record_json = serde_json::to_string(&self.record).map_err(corrupt)?;
        Ok(NewFeedRow {
            stream: self.stream.as_str().to_owned(),
            record_id: self.record_id.clone(),
            revision: self.revision,
            occurred_at_ms: self.occurred_at.as_millisecond(),
            record_json,
        })
    }

    pub(crate) fn from_row(row: &FeedLogRow) -> Result<Self, CodedError> {
        let stream: ExportStream =
            serde_json::from_value(serde_json::Value::String(row.stream.clone()))
                .map_err(corrupt)?;
        Ok(Self {
            stream,
            record_id: row.record_id.clone(),
            revision: row.revision,
            occurred_at: Timestamp::from_millisecond(row.occurred_at_ms).map_err(corrupt)?,
            record: serde_json::from_str(&row.record_json).map_err(corrupt)?,
        })
    }
}

fn dedup_key(stream: ExportStream, record_id: &str, revision: u64) -> String {
    format!("{}:{record_id}:{revision}", stream.as_str())
}

fn corrupt(err: impl std::fmt::Display) -> CodedError {
    CodedError::new(
        CODE_STORE_CORRUPT,
        format!("An event feed row could not be read: {err}"),
        "Restart grdr-server.",
    )
}

/// The records now in the store that `known` has not seen, and the keys of everything in the
/// store. Records are copied only when they are new, so a write that changes nothing the feed
/// carries costs one pass over the keys. Decisions are the non-default verdicts and the
/// observed actions a policy would have stopped.
pub(crate) fn changes_since(
    data: &StoreData,
    known: &BTreeSet<String>,
) -> (Vec<FeedEvent>, BTreeSet<String>) {
    let mut fresh = Vec::new();
    let mut keys = BTreeSet::new();
    let mut visit = |event: Option<FeedEvent>, key: String| {
        keys.insert(key);
        if let Some(event) = event {
            fresh.push(event);
        }
    };
    let unseen = |stream: ExportStream, id: &str, revision: u64| {
        let key = dedup_key(stream, &strip_id(id), revision);
        (!known.contains(&key), key)
    };
    for f in &data.findings {
        let revision = finding_revision(f.lifecycle);
        let (is_new, key) = unseen(ExportStream::Finding, &f.id, revision);
        let event = is_new.then(|| {
            FeedEvent::new(
                ExportStream::Finding,
                &f.id,
                revision,
                f.detected_at,
                FeedRecord::Finding(f.clone()),
            )
        });
        visit(event, key);
    }
    for a in &data.approvals {
        let revision = approval_revision(&a.state);
        let (is_new, key) = unseen(ExportStream::Approval, &a.id, revision);
        let event = is_new.then(|| {
            FeedEvent::new(
                ExportStream::Approval,
                &a.id,
                revision,
                a.requested_at,
                FeedRecord::Approval {
                    request: a.clone(),
                    owner: owner_of(data, &a.device_id),
                },
            )
        });
        visit(event, key);
    }
    for r in data
        .receipts
        .iter()
        .filter(|r| r.verdict != Verdict::Allow || r.would_be.is_some())
    {
        let (is_new, key) = unseen(ExportStream::Decision, &r.receipt_id, 1);
        let event = is_new.then(|| {
            FeedEvent::new(
                ExportStream::Decision,
                &r.receipt_id,
                1,
                r.decided_at,
                FeedRecord::Decision(r.clone()),
            )
        });
        visit(event, key);
    }
    for e in &data.audit {
        let (is_new, key) = unseen(ExportStream::Audit, &e.id, 1);
        let event = is_new.then(|| {
            FeedEvent::new(
                ExportStream::Audit,
                &e.id,
                1,
                e.timestamp,
                FeedRecord::Audit(e.clone()),
            )
        });
        visit(event, key);
    }
    (fresh, keys)
}

/// The user a device was admitted for, who is the author of what its agents ask for. It comes
/// from the enrolment binding, never from what the device reports about itself.
fn owner_of(data: &StoreData, device_id: &str) -> Option<String> {
    data.device_owners.get(device_id).map(|o| o.user_id.clone())
}

fn strip_id(raw: &str) -> String {
    strip_control_and_bidi(raw, default_secret_markers().max_redacted_chars)
}

/// A finding's revision rises with each lifecycle step, so a consumer keeps the highest.
pub(crate) const fn finding_revision(lifecycle: FindingLifecycle) -> u64 {
    match lifecycle {
        FindingLifecycle::Open => 1,
        FindingLifecycle::Acknowledged => 2,
        FindingLifecycle::Contained => 3,
        FindingLifecycle::Resolved => 4,
    }
}

pub(crate) const fn approval_revision(state: &ApprovalState) -> u64 {
    match state {
        ApprovalState::Pending { .. } => 1,
        ApprovalState::Approved { .. } => 2,
        ApprovalState::Denied { .. } => 3,
        ApprovalState::Expired { .. } => 4,
    }
}
