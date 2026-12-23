// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_export::redaction::{RedactionPolicy, export_field_max_chars, strip_control_and_bidi};
use grdr_export::{ExportedAction, ExportedAudit};
use grdr_integrations::outbox::ExportStream;
use grdr_model::error::CODE_STORE_CORRUPT;
use grdr_model::{
    ActionAttempt, ApprovalRequest, ApprovalState, CodedError, DecisionReceipt, Finding,
    FindingLifecycle, FindingSeverity, Verdict,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::store::StoreData;
use crate::store::device_audit::audit_belongs_to_org;
use crate::store::export_download::{
    attempt_key, export_redaction, exported_actions, exported_audit, receipt_key,
    scope_user_directory,
};
use crate::store::outbox::feed_log::{FeedLogRow, NewFeedRow};
use crate::store::{org_owns_device, org_owns_record};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "record", rename_all = "snake_case")]
pub(crate) enum FeedRecord {
    Finding(Finding),
    Approval {
        request: ApprovalRequest,
        /// The person the requesting device belongs to; nothing is known when no user is bound.
        owner: Option<String>,
    },
    Decision {
        receipt: DecisionReceipt,
        /// The attempt the decision was made on, when the store still holds it, with its person
        /// shown as the organisation's identity mode allows.
        action: Option<Box<ExportedAction>>,
    },
    Audit(Box<ExportedAudit>),
}

/// A record as the feed log keeps it: the text it will leave with is redacted under the capture
/// level the organisation had when the record was written.
#[derive(Serialize)]
struct StoredRecordRef<'a> {
    redaction: RedactionPolicy,
    record: &'a FeedRecord,
}

#[derive(Deserialize)]
struct StoredRecord {
    redaction: RedactionPolicy,
    record: FeedRecord,
}

/// One record at one revision, as seen in the server's store.
#[derive(Debug, Clone)]
pub(crate) struct FeedEvent {
    pub(crate) stream: ExportStream,
    pub(crate) record_id: String,
    pub(crate) revision: u64,
    pub(crate) occurred_at: Timestamp,
    pub(crate) redaction: RedactionPolicy,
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
        redaction: RedactionPolicy,
        record: FeedRecord,
    ) -> Self {
        Self {
            stream,
            record_id: strip_control_and_bidi(raw_id, export_field_max_chars()),
            revision,
            occurred_at,
            redaction,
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
        let record_json = serde_json::to_string(&StoredRecordRef {
            redaction: self.redaction,
            record: &self.record,
        })
        .map_err(corrupt)?;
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
        let stored: StoredRecord = serde_json::from_str(&row.record_json).map_err(corrupt)?;
        Ok(Self {
            stream,
            record_id: row.record_id.clone(),
            revision: row.revision,
            occurred_at: Timestamp::from_millisecond(row.occurred_at_ms).map_err(corrupt)?,
            redaction: stored.redaction,
            record: stored.record,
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

/// The records belonging to `org_id` now in the store that `known` has not seen, and the keys of
/// everything in the store for `org_id`. Records are copied only when they are new, so a write
/// that changes nothing the feed carries costs one pass over the keys. Decisions are the
/// non-default verdicts and the observed actions a policy would have stopped.
pub(crate) fn changes_since(
    data: &StoreData,
    org_id: &str,
    local: bool,
    known: &BTreeSet<String>,
) -> Result<(Vec<FeedEvent>, BTreeSet<String>), CodedError> {
    let redaction = export_redaction(data, org_id);
    let scoped_dir = StoreData {
        privacy: data.org_privacy(org_id).clone(),
        held_ceiling: data.held_ceiling,
        user_directory: scope_user_directory(data, org_id, local),
        identity_vault_root: data.identity_vault_root.clone(),
        org_vault_keys: data
            .org_vault_keys
            .get(org_id)
            .map(|k| BTreeMap::from([(org_id.to_owned(), *k)]))
            .unwrap_or_default(),
        org_vault_epochs: data
            .org_vault_epochs
            .get(org_id)
            .map(|e| BTreeMap::from([(org_id.to_owned(), *e)]))
            .unwrap_or_default(),
        ..StoreData::default()
    };
    let owns = |session: &str, device: &str| org_owns_record(data, org_id, session, device, local);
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
    for f in data
        .findings
        .iter()
        .filter(|f| owns(&f.session_id, &f.device_id))
    {
        let revision = finding_revision(f.lifecycle);
        let (is_new, key) = unseen(ExportStream::Finding, &f.id, revision);
        let event = is_new.then(|| {
            FeedEvent::new(
                ExportStream::Finding,
                &f.id,
                revision,
                f.detected_at,
                redaction,
                FeedRecord::Finding(f.clone()),
            )
        });
        visit(event, key);
    }
    for a in data
        .approvals
        .iter()
        .filter(|a| owns(&a.session_id, &a.device_id))
    {
        let revision = approval_revision(&a.state);
        let (is_new, key) = unseen(ExportStream::Approval, &a.id, revision);
        let event = is_new.then(|| {
            FeedEvent::new(
                ExportStream::Approval,
                &a.id,
                revision,
                a.requested_at,
                redaction,
                FeedRecord::Approval {
                    request: a.clone(),
                    owner: owner_of(data, org_id, local, &a.device_id),
                },
            )
        });
        visit(event, key);
    }
    let decisions: Vec<&DecisionReceipt> = data
        .receipts
        .iter()
        .filter(|r| owns(&r.session_id, &r.device_id))
        .filter(|r| r.verdict != Verdict::Allow || r.would_be.is_some())
        .collect();
    let unseen_decisions: Vec<&DecisionReceipt> = decisions
        .iter()
        .copied()
        .filter(|r| unseen(ExportStream::Decision, &r.receipt_id, 1).0)
        .collect();
    let mut actions = actions_by_receipt(data, &scoped_dir, org_id, local, &unseen_decisions)?;
    for r in decisions {
        let (is_new, key) = unseen(ExportStream::Decision, &r.receipt_id, 1);
        let event = is_new.then(|| {
            FeedEvent::new(
                ExportStream::Decision,
                &r.receipt_id,
                1,
                r.decided_at,
                redaction,
                FeedRecord::Decision {
                    receipt: r.clone(),
                    action: actions.remove(&r.receipt_id).map(Box::new),
                },
            )
        });
        visit(event, key);
    }
    for e in data
        .audit
        .iter()
        .filter(|e| audit_belongs_to_org(e, org_id))
    {
        let (is_new, key) = unseen(ExportStream::Audit, &e.id, 1);
        let event = if is_new {
            Some(FeedEvent::new(
                ExportStream::Audit,
                &e.id,
                1,
                e.timestamp,
                redaction,
                FeedRecord::Audit(Box::new(exported_audit(&scoped_dir, org_id, e)?)),
            ))
        } else {
            None
        };
        visit(event, key);
    }
    Ok((fresh, keys))
}

/// The attempt each decision was made on, keyed by receipt id, scoped to `org_id`.
fn actions_by_receipt(
    data: &StoreData,
    scoped_dir: &StoreData,
    org_id: &str,
    local: bool,
    receipts: &[&DecisionReceipt],
) -> Result<BTreeMap<String, ExportedAction>, CodedError> {
    if receipts.is_empty() {
        return Ok(BTreeMap::new());
    }
    let attempts: BTreeMap<_, &ActionAttempt> = data
        .attempts
        .iter()
        .filter(|attempt| {
            org_owns_record(data, org_id, &attempt.session_id, &attempt.device_id, local)
        })
        .map(|attempt| (attempt_key(attempt), attempt))
        .collect();
    let matched: Vec<(&DecisionReceipt, &ActionAttempt)> = receipts
        .iter()
        .filter_map(|r| attempts.get(&receipt_key(r)).map(|a| (*r, *a)))
        .collect();
    let attempt_refs: Vec<&ActionAttempt> = matched.iter().map(|(_, a)| *a).collect();
    Ok(exported_actions(scoped_dir, org_id, &attempt_refs)?
        .into_iter()
        .zip(matched)
        .map(|(action, (receipt, _))| (receipt.receipt_id.clone(), action))
        .collect())
}

/// The user a device belonging to `org_id` was admitted for, who is the author of what its agents
/// ask for. It comes from the enrolment binding, never from what the device reports about itself.
fn owner_of(data: &StoreData, org_id: &str, local: bool, device_id: &str) -> Option<String> {
    if !org_owns_device(data, org_id, device_id, local) {
        return None;
    }
    data.device_owners.get(device_id).map(|o| o.user_id.clone())
}

fn strip_id(raw: &str) -> String {
    strip_control_and_bidi(raw, export_field_max_chars())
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
