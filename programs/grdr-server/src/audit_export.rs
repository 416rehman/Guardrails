// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The audit export as a cursor-paged stream of JSON lines: decision receipts, Incidents and
//! audit entries of one organisation, oldest first, within an optional period.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{AuditEntry, CodedError, DecisionReceipt, Incident};
use jiff::Timestamp;
use serde::Serialize;

use crate::exports::{attempt_key, receipt_attempt_key};
use crate::store::StoreData;

const CURSOR_SEPARATOR: char = ':';
const MAX_CURSOR_TOKEN_BYTES: usize = 512;
const MAX_CURSOR_ID_BYTES: usize = 256;

#[derive(Debug, Serialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
enum AuditJsonlRecord<'a> {
    DecisionReceipt {
        receipt: &'a DecisionReceipt,
        attempt_summary: Option<&'a str>,
    },
    Incident {
        incident: &'a Incident,
    },
    AuditEntry {
        entry: &'a AuditEntry,
    },
}

/// Where a page of the export stopped: the last record written, by time then id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExportCursor {
    at: Timestamp,
    id: String,
}

impl ExportCursor {
    pub(crate) fn decode(token: &str) -> Result<Self, CodedError> {
        let invalid = || {
            CodedError::new(
                CODE_INVALID_INPUT,
                "The export page token is not valid.",
                "Start the export again without a page token.",
            )
        };
        if token.len() > MAX_CURSOR_TOKEN_BYTES {
            return Err(invalid());
        }
        let raw = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
        let text = String::from_utf8(raw).map_err(|_| invalid())?;
        let (nanos, id) = text.split_once(CURSOR_SEPARATOR).ok_or_else(invalid)?;
        if id.is_empty()
            || id.len() > MAX_CURSOR_ID_BYTES
            || id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(invalid());
        }
        let nanos = nanos.parse::<i128>().map_err(|_| invalid())?;
        let at = Timestamp::from_nanosecond(nanos).map_err(|_| invalid())?;
        Ok(Self {
            at,
            id: id.to_owned(),
        })
    }

    pub(crate) fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(format!(
            "{}{CURSOR_SEPARATOR}{}",
            self.at.as_nanosecond(),
            self.id
        ))
    }
}

/// The slice of the export one request asks for.
pub(crate) struct ExportWindow {
    pub(crate) from: Option<Timestamp>,
    pub(crate) until: Option<Timestamp>,
    pub(crate) after: Option<ExportCursor>,
    pub(crate) limit: usize,
}

pub(crate) struct ExportPage {
    pub(crate) payload: String,
    pub(crate) next: Option<ExportCursor>,
}

struct Candidate<'a> {
    at: Timestamp,
    id: &'a str,
    record: AuditJsonlRecord<'a>,
}

/// The records of the window as JSON lines, with the cursor of the next page when more follow.
pub(crate) fn build_audit_jsonl(
    data: &StoreData,
    incidents: &[Incident],
    audit: &[AuditEntry],
    window: &ExportWindow,
) -> ExportPage {
    let summary_by_attempt: HashMap<_, _> = data
        .attempts
        .iter()
        .map(|attempt| (attempt_key(attempt), attempt.summary.as_str()))
        .collect();
    let mut candidates: Vec<Candidate<'_>> = Vec::new();
    for receipt in &data.receipts {
        if !window.contains(receipt.decided_at, &receipt.receipt_id) {
            continue;
        }
        candidates.push(Candidate {
            at: receipt.decided_at,
            id: &receipt.receipt_id,
            record: AuditJsonlRecord::DecisionReceipt {
                receipt,
                attempt_summary: summary_by_attempt
                    .get(&receipt_attempt_key(receipt))
                    .copied(),
            },
        });
    }
    for incident in incidents {
        if !window.contains(incident.first_seen, &incident.id) {
            continue;
        }
        candidates.push(Candidate {
            at: incident.first_seen,
            id: &incident.id,
            record: AuditJsonlRecord::Incident { incident },
        });
    }
    for entry in audit {
        if !window.contains(entry.timestamp, &entry.id) {
            continue;
        }
        candidates.push(Candidate {
            at: entry.timestamp,
            id: &entry.id,
            record: AuditJsonlRecord::AuditEntry { entry },
        });
    }
    candidates.sort_by(|a, b| (a.at, a.id).cmp(&(b.at, b.id)));
    let more = candidates.len() > window.limit;
    candidates.truncate(window.limit);
    let next = more
        .then(|| {
            candidates.last().map(|item| ExportCursor {
                at: item.at,
                id: item.id.to_owned(),
            })
        })
        .flatten();
    let mut lines = Vec::with_capacity(candidates.len());
    for item in candidates {
        if let Ok(json) = serde_json::to_string(&item.record) {
            lines.push(json);
        }
    }
    let mut payload = lines.join("\n");
    if !payload.is_empty() {
        payload.push('\n');
    }
    ExportPage { payload, next }
}

impl ExportWindow {
    fn contains(&self, at: Timestamp, id: &str) -> bool {
        self.from.is_none_or(|from| at >= from)
            && self.until.is_none_or(|until| at < until)
            && self
                .after
                .as_ref()
                .is_none_or(|after| (at, id) > (after.at, after.id.as_str()))
    }
}
