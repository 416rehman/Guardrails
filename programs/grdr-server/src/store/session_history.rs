// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::error::CODE_STORE_IO;
use grdr_model::{ActionAttempt, DecisionReceipt};
use grdr_ports::LakeQueryIr;

use super::persistence::lake_records::{ATTEMPT_CONTENT_FIELD, RECEIPT_CONTENT_FIELD};
use super::surfaces_exports::org_owns_record;
use super::{AppState, StoreData};

/// A session's receipts and attempts as the lake keeps them, including ones the in-memory
/// working set has already trimmed. Erased sessions come back empty: their content is shredded.
#[derive(Debug, Default)]
pub(crate) struct SessionHistory {
    attempts: Vec<ActionAttempt>,
    receipts: Vec<DecisionReceipt>,
}

impl AppState {
    /// Reads the session's timeline from the lake on a blocking thread, since the read waits on
    /// the catalogue a flush or compaction may hold. A lake that fails or misses the deadline
    /// leaves the detail view on the in-memory working set rather than failing the request.
    pub(crate) async fn durable_session_history(&self, session_id: &str) -> SessionHistory {
        let Some(storage) = self.storage.clone() else {
            return SessionHistory::default();
        };
        let timeout = storage.schedule().session_history_timeout;
        let query = LakeQueryIr::Timeline {
            root_session_id: session_id.to_string(),
            time_window: None,
            include_content: true,
            limit: storage.schedule().session_history_max_rows,
        };
        let read = tokio::task::spawn_blocking(move || storage.query_lake(&query));
        let rows = match tokio::time::timeout(timeout, read).await {
            Ok(Ok(Ok(result))) => result.rows,
            Ok(Ok(Err(err))) => {
                tracing::warn!(code = %err.code, "lake session history unavailable");
                return SessionHistory::default();
            }
            Ok(Err(err)) => {
                tracing::warn!(code = CODE_STORE_IO, error = %err, "lake session history aborted");
                return SessionHistory::default();
            }
            Err(_) => {
                tracing::warn!(code = CODE_STORE_IO, "lake session history timed out");
                return SessionHistory::default();
            }
        };
        let mut history = SessionHistory::default();
        let receipt_col = format!("content.{RECEIPT_CONTENT_FIELD}");
        let attempt_col = format!("content.{ATTEMPT_CONTENT_FIELD}");
        for row in rows {
            if let Some(raw) = row.columns.get(&receipt_col)
                && let Ok(receipt) = serde_json::from_str::<DecisionReceipt>(raw)
                && (receipt.session_id == session_id
                    || receipt.root_session_id.as_deref() == Some(session_id))
            {
                history.receipts.push(receipt);
            } else if let Some(raw) = row.columns.get(&attempt_col)
                && let Ok(attempt) = serde_json::from_str::<ActionAttempt>(raw)
                && (attempt.session_id == session_id
                    || row.root_session_id.as_deref() == Some(session_id))
            {
                history.attempts.push(attempt);
            }
        }
        history
    }
}

#[cfg(test)]
impl SessionHistory {
    pub(super) fn receipt_ids(&self) -> Vec<&str> {
        self.receipts
            .iter()
            .map(|r| r.receipt_id.as_str())
            .collect()
    }

    pub(super) fn attempt_ids(&self) -> Vec<&str> {
        self.attempts.iter().map(|a| a.id.as_str()).collect()
    }
}

/// Adds the lake's copies of what the organisation's memory no longer holds; memory wins where
/// both exist. Rows the organisation does not own, by the ownership every read of this store
/// uses, stay out, so a guessed session id reaches no one else's rows.
pub(crate) fn merge_history(
    owned: &mut StoreData,
    source: &StoreData,
    org: &str,
    local: bool,
    history: SessionHistory,
) {
    let (attempts_held, receipts_held) = (owned.attempts.len(), owned.receipts.len());
    for attempt in history.attempts {
        if org_owns_record(source, org, &attempt.session_id, &attempt.device_id, local)
            && !owned.attempts.iter().any(|a| a.id == attempt.id)
        {
            owned.attempts.push(attempt);
        }
    }
    for receipt in history.receipts {
        if org_owns_record(source, org, &receipt.session_id, &receipt.device_id, local)
            && !owned
                .receipts
                .iter()
                .any(|r| r.receipt_id == receipt.receipt_id)
        {
            owned.receipts.push(receipt);
        }
    }
    if owned.attempts.len() > attempts_held {
        owned.attempts.sort_by_key(|a| a.timestamp);
    }
    if owned.receipts.len() > receipts_held {
        owned.receipts.sort_by_key(|r| r.decided_at);
    }
}
