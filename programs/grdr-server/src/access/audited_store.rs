// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Records of one organisation whose every change is stored in one write with its audit record,
//! which then moves to the audit log (an outbox, design/21 section 12), so no change exists
//! without its record. Custom roles and service accounts keep their records here.

use grdr_model::AuditEntry;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::connect_error::ApiError;
use crate::store::AppState;
use crate::store::kv::{DurableKv, Expect, KvError, Versioned};

/// A record as stored: the record, or none once deleted, with the audit record of its last
/// change until that record is in the audit log.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored<T> {
    record: Option<T>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_audit: Option<AuditEntry>,
}

/// One namespace of audited records.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuditedNs(pub(crate) &'static str);

impl AuditedNs {
    pub(crate) fn get<T: DeserializeOwned>(
        self,
        kv: &DurableKv,
        key: &str,
    ) -> Result<Option<Versioned<T>>, KvError> {
        Ok(kv.get::<Stored<T>>(self.0, key)?.and_then(live))
    }

    /// The live records under `prefix`, ordered by key.
    pub(crate) fn list<T: DeserializeOwned>(
        self,
        kv: &DurableKv,
        prefix: &str,
    ) -> Result<Vec<Versioned<T>>, KvError> {
        Ok(self
            .list_with_keys(kv, prefix)?
            .into_iter()
            .map(|(_, record)| record)
            .collect())
    }

    /// The live records under `prefix` paired with their storage keys, ordered by key.
    pub(crate) fn list_with_keys<T: DeserializeOwned>(
        self,
        kv: &DurableKv,
        prefix: &str,
    ) -> Result<Vec<(String, Versioned<T>)>, KvError> {
        Ok(kv
            .list::<Stored<T>>(self.0, prefix)?
            .into_iter()
            .filter_map(|(key, stored)| live(stored).map(|record| (key, record)))
            .collect())
    }

    /// Stores the change and its audit record in one write, runs `on_stored`, then moves the
    /// record to the audit log, returning the record's version. The change stands once stored: a
    /// record the log could not take stays with the record and moves before the next change
    /// under the same prefix, or at start.
    pub(crate) async fn commit<T: Serialize + DeserializeOwned + Clone>(
        self,
        state: &AppState,
        key: &str,
        expect: Expect,
        record: Option<&T>,
        entry: AuditEntry,
        on_stored: impl FnOnce(),
    ) -> Result<u64, KvError> {
        let stored = Stored {
            record: record.cloned(),
            pending_audit: Some(entry),
        };
        let version = state.kv.put(self.0, key, expect, &stored)?;
        on_stored();
        let stored = Versioned {
            version,
            value: stored,
        };
        match self.deliver(state, key, stored).await {
            Ok(delivered) => Ok(delivered),
            Err(err) => {
                tracing::warn!(
                    code = %grdr_model::error::CODE_STORE_IO,
                    reason = err.reason(),
                    namespace = self.0,
                    "A change is stored; its audit record moves to the log on the next change or at start"
                );
                Ok(version)
            }
        }
    }

    /// Moves a stored record's pending audit record to the audit log, then clears it (or drops a
    /// deleted record), returning the record's version. The log skips a record it already holds,
    /// so a record is delivered again safely after a failure between the two steps.
    async fn deliver<T: Serialize + DeserializeOwned>(
        self,
        state: &AppState,
        key: &str,
        stored: Versioned<Stored<T>>,
    ) -> Result<u64, ApiError> {
        let Some(entry) = stored.value.pending_audit else {
            return Ok(stored.version);
        };
        state
            .record_audit(entry)
            .await
            .map_err(ApiError::from_coded)?;
        match stored.value.record {
            Some(record) => Ok(state.kv.put(
                self.0,
                key,
                Expect::Version(stored.version),
                &Stored {
                    record: Some(record),
                    pending_audit: None,
                },
            )?),
            None => {
                state.kv.delete(self.0, key)?;
                Ok(0)
            }
        }
    }

    /// Delivers every pending audit record under `prefix`; the caller holds the store lock.
    pub(crate) async fn deliver_pending<T: Serialize + DeserializeOwned>(
        self,
        state: &AppState,
        prefix: &str,
    ) -> Result<(), ApiError> {
        for (key, stored) in state.kv.list::<Stored<T>>(self.0, prefix)? {
            if stored.value.pending_audit.is_some() {
                self.deliver(state, &key, stored).await?;
            }
        }
        Ok(())
    }

    /// Delivers, at start, the audit records of changes a stop interrupted.
    pub(crate) async fn recover<T: Serialize + DeserializeOwned>(self, state: &AppState) {
        let _guard = state.kv.lock().await;
        if let Err(err) = self.deliver_pending::<T>(state, "").await {
            tracing::error!(
                code = %grdr_model::error::CODE_STORE_IO,
                reason = err.reason(),
                namespace = self.0,
                "Audit records are still pending; changes are refused until they reach the audit log"
            );
        }
    }
}

fn live<T>(stored: Versioned<Stored<T>>) -> Option<Versioned<T>> {
    Some(Versioned {
        version: stored.version,
        value: stored.value.record?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::auth::DEFAULT_TENANT;
    use crate::store::StorageBackend;
    use crate::store::kv::{tenant_key, tenant_prefix};

    const NS: AuditedNs = AuditedNs("access.test_records");

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
    struct Note {
        text: String,
    }

    fn entry(id: &str) -> AuditEntry {
        AuditEntry {
            id: id.into(),
            timestamp: jiff::Timestamp::now(),
            kind: "access.test.changed".into(),
            actor: "acc_owner".into(),
            actor_kind: grdr_model::AuditActorKind::Person,
            acting_as: None,
            repeat_count: None,
            summary: "A test record changed".into(),
            target: "org/org-default/test/note".into(),
            org_id: Some(DEFAULT_TENANT.into()),
            policy_change: None,
        }
    }

    fn stored(record: Option<Note>, pending: &str) -> Stored<Note> {
        Stored {
            record,
            pending_audit: Some(entry(pending)),
        }
    }

    async fn records(state: &AppState, id: &str) -> usize {
        state
            .inner
            .read()
            .await
            .audit
            .iter()
            .filter(|e| e.id == id)
            .count()
    }

    #[tokio::test]
    async fn a_change_stored_before_a_stop_reaches_the_audit_log_exactly_once() {
        let state = AppState::init(StorageBackend::Memory, false).unwrap();
        let note = Note {
            text: "kept".into(),
        };
        let live_key = tenant_key(DEFAULT_TENANT, "live");
        let gone_key = tenant_key(DEFAULT_TENANT, "gone");
        state
            .kv
            .put(
                NS.0,
                &live_key,
                Expect::Absent,
                &stored(Some(note.clone()), "aud_live"),
            )
            .unwrap();
        state
            .kv
            .put(NS.0, &gone_key, Expect::Absent, &stored(None, "aud_gone"))
            .unwrap();
        assert_eq!(
            NS.get::<Note>(&state.kv, &live_key)
                .unwrap()
                .map(|r| r.value),
            Some(note.clone()),
            "a stored change stands before its record moves"
        );
        assert!(NS.get::<Note>(&state.kv, &gone_key).unwrap().is_none());

        NS.recover::<Note>(&state).await;
        assert_eq!(records(&state, "aud_live").await, 1);
        assert_eq!(records(&state, "aud_gone").await, 1);
        let cleared = state
            .kv
            .get::<Stored<Note>>(NS.0, &live_key)
            .unwrap()
            .unwrap();
        assert!(cleared.value.pending_audit.is_none());
        assert!(
            state
                .kv
                .get::<Stored<Note>>(NS.0, &gone_key)
                .unwrap()
                .is_none()
        );

        state
            .kv
            .put(
                NS.0,
                &live_key,
                Expect::Version(cleared.version),
                &stored(Some(note), "aud_live"),
            )
            .unwrap();
        NS.recover::<Note>(&state).await;
        assert_eq!(records(&state, "aud_live").await, 1);
    }

    #[test]
    fn one_organisation_key_range_never_holds_another_organisations_records() {
        let a = tenant_prefix("a");
        assert!(!tenant_key("a/b", "note").starts_with(&a));
        assert!(tenant_key("a", "note").starts_with(&a));
    }
}
