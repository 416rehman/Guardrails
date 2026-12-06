// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The automatic server certificate gate. Every replica brings its own view in line with the
//! shared switch record; only the replica holding the writer lease changes the record, under
//! compare-and-swap, with an operator audit entry written ahead of the change.

use jiff::Timestamp;

use grdr_model::CodedError;
use grdr_model::error::{CODE_CONFLICT, CODE_STORE_IO};
use grdr_ports::operator_namespaces::SERVER_TLS_ROTATION;

use crate::store::AppState;
use crate::store::kv::{Expect, Versioned};
use crate::store::operator_realm::OperatorAuditSpec;
use crate::tls_rotation::ServedKeys;

use super::{SWITCH, SwitchReason, SwitchRecord, coded};

/// The actor recorded for changes the server makes on its own.
const SERVER_ACTOR: &str = "server";

impl AppState {
    /// Brings this replica in line with the shared switch: withdraws a switch whose staged key
    /// was removed, and opens the gate once enough devices confirmed the staged key.
    pub(crate) fn refresh_server_certificate_gate(&self) -> Result<(), CodedError> {
        let mut stored = self.stored_switch()?;
        let writer = self.holds_store_writer();
        if writer
            && let Some(withdrawn) = self.tls_rotation.take_withdrawn()
            && stored
                .as_ref()
                .is_some_and(|stored| stored.value.opens() == withdrawn)
        {
            self.withdraw_switch(stored.as_ref(), "its staged key was removed")?;
            stored = self.stored_switch()?;
        }
        let record = stored.as_ref().map(|s| s.value.clone());
        match (self.tls_rotation.keys(), &record) {
            (Some(ServedKeys::Single(serving)), Some(record)) if record.from == serving.pin => {
                if writer {
                    self.withdraw_switch(stored.as_ref(), "the previous key is served alone")?;
                }
                self.tls_rotation.set_open(None);
                return Ok(());
            }
            (Some(ServedKeys::Staged { serving, next }), _)
                if !record
                    .as_ref()
                    .is_some_and(|record| record.is_for(&serving.pin, &next.pin)) =>
            {
                let progress = self.count_rotation(record.as_ref())?;
                self.tls_rotation.cache_progress(&progress);
                if writer && progress.confirmed_enough() {
                    let opened = SwitchRecord {
                        from: serving.pin,
                        to: next.pin,
                        reason: SwitchReason::Confirmed,
                        actor: None,
                        at: Timestamp::now(),
                    };
                    let expect = stored
                        .as_ref()
                        .map_or(Expect::Absent, |s| Expect::Version(s.version));
                    self.audited_switch_write(
                        "operator.server_certificate.switch_confirmed",
                        "Started serving the staged server certificate: enough pinning devices confirmed it",
                        &opened.to,
                        || {
                            self.operator_kv
                                .put(SERVER_TLS_ROTATION, SWITCH, expect, &opened)
                                .map(|_| ())
                                .map_err(coded)
                        },
                    )?;
                    self.tls_rotation.set_open(Some(opened.opens()));
                    return Ok(());
                }
            }
            _ => {}
        }
        self.tls_rotation
            .set_open(record.as_ref().map(SwitchRecord::opens));
        Ok(())
    }

    /// Standbys read the shared switch but never change it; the writer lease holder does.
    fn holds_store_writer(&self) -> bool {
        self.storage
            .as_ref()
            .is_none_or(|storage| storage.claim_store_writer().is_ok())
    }

    /// Removes the switch it read, and only that one. A record changed since it was read is left
    /// alone and nothing is audited; a change that lands between the audit entry and the delete
    /// makes the delete miss, and the abort entry records that the withdrawal did not happen.
    fn withdraw_switch(
        &self,
        stored: Option<&Versioned<SwitchRecord>>,
        why: &str,
    ) -> Result<(), CodedError> {
        let Some(stored) = stored else {
            return Ok(());
        };
        if self.stored_switch()?.as_ref() != Some(stored) {
            return Ok(());
        }
        self.audited_switch_write(
            "operator.server_certificate.switch_withdrawn",
            &format!("Withdrew the server certificate switch: {why}"),
            &stored.value.to,
            || {
                let deleted = self
                    .operator_kv
                    .delete_if_version(SERVER_TLS_ROTATION, SWITCH, stored.version)
                    .map_err(coded)?;
                if deleted {
                    Ok(())
                } else {
                    Err(CodedError::new(
                        CODE_CONFLICT,
                        "The server certificate switch changed before it could be withdrawn.",
                        "Nothing to do: the next rotation check reads the new switch.",
                    ))
                }
            },
        )
    }

    /// Chains the audit entry before `write`, and an abort entry when `write` fails, so the
    /// gate never changes the switch unaudited and stops while the ledger fails verification.
    fn audited_switch_write(
        &self,
        kind: &str,
        summary: &str,
        target: &str,
        write: impl FnOnce() -> Result<(), CodedError>,
    ) -> Result<(), CodedError> {
        let spec = OperatorAuditSpec {
            actor: SERVER_ACTOR.to_owned(),
            kind: kind.to_owned(),
            summary: summary.to_owned(),
            target: target.to_owned(),
        };
        let intent = self
            .operator_realm
            .record_audit_blocking(&self.operator_kv, &spec)?;
        if let Err(err) = write() {
            self.operator_realm
                .record_abort_blocking(&self.operator_kv, &intent);
            return Err(err);
        }
        Ok(())
    }
}

/// Re-checks the gate on every replica while a key is staged or a switch may need withdrawing.
pub(crate) async fn run_server_certificate_gate(state: AppState) {
    let interval_ms = state.limits.server.tls.rotation_check_interval_ms;
    let mut interval = tokio::time::interval(std::time::Duration::from_millis(interval_ms));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let gate = state.clone();
        let result = tokio::task::spawn_blocking(move || gate.refresh_server_certificate_gate())
            .await
            .map_err(|err| CodedError::new(CODE_STORE_IO, err.to_string(), "Retry."))
            .and_then(|result| result);
        if let Err(err) = result {
            tracing::warn!(code = %err.code, message = %err.message, "Server certificate rotation check failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::StorageBackend;

    fn switch(to: char) -> SwitchRecord {
        SwitchRecord {
            from: "a".repeat(64),
            to: to.to_string().repeat(64),
            reason: SwitchReason::Approved,
            actor: Some("op-admin".into()),
            at: Timestamp::now(),
        }
    }

    fn withdrawals(state: &AppState) -> usize {
        state
            .operator_audit_entries()
            .unwrap()
            .iter()
            .filter(|e| e.kind == "operator.server_certificate.switch_withdrawn")
            .count()
    }

    #[test]
    fn a_switch_changed_since_it_was_read_is_neither_withdrawn_nor_audited() {
        let state = AppState::init(StorageBackend::Memory, false).unwrap();
        let kv = &state.operator_kv;
        kv.put(SERVER_TLS_ROTATION, SWITCH, Expect::Absent, &switch('b'))
            .unwrap();
        let read = state.stored_switch().unwrap();
        let current = read.as_ref().unwrap().version;
        kv.put(
            SERVER_TLS_ROTATION,
            SWITCH,
            Expect::Version(current),
            &switch('c'),
        )
        .unwrap();

        state.withdraw_switch(read.as_ref(), "test").unwrap();
        assert_eq!(
            state.switch_record().unwrap().map(|s| s.to),
            Some("c".repeat(64)),
            "the newer switch stays"
        );
        assert_eq!(withdrawals(&state), 0, "nothing withdrawn, nothing audited");

        let read = state.stored_switch().unwrap();
        state.withdraw_switch(read.as_ref(), "test").unwrap();
        assert_eq!(state.switch_record().unwrap(), None);
        assert_eq!(withdrawals(&state), 1);
    }

    #[test]
    fn a_conditional_delete_only_removes_the_version_it_names() {
        let kv = crate::store::kv::DurableKv::new_operator(None).unwrap();
        let first = kv
            .put(SERVER_TLS_ROTATION, SWITCH, Expect::Absent, &"x")
            .unwrap();
        let second = kv
            .put(SERVER_TLS_ROTATION, SWITCH, Expect::Version(first), &"y")
            .unwrap();
        assert!(
            !kv.delete_if_version(SERVER_TLS_ROTATION, SWITCH, first)
                .unwrap()
        );
        assert!(
            kv.get::<String>(SERVER_TLS_ROTATION, SWITCH)
                .unwrap()
                .is_some()
        );
        assert!(
            kv.delete_if_version(SERVER_TLS_ROTATION, SWITCH, second)
                .unwrap()
        );
        assert!(
            kv.get::<String>(SERVER_TLS_ROTATION, SWITCH)
                .unwrap()
                .is_none()
        );
    }
}
