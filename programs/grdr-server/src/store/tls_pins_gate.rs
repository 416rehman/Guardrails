// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The automatic server certificate gate. Every replica brings its own view in line with the
//! shared switch record; only the replica holding the writer lease changes the record, under
//! compare-and-swap, with an operator audit entry written ahead of the change.

use jiff::Timestamp;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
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
        let stored = self.stored_switch()?;
        let writer = self.holds_store_writer();
        let mut record = stored.as_ref().map(|s| s.value.clone());
        if writer
            && let Some(withdrawn) = self.tls_rotation.take_withdrawn()
            && record
                .as_ref()
                .is_some_and(|record| record.opens() == withdrawn)
        {
            self.withdraw_switch(stored.as_ref(), "its staged key was removed")?;
            record = None;
        }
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

    /// Removes the switch it read, and only that one: a record changed since is left alone.
    fn withdraw_switch(
        &self,
        stored: Option<&Versioned<SwitchRecord>>,
        why: &str,
    ) -> Result<(), CodedError> {
        let Some(stored) = stored else {
            return Ok(());
        };
        self.audited_switch_write(
            "operator.server_certificate.switch_withdrawn",
            &format!("Withdrew the server certificate switch: {why}"),
            &stored.value.to,
            || {
                if self.stored_switch()?.as_ref() == Some(stored) {
                    self.operator_kv
                        .delete(SERVER_TLS_ROTATION, SWITCH)
                        .map_err(coded)?;
                }
                Ok(())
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
