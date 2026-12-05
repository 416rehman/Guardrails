// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The event-store writer lease. Each server process holds it under its own holder id, so
//! two replicas never both append to the event store; a replica that finds the lease held
//! by another one stands by and does no store work.

use std::sync::MutexGuard;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{FencingToken, LeaseAcquireOutcome, LeaseState};

use super::{EVENTS_STREAM, EmbeddedStorage, STORE_CONSUMER_GROUP};

pub(crate) const CODE_STORE_WRITER_STANDBY: &str = "GRDR-STORE-0005";
pub(super) const STORE_LEASE_NAME: &str = grdr_server_config::state_layout::EVENT_STORE_LEASE;
pub(super) const LEASE_TTL_MS: i64 = 60_000;
const LEASE_RENEW_MARGIN_MS: i64 = LEASE_TTL_MS / 2;
const REPLICA_NAME_VARS: [&str; 2] = ["HOSTNAME", "COMPUTERNAME"];
const REPLICA_NAME_MAX: usize = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StoreWriter {
    Holding { fence: FencingToken, expiry_ms: i64 },
    Standby,
}

/// `grdr-server/<replica>/<process uuid>`: the pod or host name tells an operator which
/// replica holds the lease, and the uuid keeps two processes on one host apart.
pub(super) fn replica_holder_id() -> String {
    let replica = REPLICA_NAME_VARS
        .iter()
        .find_map(|var| std::env::var(var).ok())
        .map(|name| sanitise_replica_name(&name))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "local".into());
    format!("grdr-server/{replica}/{}", Uuid::new_v4())
}

fn sanitise_replica_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        .take(REPLICA_NAME_MAX)
        .collect()
}

impl EmbeddedStorage {
    /// Takes or renews the writer lease and returns its fence, or refuses with
    /// `GRDR-STORE-0005` while another replica holds it.
    pub(crate) fn claim_store_writer(&self) -> Result<FencingToken, CodedError> {
        let mut writer = self.lock_store_writer()?;
        self.claim_writer(&mut writer)
    }

    /// Holding the lock keeps event-store appends in offset order.
    pub(super) fn lock_store_writer(&self) -> Result<MutexGuard<'_, StoreWriter>, CodedError> {
        self.writer.lock().map_err(|_| poisoned())
    }

    pub(super) fn claim_writer(
        &self,
        writer: &mut StoreWriter,
    ) -> Result<FencingToken, CodedError> {
        let now_ms = Timestamp::now().as_millisecond();
        if let StoreWriter::Holding { fence, expiry_ms } = *writer
            && expiry_ms.saturating_sub(now_ms) > LEASE_RENEW_MARGIN_MS
        {
            return Ok(fence);
        }
        *writer = self.acquire_writer(now_ms)?;
        match *writer {
            StoreWriter::Holding { fence, .. } => Ok(fence),
            StoreWriter::Standby => Err(standby_error()),
        }
    }

    pub(super) fn acquire_writer(&self, now_ms: i64) -> Result<StoreWriter, CodedError> {
        let outcome =
            self.jobs
                .acquire_lease(STORE_LEASE_NAME, &self.holder, now_ms, LEASE_TTL_MS)?;
        let LeaseAcquireOutcome::Acquired(record) = outcome else {
            return Ok(StoreWriter::Standby);
        };
        let LeaseState::Held {
            fence, expiry_ms, ..
        } = record.state
        else {
            return Ok(StoreWriter::Standby);
        };
        self.bus.subscribe(
            STORE_CONSUMER_GROUP,
            EVENTS_STREAM,
            0,
            &self.holder,
            fence,
            expiry_ms,
        )?;
        Ok(StoreWriter::Holding { fence, expiry_ms })
    }

    #[cfg(test)]
    fn holds_store_writer(&self) -> bool {
        self.writer
            .lock()
            .is_ok_and(|w| matches!(*w, StoreWriter::Holding { .. }))
    }

    pub(super) fn release_store_writer(&self) {
        let Ok(mut writer) = self.writer.lock() else {
            return;
        };
        if let StoreWriter::Holding { fence, .. } = *writer {
            // A failed release only delays the next writer until the lease lapses.
            let _ = self
                .jobs
                .release_lease(STORE_LEASE_NAME, &self.holder, fence);
        }
        *writer = StoreWriter::Standby;
    }

    /// Keeps the writer state but with a fence the lake has already passed, and frees the
    /// real lease so a reopened store can take it.
    #[cfg(test)]
    pub(in crate::store) fn force_stale_bus_fence_for_test(&self) {
        self.release_store_writer();
        if let Ok(mut writer) = self.writer.lock() {
            *writer = StoreWriter::Holding {
                fence: FencingToken::new(0),
                expiry_ms: Timestamp::now()
                    .as_millisecond()
                    .saturating_add(LEASE_TTL_MS),
            };
        }
    }
}

impl Drop for EmbeddedStorage {
    fn drop(&mut self) {
        self.release_store_writer();
    }
}

fn standby_error() -> CodedError {
    CodedError::new(
        CODE_STORE_WRITER_STANDBY,
        "Another server replica is writing the event store, so this replica did not record the request.",
        "Retry the request; it succeeds once this replica takes over the event store.",
    )
}

fn poisoned() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The event-store writer state is unavailable.",
        "Restart the server.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replica_names_keep_only_label_characters() {
        assert_eq!(sanitise_replica_name("grdr-0.pod\n:/x"), "grdr-0.podx");
        assert_eq!(
            sanitise_replica_name(&"a".repeat(80)).len(),
            REPLICA_NAME_MAX
        );
    }

    fn scratch_dir(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("grdr-lease-{name}-{}", Uuid::new_v4()))
    }

    #[test]
    fn a_second_process_on_one_store_stands_by_and_writes_nothing() {
        let dir = scratch_dir("standby");
        let first = EmbeddedStorage::open(&dir).unwrap();
        let second = EmbeddedStorage::open(&dir).unwrap();
        assert!(first.holds_store_writer());
        assert!(!second.holds_store_writer());

        let held = first.claim_store_writer().unwrap();
        let err = second.append_and_commit_event("dev-a", b"{}").unwrap_err();
        assert_eq!(err.code, CODE_STORE_WRITER_STANDBY);
        assert!(!second.holds_store_writer());
        assert_eq!(first.claim_store_writer().unwrap(), held);
        first.append_and_commit_event("dev-a", b"{}").unwrap();

        drop(first);
        let taken = second.claim_store_writer().unwrap();
        assert!(taken > held);
        second.append_and_commit_event("dev-a", b"{}").unwrap();
        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lease_left_by_a_crashed_process_blocks_writes_until_it_lapses() {
        let dir = scratch_dir("lapse");
        let crashed = EmbeddedStorage::open(&dir).unwrap();
        let fence = crashed.claim_store_writer().unwrap();
        std::mem::forget(crashed);

        let next = EmbeddedStorage::open(&dir).unwrap();
        assert_eq!(
            next.claim_store_writer().unwrap_err().code,
            CODE_STORE_WRITER_STANDBY
        );
        let later = Timestamp::now()
            .as_millisecond()
            .saturating_add(LEASE_TTL_MS)
            .saturating_add(1);
        assert!(matches!(
            next.acquire_writer(later).unwrap(),
            StoreWriter::Holding { fence: taken, .. } if taken > fence
        ));
        drop(next);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_process_gets_its_own_holder_id() {
        let a = replica_holder_id();
        let b = replica_holder_id();
        assert_ne!(a, b);
        assert!(a.starts_with("grdr-server/"));
    }
}
