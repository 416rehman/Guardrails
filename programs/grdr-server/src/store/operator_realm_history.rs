// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Reading the operator audit history. The ledger row and the newest archive segment are checked
//! on every read; the whole archive chain is verified once per archive boundary the signed head
//! commits to and reused until an append moves that boundary, so a page read costs the row plus a
//! slice, not the retained history.

use std::sync::{Arc, Mutex, PoisonError};

use grdr_model::CodedError;

use crate::store::kv::DurableKv;

use super::archive;
use super::ledger::{self, ArchiveBoundary, OperatorAuditRecord, tampered};

/// Every retained entry, newest first: the ledger row, then the archive.
#[derive(Debug, Clone)]
pub(crate) struct AuditHistory {
    row: Vec<OperatorAuditRecord>,
    archive: Arc<[OperatorAuditRecord]>,
}

#[derive(Default)]
pub(crate) struct VerifiedArchive {
    held: Mutex<Option<(ArchiveBoundary, Arc<[OperatorAuditRecord]>)>>,
}

impl AuditHistory {
    pub(crate) fn len(&self) -> usize {
        self.row.len().saturating_add(self.archive.len())
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &OperatorAuditRecord> {
        self.row.iter().chain(self.archive.iter())
    }

    pub(crate) fn first(&self) -> Option<&OperatorAuditRecord> {
        self.iter().next()
    }

    /// Up to `count` entries starting at position `skip`, newest first. Sequence numbers run
    /// without gaps, so the position of an entry is its distance from the newest.
    pub(crate) fn slice(&self, skip: usize, count: usize) -> Vec<OperatorAuditRecord> {
        self.iter().skip(skip).take(count).cloned().collect()
    }

    /// The position of the entry with sequence number `seq`, or where it would be.
    pub(crate) fn position_of(&self, seq: u64) -> usize {
        let newest = self.first().map_or(0, |e| e.seq);
        usize::try_from(newest.saturating_sub(seq)).unwrap_or(usize::MAX)
    }
}

impl VerifiedArchive {
    pub(crate) fn history(
        &self,
        kv: &DurableKv,
        public_key_b64: &str,
    ) -> Result<AuditHistory, CodedError> {
        let row = ledger::verify_stored(kv, public_key_b64)?;
        let boundary = row.archive_boundary();
        let cached = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|(held, _)| *held == boundary)
            .map(|(_, entries)| Arc::clone(entries));
        let archive = match cached {
            Some(entries) => entries,
            None => {
                let mut entries = archive::verified_entries(kv, &row).map_err(|e| tampered(&e))?;
                entries.reverse();
                let entries: Arc<[OperatorAuditRecord]> = entries.into();
                *self.held.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some((boundary, Arc::clone(&entries)));
                entries
            }
        };
        Ok(AuditHistory {
            row: row.into_entries(),
            archive,
        })
    }
}
