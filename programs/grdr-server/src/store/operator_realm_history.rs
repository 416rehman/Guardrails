// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Reading the operator audit history. Every read verifies the ledger row and walks the whole
//! archive chain; segments whose stored bytes did not change since they were last verified are
//! reused from memory, so a read costs one listing of the archive plus the slice it returns.

use std::sync::Arc;

use grdr_crypto::SigningKeypair;
use grdr_model::CodedError;

use crate::store::kv::DurableKv;

use super::anchor::AuditAnchor;
use super::archive::{VerifiedArchive, VerifiedSegment};
use super::ledger::OperatorAuditRecord;
use super::ledger_ops;

/// Every retained entry, newest first: the ledger row, then the archive segments.
#[derive(Debug, Clone)]
pub(crate) struct AuditHistory {
    row: Vec<OperatorAuditRecord>,
    archive: Vec<Arc<VerifiedSegment>>,
}

impl AuditHistory {
    #[cfg(test)]
    pub(crate) fn from_entries(row: Vec<OperatorAuditRecord>) -> Self {
        Self {
            row,
            archive: Vec::new(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.archive
            .iter()
            .fold(self.row.len(), |n, s| n.saturating_add(s.entries.len()))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &OperatorAuditRecord> {
        self.row
            .iter()
            .chain(self.archive.iter().flat_map(|s| s.entries.iter()))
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
        anchor: &AuditAnchor,
        key: &SigningKeypair,
        cas_attempts: usize,
    ) -> Result<AuditHistory, CodedError> {
        let verified = ledger_ops::verify_stored(kv, self, anchor, key, cas_attempts)?;
        let mut archive = verified.archive;
        archive.reverse();
        Ok(AuditHistory {
            row: verified.row.into_entries(),
            archive,
        })
    }
}
