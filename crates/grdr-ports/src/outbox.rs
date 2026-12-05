// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `OutboxImportPort` moves an organisation's export configuration and undelivered exports
//! into a server's outbox. Rows travel in plaintext, as the embedded outbox keeps them; the
//! adapter seals what its store keeps sealed.

use zeroize::Zeroizing;

use grdr_model::CodedError;

use crate::tenant::SingleCtx;

/// An export destination as its settings serialise; the JSON holds the endpoint, a secret.
#[derive(Clone, PartialEq, Eq)]
pub struct OutboxDestinationRow {
    pub destination_id: String,
    pub spec_json: Zeroizing<String>,
}

/// An export that exhausted its retries, kept for replay.
#[derive(Clone, PartialEq, Eq)]
pub struct OutboxDeadLetterRow {
    pub item_id: String,
    pub entry_json: Zeroizing<String>,
    pub dead_lettered_at_secs: i64,
}

/// One organisation's outbox state: destinations, dead letters and egress settings.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct OutboxSnapshot {
    pub destinations: Vec<OutboxDestinationRow>,
    pub dead_letters: Vec<OutboxDeadLetterRow>,
    pub egress_json: Option<String>,
}

impl OutboxSnapshot {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.destinations.is_empty() && self.dead_letters.is_empty() && self.egress_json.is_none()
    }

    /// Destinations, dead letters and egress settings together.
    #[must_use]
    pub fn row_count(&self) -> usize {
        self.destinations
            .len()
            .saturating_add(self.dead_letters.len())
            .saturating_add(usize::from(self.egress_json.is_some()))
    }
}

impl std::fmt::Debug for OutboxDestinationRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboxDestinationRow")
            .field("destination_id", &self.destination_id)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for OutboxDeadLetterRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboxDeadLetterRow")
            .field("item_id", &self.item_id)
            .field("dead_lettered_at_secs", &self.dead_lettered_at_secs)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for OutboxSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboxSnapshot")
            .field("destinations", &self.destinations.len())
            .field("dead_letters", &self.dead_letters.len())
            .field("egress", &self.egress_json.is_some())
            .finish()
    }
}

pub trait OutboxImportPort: Send + Sync {
    /// Writes every row, replacing a row with the same identifier, so a resumed import
    /// converges on the snapshot.
    fn import_outbox(&self, ctx: &SingleCtx, snapshot: &OutboxSnapshot) -> Result<(), CodedError>;

    /// Reads the organisation's rows back in plaintext, destinations ordered by identifier
    /// and dead letters by item.
    fn export_outbox(&self, ctx: &SingleCtx) -> Result<OutboxSnapshot, CodedError>;
}
