// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `OutboxImportPort` moves an organisation's export configuration and undelivered exports
//! into a server's outbox. Rows travel in plaintext, as the embedded outbox keeps them; the
//! adapter seals what its store keeps sealed.

use serde_json::Value;
use zeroize::Zeroizing;

use grdr_model::CodedError;

use crate::tenant::SingleCtx;

/// The outbox tables an import moves, as both outboxes name them.
pub const OUTBOX_DESTINATION_TABLE: &str = "outbox_destination";
pub const OUTBOX_DEAD_LETTER_TABLE: &str = "outbox_dlq";
pub const OUTBOX_EGRESS_TABLE: &str = "outbox_org_egress";

const DESTINATION_ID_FIELD: &str = "destination_id";
const ENDPOINT_FIELD: &str = "endpoint_url";
const ITEM_ID_FIELD: &str = "item_id";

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

/// A snapshot row an outbox cannot take, named by its table and identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidOutboxRow {
    pub table: &'static str,
    pub id: String,
}

/// The key a server signs signed-webhook deliveries with, as an outbox import found or
/// created it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxDeliverySigner {
    pub key_id: String,
    pub public_key_b64: String,
}

/// What an outbox import's key makes of the outbox's delivery signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxDeliveryKey {
    Opened(OutboxDeliverySigner),
    /// The outbox holds a signing key sealed under another outbox key.
    SealedByAnotherKey,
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

    /// Checks what the import itself relies on: JSON that parses, a destination with its own
    /// identifier and a string endpoint, a dead letter with its own item and a destination,
    /// and egress settings that parse. It does not decode a row as a server's settings
    /// types; a server quarantines a row it cannot decode, as it does with its own rows.
    pub fn validate(&self) -> Result<(), InvalidOutboxRow> {
        for row in &self.destinations {
            let invalid = || InvalidOutboxRow {
                table: OUTBOX_DESTINATION_TABLE,
                id: row.destination_id.clone(),
            };
            let spec: Value = serde_json::from_str(&row.spec_json).map_err(|_| invalid())?;
            if str_field(&spec, DESTINATION_ID_FIELD) != Some(row.destination_id.as_str())
                || str_field(&spec, ENDPOINT_FIELD).is_none()
            {
                return Err(invalid());
            }
        }
        for row in &self.dead_letters {
            let invalid = || InvalidOutboxRow {
                table: OUTBOX_DEAD_LETTER_TABLE,
                id: row.item_id.clone(),
            };
            let entry: Value = serde_json::from_str(&row.entry_json).map_err(|_| invalid())?;
            if str_field(&entry, ITEM_ID_FIELD) != Some(row.item_id.as_str())
                || str_field(&entry, DESTINATION_ID_FIELD).is_none()
            {
                return Err(invalid());
            }
        }
        if let Some(egress) = &self.egress_json {
            serde_json::from_str::<Value>(egress).map_err(|_| InvalidOutboxRow {
                table: OUTBOX_EGRESS_TABLE,
                id: String::new(),
            })?;
        }
        Ok(())
    }
}

/// The dead letter's destination; `None` for a row [`OutboxSnapshot::validate`] refuses.
#[must_use]
pub fn dead_letter_destination(row: &OutboxDeadLetterRow) -> Option<String> {
    let entry: Value = serde_json::from_str(&row.entry_json).ok()?;
    str_field(&entry, DESTINATION_ID_FIELD).map(str::to_owned)
}

fn str_field<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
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

/// Counts an organisation's shared outbox rows without opening them, so it needs no key.
pub trait OutboxRowCount: Send + Sync {
    fn count_outbox_rows(&self, ctx: &SingleCtx) -> Result<usize, CodedError>;
}

pub trait OutboxImportPort: OutboxRowCount {
    /// Makes the organisation's outbox equal the snapshot in one transaction: rows are
    /// written, a row with the same identifier is replaced, and rows the snapshot does not
    /// hold are removed, so a resumed import converges on the snapshot.
    fn import_outbox(&self, ctx: &SingleCtx, snapshot: &OutboxSnapshot) -> Result<(), CodedError>;

    /// Reads the organisation's rows back in plaintext, destinations ordered by identifier
    /// and dead letters by item.
    fn export_outbox(&self, ctx: &SingleCtx) -> Result<OutboxSnapshot, CodedError>;

    /// Opens the outbox's delivery signing key with this import's key, creating it when the
    /// outbox has none. A key this import's key cannot open is
    /// [`OutboxDeliveryKey::SealedByAnotherKey`]; an error means the outbox could not be
    /// read or written.
    fn delivery_signer(&self) -> Result<OutboxDeliveryKey, CodedError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"{"destination_id":"d","endpoint_url":"https://x"}"#;
    const ENTRY: &str = r#"{"item_id":"i","destination_id":"d"}"#;

    fn snapshot(spec: &str, entry: &str, egress: Option<&str>) -> OutboxSnapshot {
        OutboxSnapshot {
            destinations: vec![OutboxDestinationRow {
                destination_id: "d".into(),
                spec_json: spec.to_owned().into(),
            }],
            dead_letters: vec![OutboxDeadLetterRow {
                item_id: "i".into(),
                entry_json: entry.to_owned().into(),
                dead_lettered_at_secs: 1,
            }],
            egress_json: egress.map(str::to_owned),
        }
    }

    #[test]
    fn a_valid_snapshot_passes() {
        assert_eq!(snapshot(SPEC, ENTRY, Some("{}")).validate(), Ok(()));
    }

    #[test]
    fn each_invalid_row_is_named_by_table_and_identifier() {
        let cases = [
            (snapshot("{", ENTRY, None), OUTBOX_DESTINATION_TABLE, "d"),
            (
                snapshot(r#"{"destination_id":"x","endpoint_url":"u"}"#, ENTRY, None),
                OUTBOX_DESTINATION_TABLE,
                "d",
            ),
            (
                snapshot(r#"{"destination_id":"d","endpoint_url":1}"#, ENTRY, None),
                OUTBOX_DESTINATION_TABLE,
                "d",
            ),
            (
                snapshot(SPEC, r#"{"item_id":"i"}"#, None),
                OUTBOX_DEAD_LETTER_TABLE,
                "i",
            ),
            (
                snapshot(SPEC, r#"{"item_id":"j","destination_id":"d"}"#, None),
                OUTBOX_DEAD_LETTER_TABLE,
                "i",
            ),
            (
                snapshot(SPEC, ENTRY, Some("not json")),
                OUTBOX_EGRESS_TABLE,
                "",
            ),
        ];
        for (snapshot, table, id) in cases {
            let err = snapshot.validate().unwrap_err();
            assert_eq!((err.table, err.id.as_str()), (table, id));
        }
    }
}
