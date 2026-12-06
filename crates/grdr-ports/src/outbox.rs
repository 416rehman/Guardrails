// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `OutboxImportPort` moves an organisation's export configuration and undelivered exports
//! into a server's outbox. Rows travel in plaintext, as the embedded outbox keeps them; the
//! adapter seals what its store keeps sealed.

use serde_json::Value;
use zeroize::Zeroizing;

use grdr_model::CodedError;
use grdr_model::error::CODE_INVALID_INPUT;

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

/// One organisation's bounded outbox configuration: destinations and egress settings.
/// Dead letters move separately in bounded batches via [`OutboxImportPort`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct OutboxConfigSnapshot {
    pub destinations: Vec<OutboxDestinationRow>,
    pub egress_json: Option<String>,
}

/// A snapshot row an outbox cannot take, named by its table and identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidOutboxRow {
    pub table: &'static str,
    pub id: String,
}

impl InvalidOutboxRow {
    #[must_use]
    pub fn into_coded_error(&self) -> CodedError {
        CodedError::new(
            CODE_INVALID_INPUT,
            format!(
                "Outbox row `{}` in {} does not match its identifier or is not valid JSON.",
                self.id, self.table
            ),
            "Repair the source outbox row, then retry.",
        )
    }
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

impl OutboxConfigSnapshot {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.destinations.is_empty() && self.egress_json.is_none()
    }

    /// Destinations and egress settings together.
    #[must_use]
    pub fn row_count(&self) -> usize {
        self.destinations
            .len()
            .saturating_add(usize::from(self.egress_json.is_some()))
    }

    /// Checks what the import itself relies on: JSON that parses, a destination with its own
    /// identifier and a string endpoint, and egress settings that parse. It does not decode a
    /// row as a server's settings types; a server quarantines a row it cannot decode, as it
    /// does with its own rows.
    pub fn validate(&self) -> Result<(), InvalidOutboxRow> {
        for row in &self.destinations {
            validate_destination_row(row)?;
        }
        if let Some(egress) = &self.egress_json {
            validate_egress_json(egress)?;
        }
        Ok(())
    }
}

/// Checks what the import itself relies on for a destination: JSON that parses, with its
/// own identifier and a string `endpoint_url`. It does not decode a row as the server's
/// destination type; a server quarantines a row it cannot decode.
pub fn validate_destination_row(row: &OutboxDestinationRow) -> Result<(), InvalidOutboxRow> {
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
    Ok(())
}

/// Checks what the import itself relies on for a dead letter: JSON that parses, with its
/// own `item_id` and a string `destination_id`. It does not decode a row as the server's
/// dead-letter type; a server quarantines a row it cannot decode.
pub fn validate_dead_letter_row(row: &OutboxDeadLetterRow) -> Result<(), InvalidOutboxRow> {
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
    Ok(())
}

/// Checks what the import itself relies on for egress settings: JSON that parses.
pub fn validate_egress_json(egress: &str) -> Result<(), InvalidOutboxRow> {
    serde_json::from_str::<Value>(egress).map_err(|_| InvalidOutboxRow {
        table: OUTBOX_EGRESS_TABLE,
        id: String::new(),
    })?;
    Ok(())
}

/// Validates a dead-letter batch's rows and strict byte-order progression after
/// `after_item_id`. An empty batch is accepted only when `is_final` is true.
pub fn validate_dead_letter_batch(
    after_item_id: Option<&str>,
    rows: &[OutboxDeadLetterRow],
    is_final: bool,
) -> Result<(), CodedError> {
    if !is_final && rows.is_empty() {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            "Non-final dead-letter batch must contain at least one row.",
            "Pass a non-empty batch or mark the final batch with is_final = true.",
        ));
    }
    let mut prev = after_item_id;
    for row in rows {
        validate_dead_letter_row(row).map_err(|bad| bad.into_coded_error())?;
        if let Some(prev_id) = prev
            && row.item_id.as_str() <= prev_id
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!(
                    "Dead-letter batch item `{}` is not strictly after `{prev_id}` in byte order.",
                    row.item_id
                ),
                "Order dead letters by `item_id` byte order and advance strictly past the previous batch.",
            ));
        }
        prev = Some(row.item_id.as_str());
    }
    Ok(())
}

/// Validates non-zero keyset page bounds for exporting dead letters.
pub fn validate_dead_letter_export_bounds(
    max_bytes: usize,
    max_rows: usize,
) -> Result<(), CodedError> {
    if max_bytes == 0 || max_rows == 0 {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            "Dead-letter export page bounds must both be at least 1.",
            "Pass non-zero `max_bytes` and `max_rows` limits.",
        ));
    }
    Ok(())
}

/// The dead letter's destination; `None` for a row [`validate_dead_letter_row`] refuses.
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

impl std::fmt::Debug for OutboxConfigSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboxConfigSnapshot")
            .field("destinations", &self.destinations.len())
            .field("egress", &self.egress_json.is_some())
            .finish()
    }
}

/// Counts an organisation's shared outbox rows without opening them, so it needs no key.
pub trait OutboxRowCount: Send + Sync {
    fn count_outbox_rows(&self, ctx: &SingleCtx) -> Result<usize, CodedError>;
}

pub trait OutboxImportPort: OutboxRowCount {
    /// Makes the organisation's outbox schedule, destinations and egress settings equal
    /// `config` in one transaction: rows are written, a row with the same identifier is
    /// replaced, and destinations or egress settings `config` does not hold are removed,
    /// so a resumed import converges on `config`.
    fn import_outbox_config(
        &self,
        ctx: &SingleCtx,
        config: &OutboxConfigSnapshot,
    ) -> Result<(), CodedError>;

    /// Imports one bounded keyset batch of dead letters strictly after `after_item_id` in
    /// `item_id` byte order. In one transaction, target rows in `(after_item_id, last]`
    /// (or `(after_item_id, +inf)` when `is_final` is true) not present in `rows` are
    /// removed and `rows` are inserted or replaced.
    fn import_dead_letter_batch(
        &self,
        ctx: &SingleCtx,
        after_item_id: Option<&str>,
        rows: &[OutboxDeadLetterRow],
        is_final: bool,
    ) -> Result<(), CodedError>;

    /// Reads the organisation's destinations (ordered by `destination_id` byte order) and
    /// egress settings back in plaintext.
    fn export_outbox_config(&self, ctx: &SingleCtx) -> Result<OutboxConfigSnapshot, CodedError>;

    /// Reads the next keyset page of dead letters strictly after `after_item_id` in
    /// `item_id` byte order, capped at `max_rows` rows and `max_bytes` of `entry_json`
    /// bytes (always admitting at least the first matching row so oversized rows still make
    /// progress).
    fn export_dead_letter_batch(
        &self,
        ctx: &SingleCtx,
        after_item_id: Option<&str>,
        max_bytes: usize,
        max_rows: usize,
    ) -> Result<Vec<OutboxDeadLetterRow>, CodedError>;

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

    fn config(spec: &str, egress: Option<&str>) -> OutboxConfigSnapshot {
        OutboxConfigSnapshot {
            destinations: vec![OutboxDestinationRow {
                destination_id: "d".into(),
                spec_json: spec.to_owned().into(),
            }],
            egress_json: egress.map(str::to_owned),
        }
    }

    fn dlq(id: &str, entry: &str) -> OutboxDeadLetterRow {
        OutboxDeadLetterRow {
            item_id: id.into(),
            entry_json: entry.to_owned().into(),
            dead_lettered_at_secs: 1,
        }
    }

    #[test]
    fn valid_config_and_dead_letter_pass() {
        assert_eq!(config(SPEC, Some("{}")).validate(), Ok(()));
        assert_eq!(validate_dead_letter_row(&dlq("i", ENTRY)), Ok(()));
    }

    #[test]
    fn each_invalid_row_is_named_by_table_and_identifier() {
        let config_cases = [
            (config("{", None), OUTBOX_DESTINATION_TABLE, "d"),
            (
                config(r#"{"destination_id":"x","endpoint_url":"u"}"#, None),
                OUTBOX_DESTINATION_TABLE,
                "d",
            ),
            (
                config(r#"{"destination_id":"d","endpoint_url":1}"#, None),
                OUTBOX_DESTINATION_TABLE,
                "d",
            ),
            (config(SPEC, Some("not json")), OUTBOX_EGRESS_TABLE, ""),
        ];
        for (snapshot, table, id) in config_cases {
            let err = snapshot.validate().unwrap_err();
            assert_eq!((err.table, err.id.as_str()), (table, id));
        }

        let dlq_cases = [
            dlq("i", r#"{"item_id":"i"}"#),
            dlq("i", r#"{"item_id":"j","destination_id":"d"}"#),
        ];
        for row in dlq_cases {
            let err = validate_dead_letter_row(&row).unwrap_err();
            assert_eq!(
                (err.table, err.id.as_str()),
                (OUTBOX_DEAD_LETTER_TABLE, "i")
            );
        }
    }

    #[test]
    fn dead_letter_batch_requires_strict_keyset_order_and_non_empty_partial() {
        let a = dlq("a", r#"{"item_id":"a","destination_id":"d"}"#);
        let b = dlq("b", r#"{"item_id":"b","destination_id":"d"}"#);
        assert!(validate_dead_letter_batch(None, &[a.clone(), b.clone()], false).is_ok());
        assert!(validate_dead_letter_batch(Some("b"), &[], true).is_ok());
        assert!(validate_dead_letter_batch(Some("b"), &[], false).is_err());
        assert!(validate_dead_letter_batch(None, &[b.clone(), a.clone()], true).is_err());
        assert!(validate_dead_letter_batch(None, &[a.clone(), a.clone()], true).is_err());
        assert!(validate_dead_letter_batch(Some("b"), &[b], true).is_err());
        assert!(validate_dead_letter_batch(Some("b"), &[a], true).is_err());
        assert!(validate_dead_letter_export_bounds(0, 1).is_err());
        assert!(validate_dead_letter_export_bounds(1, 0).is_err());
    }
}
