// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Mutex;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{
    OrgId, OutboxConfigSnapshot, OutboxDeadLetterRow, OutboxDeliveryKey, OutboxDeliverySigner,
    OutboxImportPort, OutboxRowCount, SingleCtx, validate_dead_letter_batch,
    validate_dead_letter_export_bounds,
};

const DEFAULT_KEY_LABEL: &str = "memory";

#[derive(Default, Clone)]
struct OrgOutboxState {
    config: OutboxConfigSnapshot,
    dead_letters: BTreeMap<String, OutboxDeadLetterRow>,
}

/// An outbox import held in memory. `key_label` stands in for the outbox key: the delivery
/// signing key opens only for the label that created it.
pub struct MemoryOutboxImport {
    orgs: Mutex<BTreeMap<OrgId, OrgOutboxState>>,
    key_label: String,
    delivery_key_label: Mutex<Option<String>>,
}

impl Default for MemoryOutboxImport {
    fn default() -> Self {
        Self {
            orgs: Mutex::default(),
            key_label: DEFAULT_KEY_LABEL.to_owned(),
            delivery_key_label: Mutex::default(),
        }
    }
}

impl MemoryOutboxImport {
    /// An outbox whose delivery signing key was already created under another outbox key.
    #[must_use]
    pub fn with_delivery_key_sealed_by(label: &str) -> Self {
        Self {
            delivery_key_label: Mutex::new(Some(label.to_owned())),
            ..Self::default()
        }
    }
}

impl OutboxImportPort for MemoryOutboxImport {
    fn import_outbox_config(
        &self,
        ctx: &SingleCtx,
        config: &OutboxConfigSnapshot,
    ) -> Result<(), CodedError> {
        config.validate().map_err(|row| row.into_coded_error())?;
        let mut sorted = config.clone();
        sorted
            .destinations
            .sort_by(|a, b| a.destination_id.cmp(&b.destination_id));
        let mut orgs = self.orgs.lock().map_err(|_| poisoned())?;
        orgs.entry(ctx.organisation_id().clone())
            .or_default()
            .config = sorted;
        Ok(())
    }

    fn import_dead_letter_batch(
        &self,
        ctx: &SingleCtx,
        after_item_id: Option<&str>,
        rows: &[OutboxDeadLetterRow],
        is_final: bool,
    ) -> Result<(), CodedError> {
        validate_dead_letter_batch(after_item_id, rows, is_final)?;
        let mut orgs = self.orgs.lock().map_err(|_| poisoned())?;
        let dead_letters = &mut orgs
            .entry(ctx.organisation_id().clone())
            .or_default()
            .dead_letters;
        dead_letters.retain(|id, _| {
            let after_cursor = after_item_id.is_none_or(|a| id.as_str() > a);
            let within_upper = is_final
                || rows
                    .last()
                    .is_some_and(|l| id.as_str() <= l.item_id.as_str());
            !(after_cursor && within_upper)
        });
        for row in rows {
            dead_letters.insert(row.item_id.clone(), row.clone());
        }
        Ok(())
    }

    fn export_outbox_config(&self, ctx: &SingleCtx) -> Result<OutboxConfigSnapshot, CodedError> {
        let orgs = self.orgs.lock().map_err(|_| poisoned())?;
        Ok(orgs
            .get(ctx.organisation_id())
            .map(|state| state.config.clone())
            .unwrap_or_default())
    }

    fn export_dead_letter_batch(
        &self,
        ctx: &SingleCtx,
        after_item_id: Option<&str>,
        max_bytes: usize,
        max_rows: usize,
    ) -> Result<Vec<OutboxDeadLetterRow>, CodedError> {
        validate_dead_letter_export_bounds(max_bytes, max_rows)?;
        let orgs = self.orgs.lock().map_err(|_| poisoned())?;
        let Some(state) = orgs.get(ctx.organisation_id()) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut used_bytes: usize = 0;
        for (id, row) in &state.dead_letters {
            if after_item_id.is_some_and(|a| id.as_str() <= a) {
                continue;
            }
            if out.len() >= max_rows {
                break;
            }
            let next_bytes = used_bytes.saturating_add(row.entry_json.len());
            if !out.is_empty() && next_bytes > max_bytes {
                break;
            }
            used_bytes = next_bytes;
            out.push(row.clone());
        }
        Ok(out)
    }

    fn delivery_signer(&self) -> Result<OutboxDeliveryKey, CodedError> {
        let mut held = self.delivery_key_label.lock().map_err(|_| poisoned())?;
        let label = held.get_or_insert_with(|| self.key_label.clone());
        if *label != self.key_label {
            return Ok(OutboxDeliveryKey::SealedByAnotherKey);
        }
        Ok(OutboxDeliveryKey::Opened(OutboxDeliverySigner {
            key_id: format!("{label}-delivery"),
            public_key_b64: format!("{label}-public"),
        }))
    }
}

impl OutboxRowCount for MemoryOutboxImport {
    fn count_outbox_rows(&self, ctx: &SingleCtx) -> Result<usize, CodedError> {
        let orgs = self.orgs.lock().map_err(|_| poisoned())?;
        Ok(orgs.get(ctx.organisation_id()).map_or(0, |state| {
            state
                .config
                .row_count()
                .saturating_add(state.dead_letters.len())
        }))
    }
}

fn poisoned() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "Memory outbox mutex poisoned.",
        "Recreate the memory outbox.",
    )
}
