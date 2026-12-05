// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Mutex;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{OrgId, OutboxDeliverySigner, OutboxImportPort, OutboxSnapshot, SingleCtx};

const DEFAULT_KEY_LABEL: &str = "memory";

/// An outbox import held in memory. `key_label` stands in for the outbox key: the delivery
/// signing key opens only for the label that created it.
pub struct MemoryOutboxImport {
    orgs: Mutex<BTreeMap<OrgId, OutboxSnapshot>>,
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
    fn import_outbox(&self, ctx: &SingleCtx, snapshot: &OutboxSnapshot) -> Result<(), CodedError> {
        snapshot.validate().map_err(|row| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Outbox row `{}` in {} is not valid.", row.id, row.table),
                "Repair the source outbox row, then retry.",
            )
        })?;
        let mut sorted = snapshot.clone();
        sorted
            .destinations
            .sort_by(|a, b| a.destination_id.cmp(&b.destination_id));
        sorted
            .dead_letters
            .sort_by(|a, b| a.item_id.cmp(&b.item_id));
        let mut orgs = self.orgs.lock().map_err(|_| poisoned())?;
        orgs.insert(ctx.organisation_id().clone(), sorted);
        Ok(())
    }

    fn export_outbox(&self, ctx: &SingleCtx) -> Result<OutboxSnapshot, CodedError> {
        let orgs = self.orgs.lock().map_err(|_| poisoned())?;
        Ok(orgs.get(ctx.organisation_id()).cloned().unwrap_or_default())
    }

    fn count_rows(&self, ctx: &SingleCtx) -> Result<usize, CodedError> {
        Ok(self.export_outbox(ctx)?.row_count())
    }

    fn delivery_signer(&self) -> Result<OutboxDeliverySigner, CodedError> {
        let mut held = self.delivery_key_label.lock().map_err(|_| poisoned())?;
        let label = held.get_or_insert_with(|| self.key_label.clone());
        if *label != self.key_label {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "The outbox key does not open the delivery signing key.",
                "Use the outbox key the outbox was created with.",
            ));
        }
        Ok(OutboxDeliverySigner {
            key_id: format!("{label}-delivery"),
            public_key_b64: format!("{label}-public"),
        })
    }
}

fn poisoned() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "Memory outbox mutex poisoned.",
        "Recreate the memory outbox.",
    )
}
