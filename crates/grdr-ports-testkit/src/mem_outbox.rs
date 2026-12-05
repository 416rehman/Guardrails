// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Mutex;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{
    OrgId, OutboxDeadLetterRow, OutboxDestinationRow, OutboxImportPort, OutboxSnapshot, SingleCtx,
};

#[derive(Default)]
struct OrgOutbox {
    destinations: BTreeMap<String, OutboxDestinationRow>,
    dead_letters: BTreeMap<String, OutboxDeadLetterRow>,
    egress_json: Option<String>,
}

#[derive(Default)]
pub struct MemoryOutboxImport {
    orgs: Mutex<BTreeMap<OrgId, OrgOutbox>>,
}

impl OutboxImportPort for MemoryOutboxImport {
    fn import_outbox(&self, ctx: &SingleCtx, snapshot: &OutboxSnapshot) -> Result<(), CodedError> {
        let mut orgs = self.orgs.lock().map_err(|_| poisoned())?;
        let org = orgs.entry(ctx.organisation_id().clone()).or_default();
        for row in &snapshot.destinations {
            org.destinations
                .insert(row.destination_id.clone(), row.clone());
        }
        for row in &snapshot.dead_letters {
            org.dead_letters.insert(row.item_id.clone(), row.clone());
        }
        if let Some(egress) = &snapshot.egress_json {
            org.egress_json = Some(egress.clone());
        }
        Ok(())
    }

    fn export_outbox(&self, ctx: &SingleCtx) -> Result<OutboxSnapshot, CodedError> {
        let orgs = self.orgs.lock().map_err(|_| poisoned())?;
        Ok(orgs
            .get(ctx.organisation_id())
            .map(|org| OutboxSnapshot {
                destinations: org.destinations.values().cloned().collect(),
                dead_letters: org.dead_letters.values().cloned().collect(),
                egress_json: org.egress_json.clone(),
            })
            .unwrap_or_default())
    }
}

fn poisoned() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "Memory outbox mutex poisoned.",
        "Recreate the memory outbox.",
    )
}
