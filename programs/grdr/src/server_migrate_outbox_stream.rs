// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Streaming dead-letter copy and keyed per-run parity digest for outbox migration.

use std::collections::BTreeSet;

use grdr_crypto::{Sha256Hasher, hmac_sha256_hex, sha256_hex};
use grdr_model::CodedError;
use grdr_ports::{
    OUTBOX_DEAD_LETTER_TABLE, OrgId, OutboxConfigSnapshot, OutboxDeadLetterRow,
    OutboxDestinationRow, OutboxImportPort, SingleCtx, validate_dead_letter_row,
};
use grdr_server_config::state_layout::OUTBOX_JOBS_FILE;
use rusqlite::Connection;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::server_migrate::copy::sorted_keys;
use crate::server_migrate::outbox::{SourceOutbox, source_org_row};
use crate::server_migrate::source::{migrate_sql_err, open_sqlite_readonly, table_exists};
use crate::server_migrate::state::{DigestAlgorithm, ParityRecord, io_err, planned_with};

/// Hashes outbox destinations, dead letters and egress settings in bounded constant memory.
/// Rows must arrive in `(OrgId, row_id)` byte order for each table.
pub(super) struct OutboxStreamDigest {
    destinations: Sha256Hasher,
    dead_letters: Sha256Hasher,
    egress: Sha256Hasher,
}

impl OutboxStreamDigest {
    pub(super) fn new() -> Self {
        Self {
            destinations: Sha256Hasher::new(),
            dead_letters: Sha256Hasher::new(),
            egress: Sha256Hasher::new(),
        }
    }

    pub(super) fn push_destination(
        &mut self,
        key: &[u8],
        org: &OrgId,
        row: &OutboxDestinationRow,
    ) -> Result<(), CodedError> {
        let digest = json_digest(key, &row.spec_json)?;
        let line = format!("destination\0{org}\0{}\0{digest}", row.destination_id);
        self.destinations
            .update(sha256_hex(line.as_bytes()).as_bytes());
        Ok(())
    }

    pub(super) fn push_dead_letter(
        &mut self,
        key: &[u8],
        org: &OrgId,
        row: &OutboxDeadLetterRow,
    ) -> Result<(), CodedError> {
        let digest = json_digest(key, &row.entry_json)?;
        let line = format!(
            "dead_letter\0{org}\0{}\0{}\0{digest}",
            row.item_id, row.dead_lettered_at_secs
        );
        self.dead_letters
            .update(sha256_hex(line.as_bytes()).as_bytes());
        Ok(())
    }

    pub(super) fn push_egress(
        &mut self,
        key: &[u8],
        org: &OrgId,
        egress_json: &str,
    ) -> Result<(), CodedError> {
        let digest = json_digest(key, egress_json)?;
        let line = format!("egress\0{org}\0{digest}");
        self.egress.update(sha256_hex(line.as_bytes()).as_bytes());
        Ok(())
    }

    pub(super) fn finish(self, key: &[u8]) -> String {
        let combined = format!(
            "{}:{}:{}",
            self.dead_letters.finalize_hex(),
            self.destinations.finalize_hex(),
            self.egress.finalize_hex()
        );
        hmac_sha256_hex(key, combined.as_bytes())
    }
}

/// Streams dead letters out of the embedded SQLite file, validating and hashing each row
/// without keeping the dead-letter queue in memory.
pub(super) fn stream_source_dead_letters(
    conn: &Connection,
    parity_key: &[u8],
    digest: &mut OutboxStreamDigest,
    dead_letter_orgs: &mut BTreeSet<OrgId>,
) -> Result<u64, CodedError> {
    if !table_exists(conn, OUTBOX_DEAD_LETTER_TABLE)? {
        return Ok(0);
    }
    let mut stmt = conn
        .prepare(&format!(
            "SELECT organisation_id, item_id, entry_json, CAST(dead_lettered_at_secs AS TEXT)
             FROM \"{OUTBOX_DEAD_LETTER_TABLE}\" ORDER BY organisation_id, item_id"
        ))
        .map_err(migrate_sql_err)?;
    let mut cursor = stmt.query([]).map_err(migrate_sql_err)?;
    let mut count = 0u64;
    let mut last_org: Option<OrgId> = None;
    while let Some(row) = cursor.next().map_err(migrate_sql_err)? {
        let org_str: String = row.get(0).map_err(migrate_sql_err)?;
        let dlq_row = decode_dead_letter_row(&org_str, row, 1)?;
        let org = OrgId::new(org_str.as_str())
            .map_err(|_| source_org_row(OUTBOX_DEAD_LETTER_TABLE, &org_str, &dlq_row.item_id))?;
        validate_dead_letter_row(&dlq_row)
            .map_err(|bad| source_org_row(bad.table, org.as_str(), &bad.id))?;
        if last_org.as_ref() != Some(&org) {
            dead_letter_orgs.insert(org.clone());
            last_org = Some(org.clone());
        }
        digest.push_dead_letter(parity_key, &org, &dlq_row)?;
        count = count.saturating_add(1);
    }
    Ok(count)
}

/// Counts and digests the outbox without writing it.
pub(super) fn plan_outbox(source: &SourceOutbox) -> Result<ParityRecord, CodedError> {
    Ok(planned_with(
        OUTBOX_JOBS_FILE,
        DigestAlgorithm::PerRunHmacSha256,
        source.source_count,
        source.source_digest.clone(),
    ))
}

/// Makes every migrated organisation's outbox equal the source through `port`, streaming dead
/// letters in `(chunk_bytes, batch_rows)` transactions and verifying parity as a stream.
pub(super) fn copy_outbox(
    source: &SourceOutbox,
    port: Option<&dyn OutboxImportPort>,
    orgs: &[SingleCtx],
    chunk_bytes: usize,
    batch_rows: usize,
) -> Result<ParityRecord, CodedError> {
    let key = source.parity_key.as_slice();
    let chunk_bytes = chunk_bytes.max(1);
    let batch_rows = batch_rows.max(1);
    let mut target_digest = OutboxStreamDigest::new();
    let mut target_count = 0u64;
    if let Some(port) = port {
        let mut sorted_orgs: Vec<&SingleCtx> = orgs.iter().collect();
        sorted_orgs.sort_by(|a, b| a.organisation_id().cmp(b.organisation_id()));
        let conn = match &source.sqlite_path {
            Some(path) if !source.dead_letter_orgs.is_empty() => Some(open_sqlite_readonly(path)?),
            _ => None,
        };
        let empty = OutboxConfigSnapshot::default();
        for ctx in sorted_orgs {
            let org = ctx.organisation_id();
            port.import_outbox_config(ctx, source.configs.get(org).unwrap_or(&empty))?;
            match conn.as_ref() {
                Some(conn) if source.dead_letter_orgs.contains(org) => {
                    import_org_dead_letters(conn, port, ctx, chunk_bytes, batch_rows)?;
                }
                _ => port.import_dead_letter_batch(ctx, None, &[], true)?,
            }
            let config = port.export_outbox_config(ctx)?;
            for row in &config.destinations {
                target_digest.push_destination(key, org, row)?;
            }
            if let Some(egress) = &config.egress_json {
                target_digest.push_egress(key, org, egress)?;
            }
            target_count = target_count.saturating_add(to_u64(config.row_count()));
            let dlq_count = export_org_dead_letters(
                port,
                ctx,
                org,
                key,
                &mut target_digest,
                chunk_bytes,
                batch_rows,
            )?;
            target_count = target_count.saturating_add(dlq_count);
        }
    }
    Ok(ParityRecord {
        item: OUTBOX_JOBS_FILE.to_string(),
        digest_algorithm: DigestAlgorithm::PerRunHmacSha256,
        source_count: source.source_count,
        target_count,
        source_digest: source.source_digest.clone(),
        target_digest: target_digest.finish(key),
    })
}

fn import_org_dead_letters(
    conn: &Connection,
    port: &dyn OutboxImportPort,
    ctx: &SingleCtx,
    chunk_bytes: usize,
    batch_rows: usize,
) -> Result<(), CodedError> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT item_id, entry_json, CAST(dead_lettered_at_secs AS TEXT)
             FROM \"{OUTBOX_DEAD_LETTER_TABLE}\" WHERE organisation_id = ?1 ORDER BY item_id"
        ))
        .map_err(migrate_sql_err)?;
    let org_str = ctx.organisation_id().as_str();
    let mut cursor = stmt
        .query(rusqlite::params![org_str])
        .map_err(migrate_sql_err)?;
    let mut after_item_id: Option<String> = None;
    let mut batch: Vec<OutboxDeadLetterRow> = Vec::new();
    let mut batch_bytes = 0usize;
    while let Some(row) = cursor.next().map_err(migrate_sql_err)? {
        let dlq_row = decode_dead_letter_row(org_str, row, 0)?;
        let row_bytes = dlq_row.entry_json.len();
        if !batch.is_empty()
            && (batch.len() >= batch_rows || batch_bytes.saturating_add(row_bytes) > chunk_bytes)
        {
            port.import_dead_letter_batch(ctx, after_item_id.as_deref(), &batch, false)?;
            after_item_id = batch.last().map(|r| r.item_id.clone());
            batch.clear();
            batch_bytes = 0;
        }
        batch_bytes = batch_bytes.saturating_add(row_bytes);
        batch.push(dlq_row);
    }
    port.import_dead_letter_batch(ctx, after_item_id.as_deref(), &batch, true)
}

fn export_org_dead_letters(
    port: &dyn OutboxImportPort,
    ctx: &SingleCtx,
    org: &OrgId,
    key: &[u8],
    digest: &mut OutboxStreamDigest,
    chunk_bytes: usize,
    batch_rows: usize,
) -> Result<u64, CodedError> {
    let mut count = 0u64;
    let mut after: Option<String> = None;
    loop {
        let page = port.export_dead_letter_batch(ctx, after.as_deref(), chunk_bytes, batch_rows)?;
        if page.is_empty() {
            break;
        }
        for row in &page {
            digest.push_dead_letter(key, org, row)?;
            count = count.saturating_add(1);
        }
        after = page.last().map(|r| r.item_id.clone());
    }
    Ok(count)
}

fn decode_dead_letter_row(
    org: &str,
    row: &rusqlite::Row<'_>,
    offset: usize,
) -> Result<OutboxDeadLetterRow, CodedError> {
    let item_id: String = row.get(offset).map_err(migrate_sql_err)?;
    let entry_json: String = row.get(offset.saturating_add(1)).map_err(migrate_sql_err)?;
    let at: String = row.get(offset.saturating_add(2)).map_err(migrate_sql_err)?;
    let dead_lettered_at_secs = at
        .parse()
        .map_err(|_| source_org_row(OUTBOX_DEAD_LETTER_TABLE, org, &item_id))?;
    Ok(OutboxDeadLetterRow {
        item_id,
        entry_json: Zeroizing::new(entry_json),
        dead_lettered_at_secs,
    })
}

/// A keyed digest of the JSON that ignores key order and whitespace.
fn json_digest(key: &[u8], json: &str) -> Result<String, CodedError> {
    let value: Value = serde_json::from_str(json)
        .map_err(|_| io_err("A copied outbox row is not valid JSON.".to_string()))?;
    Ok(hmac_sha256_hex(
        key,
        Zeroizing::new(sorted_keys(value).to_string()).as_bytes(),
    ))
}

pub(super) fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}
