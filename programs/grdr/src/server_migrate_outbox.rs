// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The export outbox moves into the cluster's shared PostgreSQL outbox. Destinations, dead
//! letters and egress settings go through the outbox import port, which seals them under
//! the cluster's outbox key. Queued exports, event feed records and subscriptions, and
//! `keystore` secrets cannot move, so each refuses the migration before anything is written.

use std::collections::BTreeMap;

use grdr_crypto::{fill_random, hmac_sha256_hex, sha256_hex};
use grdr_egress::OrgEgressSettings;
use grdr_integrations::manifest::SecretRef;
use grdr_model::CodedError;
use grdr_ports::{
    OUTBOX_EGRESS_TABLE, OrgId, OutboxDeadLetterRow, OutboxDestinationRow, OutboxImportPort,
    OutboxRowCount,
};
use grdr_ports::{OutboxSnapshot, SingleCtx};
use grdr_rel_postgres::OUTBOX_JOB_KIND;
use grdr_server_config::outbox_keystore::KEYSTORE_REF_STORE;
use grdr_server_config::outbox_sink::{
    FEED_STREAMS_POINTER, SIGNED_WEBHOOK_SINK_KIND, SINK_KIND_POINTER,
};
use grdr_server_config::state_layout::OUTBOX_JOBS_FILE;
use rusqlite::Connection;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::server_migrate::report::InternalEgressReport;
use crate::server_migrate::source::{
    SourceInventory, migrate_sql_err, open_sqlite_readonly, table_exists,
};
use crate::server_migrate::state::{ParityRecord, io_err, planned};
use crate::server_migrate::target::Targets;
use crate::server_migrate::{
    CODE_MIGRATE_INVALID_TARGET, CODE_MIGRATE_OUTBOX_FEED, CODE_MIGRATE_OUTBOX_QUEUED,
    CODE_MIGRATE_OUTBOX_SECRET, CODE_MIGRATE_SOURCE_INVALID, CODE_MIGRATE_TARGET_NOT_EMPTY,
};

const PARITY_KEY_BYTES: usize = 32;

/// The embedded outbox's operator state, read and checked before anything moves.
pub(super) struct SourceOutbox {
    /// The source has an outbox file, so an earlier run may have imported from it.
    present: bool,
    orgs: BTreeMap<OrgId, OutboxSnapshot>,
    /// Keys this run's digests, so a printed digest says nothing about endpoint tokens.
    parity_key: Zeroizing<[u8; PARITY_KEY_BYTES]>,
}

impl SourceOutbox {
    pub(super) fn is_empty(&self) -> bool {
        self.orgs.values().all(OutboxSnapshot::is_empty)
    }

    /// The run must reach the target outbox: to seal rows, or on `--resume` to remove what an
    /// earlier attempt imported and the source no longer holds.
    pub(super) fn needs_import(&self, resume: bool) -> bool {
        !self.is_empty() || (resume && self.present)
    }

    /// Organisations whose egress settings let destinations reach internal ranges.
    pub(super) fn internal_egress(&self) -> Vec<InternalEgressReport> {
        self.orgs
            .iter()
            .filter_map(|(org, snapshot)| {
                let egress =
                    serde_json::from_str::<OrgEgressSettings>(snapshot.egress_json.as_deref()?)
                        .ok()?;
                (!egress.allowed_internal_ranges.is_empty()).then(|| InternalEgressReport {
                    organisation: org.as_str().to_owned(),
                    ranges: egress.allowed_internal_ranges,
                })
            })
            .collect()
    }

    /// Signed-webhook destinations, as `organisation/destination`.
    pub(super) fn signed_webhooks(&self) -> Vec<String> {
        let mut found = Vec::new();
        for (org, snapshot) in &self.orgs {
            for row in &snapshot.destinations {
                let kind = serde_json::from_str::<Value>(&row.spec_json)
                    .ok()
                    .and_then(|spec| {
                        spec.pointer(SINK_KIND_POINTER)
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    });
                if kind.as_deref() == Some(SIGNED_WEBHOOK_SINK_KIND) {
                    found.push(format!("{org}/{}", row.destination_id));
                }
            }
        }
        found
    }
}

/// Reads destinations, dead letters and egress settings. Refuses queued exports, a row the
/// import cannot take, egress settings a server cannot read, a destination naming a
/// `keystore` secret, and event feed records or subscriptions.
pub(super) fn read_source(inventory: &SourceInventory) -> Result<SourceOutbox, CodedError> {
    let mut parity_key = Zeroizing::new([0_u8; PARITY_KEY_BYTES]);
    fill_random(parity_key.as_mut())
        .map_err(|e| io_err(format!("Could not generate a digest key: {e}")))?;
    let Some(path) = inventory.path_of(OUTBOX_JOBS_FILE) else {
        return Ok(SourceOutbox {
            present: false,
            orgs: BTreeMap::new(),
            parity_key,
        });
    };
    let conn = open_sqlite_readonly(path)?;
    refuse_queued_exports(&conn)?;
    let mut orgs: BTreeMap<OrgId, OutboxSnapshot> = BTreeMap::new();
    for (org, destination_id, [spec_json]) in
        rows::<1>(&conn, "outbox_destination", "destination_id, spec_json")?
    {
        orgs.entry(org)
            .or_default()
            .destinations
            .push(OutboxDestinationRow {
                destination_id,
                spec_json: Zeroizing::new(spec_json),
            });
    }
    for (org, item, [entry_json, at]) in rows::<2>(
        &conn,
        "outbox_dlq",
        "item_id, entry_json, CAST(dead_lettered_at_secs AS TEXT)",
    )? {
        let dead_lettered_at_secs = at.parse().map_err(|_| source_row("outbox_dlq", &item))?;
        orgs.entry(org)
            .or_default()
            .dead_letters
            .push(OutboxDeadLetterRow {
                item_id: item,
                entry_json: Zeroizing::new(entry_json),
                dead_lettered_at_secs,
            });
    }
    for (org, json, []) in rows::<0>(&conn, "outbox_org_egress", "settings_json")? {
        orgs.entry(org).or_default().egress_json = Some(json);
    }
    for (org, snapshot) in &orgs {
        snapshot
            .validate()
            .map_err(|row| source_row(row.table, &format!("{org}/{}", row.id)))?;
        if let Some(egress) = &snapshot.egress_json {
            serde_json::from_str::<OrgEgressSettings>(egress)
                .map_err(|_| source_row(OUTBOX_EGRESS_TABLE, org.as_str()))?;
        }
        refuse_keystore_refs(snapshot)?;
    }
    refuse_feed(&conn, &orgs)?;
    Ok(SourceOutbox {
        present: true,
        orgs,
        parity_key,
    })
}

/// A queued export lives in the embedded job journal, which a cluster does not read, so it
/// would be lost.
fn refuse_queued_exports(conn: &Connection) -> Result<(), CodedError> {
    if !table_exists(conn, "job")? {
        return Ok(());
    }
    let mut stmt = conn
        .prepare(
            "SELECT organisation_id, COUNT(*) FROM job
             WHERE kind LIKE ?1 AND status_tag IN ('queued', 'running')
             GROUP BY organisation_id ORDER BY organisation_id",
        )
        .map_err(migrate_sql_err)?;
    let queued = stmt
        .query_map([format!("{OUTBOX_JOB_KIND}.%")], |row| {
            Ok(format!(
                "{}: {}",
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?
            ))
        })
        .map_err(migrate_sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(migrate_sql_err)?;
    if queued.is_empty() {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_MIGRATE_OUTBOX_QUEUED,
        format!(
            "The embedded server still has exports waiting to be delivered ({}); the cluster cannot take them over.",
            queued.join(", ")
        ),
        "Start the embedded server and let it deliver them (resume any paused destination); exports that keep failing become dead letters, which move. Then stop it and retry.",
    ))
}

/// The cluster's shared outbox keeps no event feed: a subscribed destination would stop
/// exporting its feed there, and records still waiting for it would be lost. Waiting records
/// are refused first, so they are delivered before the subscription is removed.
fn refuse_feed(
    conn: &Connection,
    orgs: &BTreeMap<OrgId, OutboxSnapshot>,
) -> Result<(), CodedError> {
    let mut subscribed = Vec::new();
    let mut waiting = Vec::new();
    for (org, snapshot) in orgs {
        for row in &snapshot.destinations {
            let spec: Value = serde_json::from_str(&row.spec_json)
                .map_err(|_| source_row("outbox_destination", &row.destination_id))?;
            let has_streams = spec
                .pointer(FEED_STREAMS_POINTER)
                .and_then(Value::as_array)
                .is_some_and(|streams| !streams.is_empty());
            if !has_streams {
                continue;
            }
            let name = format!("{org}/{}", row.destination_id);
            let backlog = feed_backlog(conn, org, &row.destination_id)?;
            if backlog > 0 {
                waiting.push(format!("{name}: {backlog}"));
            }
            subscribed.push(name);
        }
    }
    if !waiting.is_empty() {
        return Err(CodedError::new(
            CODE_MIGRATE_OUTBOX_QUEUED,
            format!(
                "The embedded server still has event feed records waiting for export destinations ({}); the cluster cannot take them over.",
                waiting.join(", ")
            ),
            "Start the embedded server, resume any paused destination and let it deliver them, then stop it and retry.",
        ));
    }
    if subscribed.is_empty() {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_MIGRATE_OUTBOX_FEED,
        format!(
            "Export destinations {} subscribe to the live event feed, which cluster servers do not serve.",
            subscribed.join(", ")
        ),
        "On the embedded server, remove the feed streams from those destinations or delete them, then retry.",
    ))
}

/// Feed records past the destination's cursor. A destination with no cursor starts at the
/// end of the log, so nothing waits for it.
fn feed_backlog(conn: &Connection, org: &OrgId, destination_id: &str) -> Result<i64, CodedError> {
    if !table_exists(conn, "feed_log")? || !table_exists(conn, "feed_cursor")? {
        return Ok(0);
    }
    conn.query_row(
        "SELECT COUNT(*) FROM feed_log JOIN feed_cursor
           ON feed_cursor.organisation_id = feed_log.organisation_id
         WHERE feed_cursor.organisation_id = ?1 AND feed_cursor.destination_id = ?2
           AND feed_log.seq > feed_cursor.high_water_seq",
        rusqlite::params![org.as_str(), destination_id],
        |row| row.get(0),
    )
    .map_err(migrate_sql_err)
}

/// A `keystore` secret is sealed to this host and account, so no cluster server can read
/// it; the destination has to name a store the cluster shares first.
fn refuse_keystore_refs(snapshot: &OutboxSnapshot) -> Result<(), CodedError> {
    for row in &snapshot.destinations {
        let spec: Value = serde_json::from_str(&row.spec_json)
            .map_err(|_| source_row("outbox_destination", &row.destination_id))?;
        if let Some(secret) = SecretRef::all_in(&spec)
            .into_iter()
            .find(|secret| secret.store == KEYSTORE_REF_STORE)
        {
            return Err(CodedError::new(
                CODE_MIGRATE_OUTBOX_SECRET,
                format!(
                    "Export destination `{}` keeps secret `{}` in this host's keystore, which cluster servers cannot read.",
                    row.destination_id, secret.key
                ),
                "On the embedded server, store the secret in OpenBao (`openbao`) or the environment (`env`) and point the destination at it, then retry.",
            ));
        }
    }
    Ok(())
}

/// Rows of `table` with their organisation, the first selected column, and the `N` columns
/// after it. A missing table has no rows.
fn rows<const N: usize>(
    conn: &Connection,
    table: &str,
    columns: &str,
) -> Result<Vec<(OrgId, String, [String; N])>, CodedError> {
    if !table_exists(conn, table)? {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(&format!(
            "SELECT organisation_id, {columns} FROM \"{table}\" ORDER BY 1, 2"
        ))
        .map_err(migrate_sql_err)?;
    let mut out = Vec::new();
    let mut cursor = stmt.query([]).map_err(migrate_sql_err)?;
    while let Some(row) = cursor.next().map_err(migrate_sql_err)? {
        let mut values = Vec::with_capacity(N.saturating_add(2));
        for index in 0..N.saturating_add(2) {
            values.push(row.get::<_, String>(index).map_err(migrate_sql_err)?);
        }
        let mut values = values.into_iter();
        let (Some(org), Some(first)) = (values.next(), values.next()) else {
            return Err(source_row(table, ""));
        };
        let org = OrgId::new(org).map_err(|_| source_row(table, &first))?;
        let rest: Vec<String> = values.collect();
        let rest = match <[String; N]>::try_from(rest) {
            Ok(rest) => rest,
            Err(_) => return Err(source_row(table, &first)),
        };
        out.push((org, first, rest));
    }
    Ok(out)
}

/// Refuses outbox rows for an organisation the relational store does not hold, so the
/// import never writes outside the organisations this run marks.
pub(super) fn check_organisations(
    source: &SourceOutbox,
    orgs: &[SingleCtx],
) -> Result<(), CodedError> {
    for org in source.orgs.keys() {
        if !orgs.iter().any(|ctx| ctx.organisation_id() == org) {
            return Err(CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!(
                    "The export outbox holds settings for organisation `{org}`, which the embedded server does not hold."
                ),
                "Delete that organisation's export destinations and dead letters on the embedded server, then retry.",
            ));
        }
    }
    Ok(())
}

/// The run needs the cluster's outbox key and was not given it.
pub(super) fn missing_key(source: &SourceOutbox) -> CodedError {
    let message = if source.is_empty() {
        "A resumed migration removes export settings an earlier attempt imported and the embedded server no longer holds, and needs the cluster's outbox key to reach them."
    } else {
        "The embedded server has export destinations, dead letters or egress settings, and the migration needs the cluster's outbox key to seal them."
    };
    CodedError::new(
        CODE_MIGRATE_INVALID_TARGET,
        message,
        "Pass --config with storage.outbox.key_file, or --outbox-key-file.",
    )
}

/// The target's outbox import, which a `required` run cannot do without.
pub(super) fn target_port(
    targets: &Targets,
    required: bool,
) -> Result<Option<&dyn OutboxImportPort>, CodedError> {
    match (targets.outbox.as_deref(), required) {
        (Some(port), _) => Ok(Some(port)),
        (None, false) => Ok(None),
        (None, true) => Err(CodedError::new(
            CODE_MIGRATE_INVALID_TARGET,
            "The target has no outbox import for the embedded server's export settings.",
            "Pass --config with storage.outbox.key_file, or --outbox-key-file.",
        )),
    }
}

/// Refuses a target that already holds outbox rows for `org`. The import makes every
/// migrated organisation's outbox equal the source, so it would replace them, and a run with
/// nothing to import would hand the cluster destinations the embedded server never had.
pub(super) fn ensure_org_empty(
    rows: &dyn OutboxRowCount,
    org: &SingleCtx,
) -> Result<(), CodedError> {
    if rows.count_outbox_rows(org)? == 0 {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_MIGRATE_TARGET_NOT_EMPTY,
        format!(
            "The target outbox already holds export settings for organisation `{}`.",
            org.organisation_id()
        ),
        "Migrate into an empty database, or rerun with --resume if this migration wrote them.",
    ))
}

/// Counts and digests the outbox without writing it.
pub(super) fn plan_outbox(source: &SourceOutbox) -> Result<ParityRecord, CodedError> {
    Ok(planned(
        OUTBOX_JOBS_FILE,
        source_count(source),
        digest_rows(source.parity_key.as_slice(), source.orgs.iter())?,
    ))
}

/// Makes every migrated organisation's outbox equal the source through `port`, empty for an
/// organisation the source holds nothing for, so a resumed run also removes what an earlier
/// attempt imported. Parity reads every organisation back.
pub(super) fn copy_outbox(
    source: &SourceOutbox,
    port: Option<&dyn OutboxImportPort>,
    orgs: &[SingleCtx],
) -> Result<ParityRecord, CodedError> {
    let mut copied = BTreeMap::new();
    if let Some(port) = port {
        let empty = OutboxSnapshot::default();
        for ctx in orgs {
            let org = ctx.organisation_id();
            port.import_outbox(ctx, source.orgs.get(org).unwrap_or(&empty))?;
            copied.insert(org.clone(), port.export_outbox(ctx)?);
        }
    }
    Ok(ParityRecord {
        item: OUTBOX_JOBS_FILE.to_string(),
        source_count: source_count(source),
        target_count: to_u64(copied.values().map(OutboxSnapshot::row_count).sum()),
        source_digest: digest_rows(source.parity_key.as_slice(), source.orgs.iter())?,
        target_digest: digest_rows(source.parity_key.as_slice(), copied.iter())?,
    })
}

fn source_count(source: &SourceOutbox) -> u64 {
    to_u64(source.orgs.values().map(OutboxSnapshot::row_count).sum())
}

/// A keyed digest over every row that ignores how the stores order and format their JSON.
fn digest_rows<'a>(
    key: &[u8],
    orgs: impl Iterator<Item = (&'a OrgId, &'a OutboxSnapshot)>,
) -> Result<String, CodedError> {
    let mut lines = Vec::new();
    for (org, snapshot) in orgs {
        for row in &snapshot.destinations {
            let digest = json_digest(key, &row.spec_json)?;
            lines.push(format!(
                "destination\0{org}\0{}\0{digest}",
                row.destination_id
            ));
        }
        for row in &snapshot.dead_letters {
            let digest = json_digest(key, &row.entry_json)?;
            lines.push(format!(
                "dead_letter\0{org}\0{}\0{}\0{digest}",
                row.item_id, row.dead_lettered_at_secs
            ));
        }
        if let Some(egress) = &snapshot.egress_json {
            lines.push(format!("egress\0{org}\0{}", json_digest(key, egress)?));
        }
    }
    lines.sort();
    let mut joined = String::new();
    for line in &lines {
        joined.push_str(&sha256_hex(line.as_bytes()));
    }
    Ok(hmac_sha256_hex(key, joined.as_bytes()))
}

/// A keyed digest of the JSON that ignores key order and whitespace.
fn json_digest(key: &[u8], json: &str) -> Result<String, CodedError> {
    let value: Value = serde_json::from_str(json)
        .map_err(|_| io_err("A copied outbox row is not valid JSON.".to_string()))?;
    Ok(hmac_sha256_hex(
        key,
        Zeroizing::new(value.to_string()).as_bytes(),
    ))
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn source_row(table: &str, id: &str) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        format!("The export outbox row `{id}` in {table} cannot be read."),
        "Repair or delete the row on the embedded server, then retry.",
    )
}
