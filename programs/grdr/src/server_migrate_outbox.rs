// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The export outbox moves into the cluster's shared PostgreSQL outbox. Destinations, dead
//! letters and egress settings go through the outbox import port, which seals them under
//! the cluster's outbox key. Dead letters stream in bounded chunks rather than buffering
//! in memory. Queued exports, event feed records and subscriptions, and `keystore` secrets
//! cannot move, so each refuses the migration before anything is written.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use grdr_crypto::fill_random;
use grdr_egress::OrgEgressSettings;
use grdr_integrations::manifest::SecretRef;
use grdr_model::CodedError;
use grdr_ports::{
    OUTBOX_DESTINATION_TABLE, OUTBOX_EGRESS_TABLE, OrgId, OutboxConfigSnapshot,
    OutboxDestinationRow, OutboxImportPort, OutboxRowCount, SingleCtx, validate_destination_row,
};
use grdr_server_config::outbox_keystore::{
    ENV_REF_STORE, KEYSTORE_REF_STORE, OPENBAO_KV_MOUNT_ENV, OPENBAO_REF_STORE, OPENBAO_TOKEN_ENV,
    OPENBAO_URL_ENV, env_secret_name, keystore_key,
};
use grdr_server_config::outbox_queries::{
    FEED_DESTINATION_BACKLOG_SQL, PENDING_OUTBOX_JOBS_WHERE_SQL,
};
use grdr_server_config::outbox_sink::{
    FEED_STREAMS_POINTER, SIGNED_WEBHOOK_SINK_KIND, SINK_KIND_POINTER,
};
use grdr_server_config::state_layout::OUTBOX_JOBS_FILE;
use rusqlite::Connection;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::server_migrate::outbox_stream::{
    OutboxStreamDigest, stream_source_dead_letters, to_u64,
};
pub(super) use crate::server_migrate::outbox_stream::{copy_outbox, plan_outbox};
use crate::server_migrate::report::{DestinationSecretReport, InternalEgressReport};
use crate::server_migrate::source::{
    SourceInventory, migrate_sql_err, open_sqlite_readonly, table_exists,
};
use crate::server_migrate::state::io_err;
use crate::server_migrate::target::Targets;
use crate::server_migrate::{
    CODE_MIGRATE_INVALID_TARGET, CODE_MIGRATE_OUTBOX_FEED, CODE_MIGRATE_OUTBOX_QUEUED,
    CODE_MIGRATE_OUTBOX_SECRET, CODE_MIGRATE_SOURCE_INVALID, CODE_MIGRATE_TARGET_NOT_EMPTY,
};

const PARITY_KEY_BYTES: usize = 32;

/// The embedded outbox's operator state, checked and digest-summarised before anything moves.
pub(super) struct SourceOutbox {
    /// Path to `outbox-jobs.sqlite3` when present, for streaming dead letters on copy and
    /// triggering `--resume` cleanup when the source emptied.
    pub(super) sqlite_path: Option<PathBuf>,
    pub(super) configs: BTreeMap<OrgId, OutboxConfigSnapshot>,
    pub(super) dead_letter_orgs: BTreeSet<OrgId>,
    pub(super) source_count: u64,
    pub(super) source_digest: String,
    /// Keys this run's digests, so a printed digest says nothing about endpoint tokens.
    pub(super) parity_key: Zeroizing<[u8; PARITY_KEY_BYTES]>,
}

impl SourceOutbox {
    pub(super) fn is_empty(&self) -> bool {
        self.source_count == 0
    }

    /// The run must reach the target outbox: to seal rows, or on `--resume` to remove what an
    /// earlier attempt imported and the source no longer holds.
    pub(super) fn needs_import(&self, resume: bool) -> bool {
        !self.is_empty() || (resume && self.sqlite_path.is_some())
    }

    /// Organisations whose egress settings let destinations reach internal ranges.
    pub(super) fn internal_egress(&self) -> Vec<InternalEgressReport> {
        self.configs
            .iter()
            .filter_map(|(org, config)| {
                let egress =
                    serde_json::from_str::<OrgEgressSettings>(config.egress_json.as_deref()?)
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
        for (org, config) in &self.configs {
            for row in &config.destinations {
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

    /// Secret stores and cluster host environment variables needed by moved destinations.
    pub(super) fn destination_secrets(&self) -> Vec<DestinationSecretReport> {
        let mut reports = Vec::new();
        for (org, config) in &self.configs {
            for row in &config.destinations {
                let Ok(spec) = serde_json::from_str::<Value>(&row.spec_json) else {
                    continue;
                };
                let mut seen = BTreeSet::new();
                for secret in SecretRef::all_in(&spec) {
                    if !seen.insert((secret.store.clone(), secret.key.clone())) {
                        continue;
                    }
                    let (openbao_entry, env_vars) = match secret.store.as_str() {
                        ENV_REF_STORE => (None, vec![env_secret_name(org, &secret.key)]),
                        OPENBAO_REF_STORE => (
                            Some(keystore_key(org, &secret.key)),
                            vec![
                                OPENBAO_URL_ENV.to_owned(),
                                OPENBAO_TOKEN_ENV.to_owned(),
                                OPENBAO_KV_MOUNT_ENV.to_owned(),
                            ],
                        ),
                        _ => (None, Vec::new()),
                    };
                    reports.push(DestinationSecretReport {
                        organisation: org.as_str().to_owned(),
                        destination: row.destination_id.clone(),
                        store: secret.store,
                        key: secret.key,
                        openbao_entry,
                        env_vars,
                    });
                }
            }
        }
        reports
    }
}

/// Reads bounded outbox config and streams dead letters to compute the keyed source digest.
/// Refuses queued exports, invalid rows, unreadable egress settings, `keystore` secrets,
/// and event feed records or subscriptions.
pub(super) fn read_source(inventory: &SourceInventory) -> Result<SourceOutbox, CodedError> {
    let mut parity_key = Zeroizing::new([0_u8; PARITY_KEY_BYTES]);
    fill_random(parity_key.as_mut())
        .map_err(|e| io_err(format!("Could not generate a digest key: {e}")))?;
    let mut digest = OutboxStreamDigest::new();
    let Some(path) = inventory.path_of(OUTBOX_JOBS_FILE) else {
        return Ok(SourceOutbox {
            sqlite_path: None,
            configs: BTreeMap::new(),
            dead_letter_orgs: BTreeSet::new(),
            source_count: 0,
            source_digest: digest.finish(parity_key.as_slice()),
            parity_key,
        });
    };
    let conn = open_sqlite_readonly(path)?;
    refuse_queued_exports(&conn)?;
    let mut configs: BTreeMap<OrgId, OutboxConfigSnapshot> = BTreeMap::new();
    for (org, destination_id, [spec_json]) in
        rows::<1>(&conn, OUTBOX_DESTINATION_TABLE, "destination_id, spec_json")?
    {
        let row = OutboxDestinationRow {
            destination_id,
            spec_json: Zeroizing::new(spec_json),
        };
        validate_destination_row(&row).map_err(|bad| source_row_for_invalid(&org, &bad))?;
        digest.push_destination(parity_key.as_slice(), &org, &row)?;
        configs.entry(org).or_default().destinations.push(row);
    }
    for (org, egress_json, []) in rows::<0>(&conn, OUTBOX_EGRESS_TABLE, "settings_json")? {
        serde_json::from_str::<OrgEgressSettings>(&egress_json)
            .map_err(|_| source_row(OUTBOX_EGRESS_TABLE, org.as_str()))?;
        digest.push_egress(parity_key.as_slice(), &org, &egress_json)?;
        configs.entry(org).or_default().egress_json = Some(egress_json);
    }
    for (org, config) in &configs {
        config
            .validate()
            .map_err(|row| source_row_for_invalid(org, &row))?;
        refuse_keystore_refs(org, config)?;
    }
    let mut dead_letter_orgs = BTreeSet::new();
    let dlq_count = stream_source_dead_letters(
        &conn,
        parity_key.as_slice(),
        &mut digest,
        &mut dead_letter_orgs,
    )?;
    refuse_feed(&conn, &configs)?;
    let config_count = to_u64(configs.values().map(OutboxConfigSnapshot::row_count).sum());
    Ok(SourceOutbox {
        sqlite_path: Some(path.to_path_buf()),
        configs,
        dead_letter_orgs,
        source_count: config_count.saturating_add(dlq_count),
        source_digest: digest.finish(parity_key.as_slice()),
        parity_key,
    })
}

/// A queued export lives in the embedded job journal, which a cluster does not read, so it
/// would be lost.
fn refuse_queued_exports(conn: &Connection) -> Result<(), CodedError> {
    if !table_exists(conn, "job")? {
        return Ok(());
    }
    let sql = format!(
        "SELECT organisation_id, COUNT(*) FROM job
         WHERE {PENDING_OUTBOX_JOBS_WHERE_SQL}
         GROUP BY organisation_id ORDER BY organisation_id"
    );
    let mut stmt = conn.prepare(&sql).map_err(migrate_sql_err)?;
    let queued = stmt
        .query_map([], |row| {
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
pub(super) fn refuse_feed(
    conn: &Connection,
    configs: &BTreeMap<OrgId, OutboxConfigSnapshot>,
) -> Result<(), CodedError> {
    let mut subscribed = Vec::new();
    let mut waiting = Vec::new();
    for (org, config) in configs {
        for row in &config.destinations {
            let spec = parse_destination_spec(org, row)?;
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
        FEED_DESTINATION_BACKLOG_SQL,
        rusqlite::params![org.as_str(), destination_id],
        |row| row.get(0),
    )
    .map_err(migrate_sql_err)
}

/// A `keystore` secret is sealed to this host and account, so no cluster server can read
/// it; the destination has to name a store the cluster shares first.
pub(super) fn refuse_keystore_refs(
    org: &OrgId,
    config: &OutboxConfigSnapshot,
) -> Result<(), CodedError> {
    for row in &config.destinations {
        let spec = parse_destination_spec(org, row)?;
        if let Some(reference) = SecretRef::all_in(&spec)
            .into_iter()
            .find(|reference| reference.store == KEYSTORE_REF_STORE)
        {
            return Err(CodedError::new(
                CODE_MIGRATE_OUTBOX_SECRET,
                format!(
                    "Export destination `{}` keeps secret `{}` in this host's keystore, which cluster servers cannot read.",
                    row.destination_id, reference.key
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
        let (Some(org_raw), Some(first)) = (values.next(), values.next()) else {
            return Err(source_row(table, ""));
        };
        let bad_row = || {
            if N == 0 {
                source_row(table, &org_raw)
            } else {
                source_org_row(table, &org_raw, &first)
            }
        };
        let org = OrgId::new(org_raw.as_str()).map_err(|_| bad_row())?;
        let rest: Vec<String> = values.collect();
        let rest = match <[String; N]>::try_from(rest) {
            Ok(rest) => rest,
            Err(_) => return Err(bad_row()),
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
    for org in source.configs.keys().chain(&source.dead_letter_orgs) {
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

fn parse_destination_spec(org: &OrgId, row: &OutboxDestinationRow) -> Result<Value, CodedError> {
    serde_json::from_str(&row.spec_json)
        .map_err(|_| source_org_row(OUTBOX_DESTINATION_TABLE, org.as_str(), &row.destination_id))
}

fn source_row_for_invalid(org: &OrgId, row: &grdr_ports::InvalidOutboxRow) -> CodedError {
    if row.table == OUTBOX_EGRESS_TABLE {
        source_row(row.table, org.as_str())
    } else {
        source_org_row(row.table, org.as_str(), &row.id)
    }
}

pub(super) fn source_org_row(table: &str, org: &str, id: &str) -> CodedError {
    source_row(table, &format!("{org}/{id}"))
}

pub(super) fn source_row(table: &str, id: &str) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        format!("The export outbox row `{id}` in {table} cannot be read."),
        "Repair or delete the row on the embedded server, then retry.",
    )
}
