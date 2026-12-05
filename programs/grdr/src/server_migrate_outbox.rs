// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The export outbox moves into the cluster's shared PostgreSQL outbox. Destinations, dead
//! letters and egress settings go through the outbox import port, which seals them under
//! the cluster's outbox key; the keystore secrets the destinations name are read with this
//! host's keystore and written into the cluster's.

use std::collections::BTreeMap;
use std::path::Path;

use grdr_crypto::{Sha256Hasher, sha256_hex};
use grdr_identity::keystore::OsKeystore;
use grdr_identity::secret_store::SecretStore;
use grdr_integrations::manifest::SecretRef;
use grdr_model::CodedError;
use grdr_ports::{
    OrgId, OutboxDeadLetterRow, OutboxDestinationRow, OutboxImportPort, OutboxSnapshot, SingleCtx,
};
use grdr_server_config::outbox_keystore::{
    KEYSTORE_ENTROPY, KEYSTORE_NAMESPACE, KEYSTORE_REF_STORE, keystore_key,
};
use grdr_server_config::state_layout::{OUTBOX_JOBS_FILE, OUTBOX_SECRETS_DIR};
use rusqlite::Connection;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::server_migrate::source::{
    SourceInventory, migrate_sql_err, open_sqlite_readonly, table_exists,
};
use crate::server_migrate::state::{ParityRecord, io_err, planned};
use crate::server_migrate::target::Targets;
use crate::server_migrate::{
    CODE_MIGRATE_INVALID_TARGET, CODE_MIGRATE_OUTBOX_SECRET, CODE_MIGRATE_SOURCE_INVALID,
    CODE_MIGRATE_TARGET_NOT_EMPTY,
};

/// A keystore secret a destination names, read from the embedded host's keystore.
struct KeystoreSecret {
    org: OrgId,
    key: String,
    value: Zeroizing<Vec<u8>>,
}

/// The embedded outbox's operator state, read and checked before anything moves.
#[derive(Default)]
pub(super) struct SourceOutbox {
    orgs: BTreeMap<OrgId, OutboxSnapshot>,
    secrets: Vec<KeystoreSecret>,
}

impl SourceOutbox {
    pub(super) fn is_empty(&self) -> bool {
        self.orgs.values().all(OutboxSnapshot::is_empty)
    }
}

/// Reads destinations, dead letters and egress settings, then every keystore secret the
/// destinations name. A secret this host's keystore cannot open refuses the migration.
pub(super) fn read_source(inventory: &SourceInventory) -> Result<SourceOutbox, CodedError> {
    let Some(path) = inventory.path_of(OUTBOX_JOBS_FILE) else {
        return Ok(SourceOutbox::default());
    };
    let conn = open_sqlite_readonly(path)?;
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
    let secrets = read_secrets(inventory.path_of(OUTBOX_SECRETS_DIR), &orgs)?;
    Ok(SourceOutbox { orgs, secrets })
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

fn read_secrets(
    root: Option<&Path>,
    orgs: &BTreeMap<OrgId, OutboxSnapshot>,
) -> Result<Vec<KeystoreSecret>, CodedError> {
    let mut wanted: BTreeMap<(OrgId, String), String> = BTreeMap::new();
    for (org, snapshot) in orgs {
        for row in &snapshot.destinations {
            let spec: Value = serde_json::from_str(&row.spec_json)
                .map_err(|_| source_row("outbox_destination", &row.destination_id))?;
            for secret_ref in SecretRef::all_in(&spec) {
                if secret_ref.store == KEYSTORE_REF_STORE {
                    wanted
                        .entry((org.clone(), secret_ref.key))
                        .or_insert_with(|| row.destination_id.clone());
                }
            }
        }
    }
    let mut secrets = Vec::with_capacity(wanted.len());
    for ((org, key), destination) in wanted {
        let value = load_source_secret(root, &keystore_key(&org, &key))
            .map_err(|detail| unopenable_secret(&destination, &key, &detail))?;
        let Some(value) = value else {
            return Err(unopenable_secret(
                &destination,
                &key,
                "this host's keystore holds no value for it",
            ));
        };
        secrets.push(KeystoreSecret { org, key, value });
    }
    Ok(secrets)
}

/// Reads one entry of the embedded keystore without changing the source directory.
#[cfg(windows)]
fn load_source_secret(
    root: Option<&Path>,
    name: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let root = root.ok_or_else(|| format!("the source has no {OUTBOX_SECRETS_DIR} directory"))?;
    grdr_identity::secret_store::DpapiSecretStore::open_readonly(root, KEYSTORE_ENTROPY.to_vec())
        .load_secret_readonly(name)
        .map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn load_source_secret(
    root: Option<&Path>,
    name: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let store = OsKeystore::open_platform(
        root.map(Path::to_path_buf),
        KEYSTORE_ENTROPY.to_vec(),
        KEYSTORE_NAMESPACE,
    )
    .map_err(|e| e.to_string())?;
    block_on(store.load_secret(name))?.map_err(|e| e.to_string())
}

/// The target's outbox import, required once the source outbox holds anything.
pub(super) fn target_port<'a>(
    targets: &'a Targets,
    source: &SourceOutbox,
) -> Result<Option<&'a dyn OutboxImportPort>, CodedError> {
    match (targets.outbox.as_deref(), source.is_empty()) {
        (Some(port), _) => Ok(Some(port)),
        (None, true) => Ok(None),
        (None, false) => Err(CodedError::new(
            CODE_MIGRATE_INVALID_TARGET,
            "The target has no outbox import for the embedded server's export settings.",
            "Pass --config with storage.outbox.key_file, or --outbox-key-file.",
        )),
    }
}

/// Refuses a target that already holds outbox state for an organisation being moved.
pub(super) fn ensure_target_empty(
    source: &SourceOutbox,
    port: Option<&dyn OutboxImportPort>,
) -> Result<(), CodedError> {
    let Some(port) = port else {
        return Ok(());
    };
    for org in source.orgs.keys() {
        if !port.export_outbox(&SingleCtx::new(org.clone()))?.is_empty() {
            return Err(CodedError::new(
                CODE_MIGRATE_TARGET_NOT_EMPTY,
                format!(
                    "The target outbox already holds export settings for organisation `{org}`."
                ),
                "Migrate into an empty database, or rerun with --resume if this migration wrote them.",
            ));
        }
    }
    Ok(())
}

/// Moves the outbox and its keystore secrets, or only counts and digests them when `port`
/// and `state_dir` are `None`.
pub(super) fn copy_outbox(
    source: &SourceOutbox,
    port: Option<&dyn OutboxImportPort>,
    state_dir: Option<&Path>,
) -> Result<Vec<ParityRecord>, CodedError> {
    let rows = copy_rows(source, port)?;
    let secrets = copy_secrets(source, state_dir)?;
    Ok(vec![rows, secrets])
}

fn copy_rows(
    source: &SourceOutbox,
    port: Option<&dyn OutboxImportPort>,
) -> Result<ParityRecord, CodedError> {
    let count = source.orgs.values().map(OutboxSnapshot::row_count).sum();
    let source_digest = digest_rows(source.orgs.iter())?;
    let Some(port) = port else {
        return Ok(planned(OUTBOX_JOBS_FILE, to_u64(count), source_digest));
    };
    let mut copied = BTreeMap::new();
    for (org, snapshot) in &source.orgs {
        let ctx = SingleCtx::new(org.clone());
        port.import_outbox(&ctx, snapshot)?;
        copied.insert(org.clone(), port.export_outbox(&ctx)?);
    }
    Ok(ParityRecord {
        item: OUTBOX_JOBS_FILE.to_string(),
        source_count: to_u64(count),
        target_count: to_u64(copied.values().map(OutboxSnapshot::row_count).sum()),
        source_digest,
        target_digest: digest_rows(copied.iter())?,
    })
}

fn copy_secrets(
    source: &SourceOutbox,
    state_dir: Option<&Path>,
) -> Result<ParityRecord, CodedError> {
    let source_digest = digest_secrets(source.secrets.iter().map(|s| (s, s.value.as_slice())));
    let count = to_u64(source.secrets.len());
    let Some(state_dir) = state_dir else {
        return Ok(planned(OUTBOX_SECRETS_DIR, count, source_digest));
    };
    let mut copied = Vec::with_capacity(source.secrets.len());
    if !source.secrets.is_empty() {
        let store = OsKeystore::open_platform(
            Some(state_dir.join(OUTBOX_SECRETS_DIR)),
            KEYSTORE_ENTROPY.to_vec(),
            KEYSTORE_NAMESPACE,
        )
        .map_err(|e| {
            io_err(format!(
                "The cluster's outbox keystore cannot be opened: {e}"
            ))
        })?;
        for secret in &source.secrets {
            let name = keystore_key(&secret.org, &secret.key);
            block_on(store.store_secret(&name, &secret.value))
                .and_then(|r| r.map_err(|e| e.to_string()))
                .map_err(|e| io_err(format!("Failed writing an outbox secret: {e}")))?;
            let read = block_on(store.load_secret(&name))
                .and_then(|r| r.map_err(|e| e.to_string()))
                .map_err(|e| io_err(format!("Failed re-reading an outbox secret: {e}")))?;
            if let Some(read) = read {
                copied.push((secret, read));
            }
        }
    }
    Ok(ParityRecord {
        item: OUTBOX_SECRETS_DIR.to_string(),
        source_count: count,
        target_count: to_u64(copied.len()),
        source_digest,
        target_digest: digest_secrets(copied.iter().map(|(s, v)| (*s, v.as_slice()))),
    })
}

/// A digest over every row that ignores how the stores order and format their JSON.
fn digest_rows<'a>(
    orgs: impl Iterator<Item = (&'a OrgId, &'a OutboxSnapshot)>,
) -> Result<String, CodedError> {
    let mut lines = Vec::new();
    for (org, snapshot) in orgs {
        for row in &snapshot.destinations {
            let digest = json_digest(&row.spec_json)?;
            lines.push(format!(
                "destination\0{org}\0{}\0{digest}",
                row.destination_id
            ));
        }
        for row in &snapshot.dead_letters {
            let digest = json_digest(&row.entry_json)?;
            lines.push(format!(
                "dead_letter\0{org}\0{}\0{}\0{digest}",
                row.item_id, row.dead_lettered_at_secs
            ));
        }
        if let Some(egress) = &snapshot.egress_json {
            lines.push(format!("egress\0{org}\0{}", json_digest(egress)?));
        }
    }
    Ok(digest_lines(lines))
}

fn digest_secrets<'a>(secrets: impl Iterator<Item = (&'a KeystoreSecret, &'a [u8])>) -> String {
    digest_lines(
        secrets
            .map(|(s, value)| format!("{}\0{}\0{}", s.org, s.key, sha256_hex(value)))
            .collect(),
    )
}

fn digest_lines(mut lines: Vec<String>) -> String {
    lines.sort();
    let mut hasher = Sha256Hasher::new();
    for line in &lines {
        hasher.update(sha256_hex(line.as_bytes()).as_bytes());
    }
    hasher.finalize_hex()
}

/// A digest of the JSON that ignores key order and whitespace.
fn json_digest(json: &str) -> Result<String, CodedError> {
    let value: Value = serde_json::from_str(json)
        .map_err(|_| io_err("An outbox row is not valid JSON.".to_string()))?;
    Ok(sha256_hex(Zeroizing::new(value.to_string()).as_bytes()))
}

fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, String> {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .map(|runtime| runtime.block_on(future))
        .map_err(|e| e.to_string())
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn unopenable_secret(destination: &str, key: &str, detail: &str) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_OUTBOX_SECRET,
        format!(
            "Export destination `{destination}` uses keystore secret `{key}`, which cannot be read: {detail}."
        ),
        "Run the migration on the host, and as the user, that ran the embedded server. If the secret was lost, provision it again on the embedded server, then retry.",
    )
}

fn source_row(table: &str, id: &str) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        format!("The export outbox row `{id}` in {table} cannot be read."),
        "Repair or delete the row on the embedded server, then retry.",
    )
}
