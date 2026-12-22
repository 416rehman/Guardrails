// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Moves the embedded organisation directory into the cluster's PostgreSQL directory, which
//! a cluster server reads through its separate operator role.

use std::path::Path;

use grdr_crypto::sha256_hex;
use grdr_model::CodedError;
use grdr_ports::{OperatorKvRepo, OrgId};
use grdr_rel_postgres::PostgresOrganisationDirectory;

use crate::server_migrate::copy::RowLedger;
use crate::server_migrate::source::{migrate_sql_err, open_sqlite_readonly};
use crate::server_migrate::{CODE_MIGRATE_SOURCE_INVALID, CODE_MIGRATE_TARGET_NOT_EMPTY};

const PARITY_ITEM: &str = "organisation";

/// The cluster's organisation directory and the operator realm beside it.
pub(super) trait DirectoryTarget: OperatorKvRepo + Send + Sync {
    fn initial(&self) -> Result<Option<String>, CodedError>;
    fn record(&self, org: &OrgId) -> Result<Option<String>, CodedError>;
    fn bootstrap(&self, org: &OrgId, record: &str) -> Result<(), CodedError>;
    fn insert(&self, org: &OrgId, record: &str) -> Result<(), CodedError>;
}

/// One organisation record as the embedded server stored it.
pub(super) struct SourceOrganisation {
    id: OrgId,
    /// The organisation the server created at first start.
    pub(super) initial: bool,
    record: String,
}

impl SourceOrganisation {
    pub(super) fn id(&self) -> &OrgId {
        &self.id
    }
}

impl DirectoryTarget for PostgresOrganisationDirectory {
    fn initial(&self) -> Result<Option<String>, CodedError> {
        PostgresOrganisationDirectory::initial(self)
    }

    fn record(&self, org: &OrgId) -> Result<Option<String>, CodedError> {
        PostgresOrganisationDirectory::record(self, org)
    }

    fn bootstrap(&self, org: &OrgId, record: &str) -> Result<(), CodedError> {
        PostgresOrganisationDirectory::bootstrap(self, org, record)
    }

    fn insert(&self, org: &OrgId, record: &str) -> Result<(), CodedError> {
        PostgresOrganisationDirectory::insert(self, org, record)
    }
}

/// The embedded directory's records, or none when the source has no directory file.
pub(super) fn read_source(path: Option<&Path>) -> Result<Vec<SourceOrganisation>, CodedError> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let conn = open_sqlite_readonly(path)?;
    let mut stmt = conn
        .prepare(
            "SELECT organisation_id, initial IS NOT NULL, record FROM organisation ORDER BY organisation_id",
        )
        .map_err(migrate_sql_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?, r.get(2)?))
        })
        .map_err(migrate_sql_err)?;
    let mut out = Vec::new();
    for row in rows {
        let (id, initial, record) = row.map_err(migrate_sql_err)?;
        out.push(SourceOrganisation {
            id: OrgId::new(id)?,
            initial,
            record,
        });
    }
    Ok(out)
}

/// Refuses relational rows whose organisation the directory does not hold: a cluster would
/// start without that organisation and the rows would belong to no one.
pub(super) fn check_covers(
    source: &[SourceOrganisation],
    row_owners: &[OrgId],
) -> Result<(), CodedError> {
    let orphaned: Vec<&str> = row_owners
        .iter()
        .filter(|owner| !source.iter().any(|org| &org.id == *owner))
        .map(OrgId::as_str)
        .collect();
    if orphaned.is_empty() {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        format!(
            "The relational store holds rows for organisations the organisation directory does not list: {}.",
            orphaned.join(", ")
        ),
        "Point --from-data-dir at the stopped embedded server's data directory, with its organisation.sqlite3.",
    ))
}

/// Refuses a target directory another installation already started.
pub(super) fn ensure_target_free(
    dst: &dyn DirectoryTarget,
    source: &[SourceOrganisation],
) -> Result<(), CodedError> {
    let Some(initial) = source.iter().find(|org| org.initial) else {
        return Ok(());
    };
    if dst.initial()?.is_none() || dst.record(&initial.id)?.is_some() {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_MIGRATE_TARGET_NOT_EMPTY,
        format!(
            "The target's organisation directory already belongs to another installation, so organisation `{}` cannot become its first organisation.",
            initial.id.as_str()
        ),
        "Migrate into an empty database.",
    ))
}

/// Writes every record the target lacks, then adds source and target digests to `ledger`.
pub(super) fn copy(
    source: &[SourceOrganisation],
    dst: Option<&dyn DirectoryTarget>,
    ledger: &mut RowLedger,
) -> Result<(), CodedError> {
    let mut source_rows = Vec::new();
    let mut target_rows = Vec::new();
    for org in source {
        source_rows.push(row_digest(&org.id, &org.record));
        let Some(dst) = dst else {
            continue;
        };
        if dst.record(&org.id)?.is_none() {
            if org.initial {
                dst.bootstrap(&org.id, &org.record)?;
            } else {
                dst.insert(&org.id, &org.record)?;
            }
        }
        if let Some(record) = dst.record(&org.id)? {
            target_rows.push(row_digest(&org.id, &record));
        }
    }
    ledger.add(PARITY_ITEM, source_rows, target_rows);
    Ok(())
}

fn row_digest(org: &OrgId, record: &str) -> String {
    sha256_hex(format!("{}\u{1f}{record}", org.as_str()).as_bytes())
}
