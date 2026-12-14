// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use grdr_model::{CodedError, error::CODE_STORE_IO};
use grdr_ports::{CODE_TENANT_INVALID_ID, CODE_TENANT_SCOPE_MISMATCH, OrgId};
pub(crate) use grdr_proto::api::operator_organisation::OrganisationState;
use grdr_rel_postgres::{PostgresConfig, PostgresOrganisationDirectory};
use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::StoreData;

pub(crate) const CODE_ORGANISATION_SHRED_EARLY: &str = "GRDR-ORG-0001";
pub(crate) const CODE_ORGANISATION_HELD: &str = "GRDR-ORG-0002";
pub(crate) const CODE_ORGANISATION_CONFIRMATION: &str = "GRDR-ORG-0003";
pub(crate) const CODE_ORGANISATION_SECOND_OPERATOR: &str = "GRDR-ORG-0004";
pub(crate) const CODE_ORGANISATION_DEFERRED: &str = "GRDR-ORG-0005";
/// What deleting an organisation leaves behind, told to the operator who deletes it.
pub(crate) const BACKUP_LIMITATION: &str = "Rows are deleted, not crypto-shredded (#143): \
     deleted PostgreSQL tuples remain in the table heap until VACUUM, and \
     database backups, WAL archives and point-in-time recovery keep prior blocks until they expire.";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OwnerOfRecord {
    Customer,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Organisation {
    pub id: OrgId,
    pub name: String,
    pub owner: OwnerOfRecord,
    pub state: OrganisationState,
    pub created_by: String,
    pub created_at: Timestamp,
    pub lifecycle_audit: Vec<LifecycleAudit>,
    #[serde(default)]
    pub deletion: Option<PendingDeletion>,
    #[serde(default)]
    pub deletion_proposal: Option<DeletionProposal>,
    /// The client request that created the organisation, so a retried create returns it.
    #[serde(default)]
    pub request_id: Option<String>,
}

/// A deletion the owner can still export from and cancel until `shred_after` (design 21 s13).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct PendingDeletion {
    pub requested_by: String,
    pub requested_at: Timestamp,
    pub shred_after: Timestamp,
    pub resume_state: OrganisationState,
}

/// A deletion one operator asked for, waiting for a second operator (design 32).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct DeletionProposal {
    pub proposed_by: String,
    pub proposed_at: Timestamp,
}

/// `now` is the database clock, so every replica decides by the same time.
#[derive(Clone, Copy, Debug)]
pub(crate) enum LifecycleChange {
    Suspend,
    Resume,
    ProposeDeletion {
        now: Timestamp,
    },
    RequestDeletion {
        shred_after: Timestamp,
        quorum: DeletionQuorum,
    },
    CancelDeletion {
        now: Timestamp,
    },
    Shred {
        now: Timestamp,
    },
}

/// How many operators a deletion needs. With `Two`, the request must confirm a proposal a
/// different operator made after `proposed_since`; the directory's compare-and-set checks it
/// against the record it replaces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeletionQuorum {
    One,
    Two { proposed_since: Timestamp },
}

/// What a lifecycle change did: only a `Changed` organisation is audited and announced.
pub(crate) enum LifecycleOutcome {
    Changed(Organisation),
    Unchanged(Organisation),
}

/// Where the bootstrap organisation name may come from when none is configured.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BootstrapNaming {
    ConfiguredOnly,
    MachineNameFallback,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct LifecycleAudit {
    pub actor: String,
    pub state: OrganisationState,
    pub time: Timestamp,
}

pub(crate) struct OrganisationDirectory {
    pub(super) backend: DirectoryBackend,
    pub(super) copy: std::sync::RwLock<Option<TenancyCopy>>,
    /// Bumped whenever this replica drops the copy, so a read that started earlier is discarded.
    pub(super) generation: std::sync::atomic::AtomicU64,
    pub(super) copy_life: Duration,
    pub(super) confirm_interval: Duration,
    pub(super) name_max_bytes: usize,
    /// The database clock minus this replica's, measured at each confirm.
    pub(super) clock_offset_ms: std::sync::atomic::AtomicI64,
    #[cfg(test)]
    pub(super) holds_many_override: std::sync::atomic::AtomicBool,
}

pub(super) enum DirectoryBackend {
    Embedded(Mutex<Connection>),
    Postgres(PostgresOrganisationDirectory),
}

/// This replica's copy of the directory (design 21 `TenancyTable`).
pub(super) struct TenancyCopy {
    pub(super) confirmed_at: Instant,
    pub(super) records: BTreeMap<OrgId, Organisation>,
}

impl Organisation {
    pub(crate) fn new(
        name: &str,
        owner: OwnerOfRecord,
        created_by: String,
    ) -> Result<Self, CodedError> {
        Ok(Self {
            id: OrgId::new(format!("org_{}", Uuid::now_v7().simple()))?,
            name: name.trim().into(),
            owner,
            state: OrganisationState::Active,
            created_by,
            created_at: Timestamp::now(),
            lifecycle_audit: Vec::new(),
            deletion: None,
            deletion_proposal: None,
            request_id: None,
        })
    }

    fn bootstrap_record(name: Option<String>, naming: BootstrapNaming) -> Result<Self, CodedError> {
        Self::bootstrap_record_with(name, naming, host_machine_name)
    }

    fn bootstrap_record_with(
        name: Option<String>,
        naming: BootstrapNaming,
        machine_name: impl FnOnce() -> Option<String>,
    ) -> Result<Self, CodedError> {
        let name = non_empty_trimmed(name)
            .or_else(|| {
                (naming == BootstrapNaming::MachineNameFallback)
                    .then(machine_name)
                    .flatten()
                    .and_then(|value| non_empty_trimmed(Some(value)))
            })
            .ok_or_else(|| {
                CodedError::new(
                    CODE_TENANT_INVALID_ID,
                    "An organisation name is required at first start.",
                    "Set GRDR_ORGANISATION_NAME or --organisation-name.",
                )
            })?;
        Self::new(
            &name,
            OwnerOfRecord::Customer,
            "deployment-bootstrap".into(),
        )
    }

    /// Whether the organisation's tenant storage may be opened and served.
    pub(crate) fn has_tenant_data(&self) -> bool {
        self.state != OrganisationState::Deleted
    }

    /// Whether the cancel window of a pending deletion has ended. Every replica then refuses the
    /// organisation's requests and background writes, by its own clock, ahead of the shred.
    pub(crate) fn writes_fenced(&self, now: Timestamp) -> bool {
        self.state == OrganisationState::Deleting
            && self
                .deletion
                .as_ref()
                .is_some_and(|pending| pending.shred_after <= now)
    }
}

impl StoreData {
    pub(crate) fn bind_organisation(&mut self, org: &OrgId) -> Result<(), CodedError> {
        let records = self
            .approvals
            .iter_mut()
            .map(|item| &mut item.organisation)
            .chain(self.findings.iter_mut().map(|item| &mut item.organisation))
            .chain(self.audit.iter_mut().map(|item| &mut item.organisation));
        for owner in records {
            match owner {
                Some(id) if id != org.as_str() => {
                    return Err(CodedError::new(
                        CODE_TENANT_SCOPE_MISMATCH,
                        "A stored record belongs to a different organisation.",
                        "Check organisation storage integrity.",
                    ));
                }
                None => *owner = Some(org.to_string()),
                Some(_) => {}
            }
        }
        Ok(())
    }
}

impl OrganisationDirectory {
    pub(crate) fn open_postgres_with_policy(
        dsn: &str,
        policy: grdr_ports::transport::BackendTransportPolicy,
        ca_pem: Option<&str>,
    ) -> Result<Self, CodedError> {
        Self::with_backend(DirectoryBackend::Postgres(
            PostgresOrganisationDirectory::connect(PostgresConfig::parse_dsn_for_policy(
                dsn, policy, ca_pem,
            )?)?,
        ))
    }

    pub(crate) fn open_embedded(dir: Option<&Path>) -> Result<Self, CodedError> {
        let conn = match dir {
            Some(dir) => {
                Connection::open(dir.join(grdr_server_config::state_layout::ORGANISATION_FILE))
            }
            None => Connection::open_in_memory(),
        }
        .map_err(storage_error)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(storage_error)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS organisation (
                 organisation_id TEXT PRIMARY KEY,
                 initial INTEGER UNIQUE CHECK (initial = 1),
                 created_by TEXT,
                 request_id TEXT,
                 record TEXT NOT NULL
             );",
        )
        .map_err(storage_error)?;
        ensure_embedded_organisation_schema(&conn)?;
        conn.execute_batch(grdr_ports::SQLITE_OPERATOR_KV_SQL)
            .map_err(storage_error)?;
        Self::with_backend(DirectoryBackend::Embedded(Mutex::new(conn)))
    }

    pub(crate) fn bootstrap(
        &self,
        name: Option<String>,
        naming: BootstrapNaming,
    ) -> Result<Organisation, CodedError> {
        if let Some(org) = self.initial()? {
            return Ok(org);
        }
        let org = Organisation::bootstrap_record(name, naming)?;
        self.check_name(&org.name)?;
        self.insert_initial(&org)?;
        self.initial()?
            .ok_or_else(|| storage_error("bootstrap record is missing"))
    }

    pub(crate) fn insert_initial(&self, org: &Organisation) -> Result<(), CodedError> {
        let record = serde_json::to_string(&org).map_err(storage_error)?;
        match &self.backend {
            DirectoryBackend::Embedded(conn) => {
                lock(conn)?.execute(
                    "INSERT INTO organisation (organisation_id, initial, record) VALUES (?1, 1, ?2)
                     ON CONFLICT (initial) DO NOTHING",
                    params![org.id.as_str(), record],
                ).map_err(storage_error)?;
            }
            DirectoryBackend::Postgres(store) => {
                store.bootstrap(&org.id, &record)?;
            }
        }
        self.forget();
        Ok(())
    }

    pub(crate) fn initial(&self) -> Result<Option<Organisation>, CodedError> {
        let record: Option<String> = match &self.backend {
            DirectoryBackend::Embedded(conn) => lock(conn)?
                .query_row(
                    "SELECT record FROM organisation WHERE initial = 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage_error)?,
            DirectoryBackend::Postgres(store) => store.initial()?,
        };
        decode(record)
    }

    pub(crate) fn get(&self, org: &OrgId) -> Result<Option<Organisation>, CodedError> {
        let record: Option<String> = match &self.backend {
            DirectoryBackend::Embedded(conn) => lock(conn)?
                .query_row(
                    "SELECT record FROM organisation WHERE organisation_id = ?1",
                    [org.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage_error)?,
            DirectoryBackend::Postgres(store) => store.record(org)?,
        };
        let record = decode(record)?;
        if record.as_ref().is_some_and(|record| &record.id != org) {
            return Err(storage_error(
                "organisation identifier does not match the directory key",
            ));
        }
        Ok(record)
    }

    pub(crate) fn list(&self) -> Result<Vec<Organisation>, CodedError> {
        match &self.backend {
            DirectoryBackend::Embedded(conn) => {
                let conn = lock(conn)?;
                let mut stmt = conn
                    .prepare("SELECT record FROM organisation ORDER BY organisation_id")
                    .map_err(storage_error)?;
                let records = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(storage_error)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(storage_error)?;
                records.iter().map(|record| decode_record(record)).collect()
            }
            DirectoryBackend::Postgres(store) => store
                .list()?
                .iter()
                .map(|record| decode_record(record))
                .collect(),
        }
    }

    #[cfg(test)]
    pub(crate) fn insert_test_organisation(&self, org: &Organisation) -> Result<(), CodedError> {
        let record = serde_json::to_string(org).map_err(storage_error)?;
        match &self.backend {
            DirectoryBackend::Embedded(conn) => {
                lock(conn)?
                    .execute(
                        "INSERT INTO organisation (organisation_id, initial, record) VALUES (?1, NULL, ?2)",
                        params![org.id.as_str(), record],
                    )
                    .map_err(storage_error)?;
            }
            DirectoryBackend::Postgres(store) => store.insert(&org.id, &record)?,
        }
        self.forget();
        Ok(())
    }
}

pub(super) fn lock(conn: &Mutex<Connection>) -> Result<MutexGuard<'_, Connection>, CodedError> {
    conn.lock().map_err(|_| storage_error("lock poisoned"))
}

pub(super) fn decode(record: Option<String>) -> Result<Option<Organisation>, CodedError> {
    record.as_deref().map(decode_record).transpose()
}

pub(super) fn decode_record(record: &str) -> Result<Organisation, CodedError> {
    serde_json::from_str(record).map_err(storage_error)
}

fn ensure_embedded_organisation_schema(conn: &Connection) -> Result<(), CodedError> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(organisation)")
        .map_err(storage_error)?;
    let columns: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(storage_error)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage_error)?;
    for column in ["created_by", "request_id"] {
        if !columns.iter().any(|existing| existing == column) {
            conn.execute_batch(&format!(
                "ALTER TABLE organisation ADD COLUMN {column} TEXT;"
            ))
            .map_err(storage_error)?;
        }
    }
    conn.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_organisation_create_request
         ON organisation (created_by, request_id)
         WHERE request_id IS NOT NULL AND request_id <> '';",
    )
    .map_err(storage_error)?;
    Ok(())
}

pub(crate) fn single_organisation_storage() -> CodedError {
    CodedError::new(
        grdr_model::error::CODE_CONFLICT,
        "Embedded storage supports one organisation.",
        "Use PostgreSQL storage for multiple organisations.",
    )
}

pub(super) fn storage_error(error: impl std::fmt::Display) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Organisation directory: {error}"),
        "Check the data directory and retry.",
    )
}

fn non_empty_trimmed(raw: Option<String>) -> Option<String> {
    raw.map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn command_stdout(program: &str, args: &[&str]) -> Option<String> {
    std::process::Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
}

fn host_machine_name() -> Option<String> {
    let base = non_empty_trimmed(std::env::var("COMPUTERNAME").ok())
        .or_else(|| non_empty_trimmed(std::env::var("HOSTNAME").ok()))
        .or_else(|| non_empty_trimmed(std::fs::read_to_string("/etc/hostname").ok()))
        .or_else(|| non_empty_trimmed(command_stdout("hostname", &[])));
    #[cfg(target_os = "macos")]
    {
        base.or_else(|| non_empty_trimmed(command_stdout("scutil", &["--get", "LocalHostName"])))
    }
    #[cfg(not(target_os = "macos"))]
    {
        base
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_uses_trimmed_machine_fallback_when_name_absent() {
        let org =
            Organisation::bootstrap_record_with(None, BootstrapNaming::MachineNameFallback, || {
                Some("  mac-runner.local \n".into())
            })
            .expect("fallback hostname must bootstrap");
        assert_eq!(org.name, "mac-runner.local");

        let blank_err =
            Organisation::bootstrap_record_with(None, BootstrapNaming::MachineNameFallback, || {
                Some("   \n".into())
            })
            .unwrap_err();
        assert_eq!(blank_err.code, CODE_TENANT_INVALID_ID);

        let configured_err =
            Organisation::bootstrap_record_with(None, BootstrapNaming::ConfiguredOnly, || {
                Some("ignored".into())
            })
            .unwrap_err();
        assert_eq!(configured_err.code, CODE_TENANT_INVALID_ID);

        assert!(host_machine_name().is_some());
    }
}
