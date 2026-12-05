// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use grdr_model::{CodedError, error::CODE_STORE_IO};
use grdr_ports::{CODE_TENANT_INVALID_ID, CODE_TENANT_SCOPE_MISMATCH, OrgId};
pub(crate) use grdr_proto::api::operator_organisation::OrganisationState;
use grdr_rel_postgres::{PostgresConfig, PostgresOrganisationDirectory};
use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::StoreData;

const MAX_NAME_BYTES: usize = 128;
pub(crate) const CODE_ORGANISATION_SHRED_EARLY: &str = "GRDR-ORG-0001";
pub(crate) const CODE_ORGANISATION_HELD: &str = "GRDR-ORG-0002";
pub(crate) const CODE_ORGANISATION_CONFIRMATION: &str = "GRDR-ORG-0003";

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

#[derive(Clone, Copy, Debug)]
pub(crate) enum LifecycleChange {
    Suspend,
    Resume,
    RequestDeletion { shred_after: Timestamp },
    CancelDeletion,
    Shred { now: Timestamp },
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

pub(crate) enum OrganisationDirectory {
    Embedded(Mutex<Connection>),
    Postgres(PostgresOrganisationDirectory),
}

impl Organisation {
    pub(crate) fn new(
        name: &str,
        owner: OwnerOfRecord,
        created_by: String,
    ) -> Result<Self, CodedError> {
        let name = name.trim();
        if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(char::is_control) {
            return Err(CodedError::new(
                CODE_TENANT_INVALID_ID,
                "Organisation name must have 1 to 128 bytes and contain no control characters.",
                "Supply the organisation name and retry.",
            ));
        }
        Ok(Self {
            id: OrgId::new(format!("org_{}", Uuid::now_v7().simple()))?,
            name: name.into(),
            owner,
            state: OrganisationState::Active,
            created_by,
            created_at: Timestamp::now(),
            lifecycle_audit: Vec::new(),
            deletion: None,
            request_id: None,
        })
    }

    fn bootstrap_record(name: Option<String>, naming: BootstrapNaming) -> Result<Self, CodedError> {
        let machine_name = || {
            std::env::var("COMPUTERNAME")
                .ok()
                .or_else(|| std::env::var("HOSTNAME").ok())
                .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        };
        let name = name
            .filter(|name| !name.trim().is_empty())
            .or_else(|| {
                (naming == BootstrapNaming::MachineNameFallback)
                    .then(machine_name)
                    .flatten()
            })
            .filter(|name| !name.trim().is_empty())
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

    fn apply(&self, change: LifecycleChange, actor: &str) -> Result<Option<Self>, CodedError> {
        use OrganisationState::{Active, Deleted, Deleting, Suspended};
        let mut next = self.clone();
        match (change, self.state) {
            (LifecycleChange::Suspend, Suspended)
            | (LifecycleChange::Resume, Active)
            | (LifecycleChange::RequestDeletion { .. }, Deleting)
            | (LifecycleChange::Shred { .. }, Deleted) => return Ok(None),
            (LifecycleChange::Suspend, Active) => next.state = Suspended,
            (LifecycleChange::Resume, Suspended) => next.state = Active,
            (LifecycleChange::RequestDeletion { shred_after }, Active | Suspended) => {
                next.state = Deleting;
                next.deletion = Some(PendingDeletion {
                    requested_by: actor.into(),
                    requested_at: Timestamp::now(),
                    shred_after,
                    resume_state: self.state,
                });
            }
            (LifecycleChange::CancelDeletion, Deleting) => {
                next.state = self
                    .deletion
                    .as_ref()
                    .map_or(Suspended, |pending| pending.resume_state);
                next.deletion = None;
            }
            (LifecycleChange::Shred { now }, Deleting) => {
                if self
                    .deletion
                    .as_ref()
                    .is_none_or(|pending| now < pending.shred_after)
                {
                    return Err(CodedError::new(
                        CODE_ORGANISATION_SHRED_EARLY,
                        "The organisation is still inside its deletion cancel window.",
                        "Wait until the shred date shown on the organisation, or cancel the deletion.",
                    ));
                }
                next.state = Deleted;
            }
            _ => {
                return Err(CodedError::new(
                    grdr_model::error::CODE_CONFLICT,
                    "The requested organisation state transition is unavailable.",
                    "Check the current organisation state before continuing.",
                ));
            }
        }
        next.lifecycle_audit.push(LifecycleAudit {
            actor: actor.into(),
            state: next.state,
            time: Timestamp::now(),
        });
        Ok(Some(next))
    }
}

impl StoreData {
    pub(super) fn bind_organisation(&mut self, org: &OrgId) -> Result<(), CodedError> {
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
    pub(crate) fn open_postgres_with_ca(
        dsn: &str,
        ca_pem: Option<&str>,
    ) -> Result<Self, CodedError> {
        Ok(Self::Postgres(PostgresOrganisationDirectory::connect(
            PostgresConfig::parse_verified_dsn(dsn)?.with_default_ca_cert_pem(ca_pem),
        )?))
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
            "CREATE TABLE IF NOT EXISTS organisation (
                 organisation_id TEXT PRIMARY KEY,
                 initial INTEGER UNIQUE CHECK (initial = 1),
                 record TEXT NOT NULL
             );",
        )
        .map_err(storage_error)?;
        Ok(Self::Embedded(Mutex::new(conn)))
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
        self.insert_initial(&org)?;
        self.initial()?
            .ok_or_else(|| storage_error("bootstrap record is missing"))
    }

    pub(super) fn insert_initial(&self, org: &Organisation) -> Result<(), CodedError> {
        let record = serde_json::to_string(&org).map_err(storage_error)?;
        match self {
            Self::Embedded(conn) => {
                lock(conn)?.execute(
                    "INSERT INTO organisation (organisation_id, initial, record) VALUES (?1, 1, ?2)
                     ON CONFLICT (initial) DO NOTHING",
                    params![org.id.as_str(), record],
                ).map_err(storage_error)?;
            }
            Self::Postgres(store) => {
                store.bootstrap(&org.id, &record)?;
            }
        }
        Ok(())
    }

    pub(crate) fn initial(&self) -> Result<Option<Organisation>, CodedError> {
        let record: Option<String> = match self {
            Self::Embedded(conn) => lock(conn)?
                .query_row(
                    "SELECT record FROM organisation WHERE initial = 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage_error)?,
            Self::Postgres(store) => store.initial()?,
        };
        decode(record)
    }

    pub(crate) fn create(&self, org: &Organisation) -> Result<(), CodedError> {
        let record = serde_json::to_string(org).map_err(storage_error)?;
        match self {
            Self::Embedded(_) => Err(CodedError::new(
                grdr_model::error::CODE_CONFLICT,
                "Embedded storage supports one organisation.",
                "Use PostgreSQL storage for multiple organisations.",
            )),
            Self::Postgres(store) => store.insert(&org.id, &record),
        }
    }

    pub(crate) fn get(&self, org: &OrgId) -> Result<Option<Organisation>, CodedError> {
        let record: Option<String> = match self {
            Self::Embedded(conn) => lock(conn)?
                .query_row(
                    "SELECT record FROM organisation WHERE organisation_id = ?1",
                    [org.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage_error)?,
            Self::Postgres(store) => store.record(org)?,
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
        match self {
            Self::Embedded(conn) => {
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
            Self::Postgres(store) => store
                .list()?
                .iter()
                .map(|record| decode_record(record))
                .collect(),
        }
    }

    pub(crate) fn change(
        &self,
        org: &OrgId,
        change: LifecycleChange,
        actor: &str,
    ) -> Result<Organisation, CodedError> {
        let record = self.get(org)?.ok_or_else(|| {
            CodedError::new(
                grdr_model::error::CODE_NOT_FOUND,
                "Organisation does not exist.",
                "Check the organisation identifier.",
            )
        })?;
        let Some(next) = record.apply(change, actor)? else {
            return Ok(record);
        };
        let previous = serde_json::to_string(&record).map_err(storage_error)?;
        let updated = serde_json::to_string(&next).map_err(storage_error)?;
        let applied = match self {
            Self::Embedded(conn) => lock(conn)?.execute(
                "UPDATE organisation SET record = ?3 WHERE organisation_id = ?1 AND record = ?2",
                params![org.as_str(), previous, updated],
            ).map_err(storage_error)? == 1,
            Self::Postgres(store) => store.compare_and_set(org, &previous, &updated)?,
        };
        if !applied {
            return Err(CodedError::new(
                grdr_model::error::CODE_CONFLICT,
                "The organisation changed while processing this request.",
                "Read the current organisation state and retry.",
            ));
        }
        Ok(next)
    }

    #[cfg(test)]
    pub(crate) fn insert_test_organisation(&self, org: &Organisation) -> Result<(), CodedError> {
        let record = serde_json::to_string(org).map_err(storage_error)?;
        match self {
            Self::Embedded(conn) => {
                lock(conn)?
                    .execute(
                        "INSERT INTO organisation (organisation_id, initial, record) VALUES (?1, NULL, ?2)",
                        params![org.id.as_str(), record],
                    )
                    .map_err(storage_error)?;
                Ok(())
            }
            Self::Postgres(store) => store.insert(&org.id, &record),
        }
    }
}

fn lock(conn: &Mutex<Connection>) -> Result<MutexGuard<'_, Connection>, CodedError> {
    conn.lock().map_err(|_| storage_error("lock poisoned"))
}

fn decode(record: Option<String>) -> Result<Option<Organisation>, CodedError> {
    record.as_deref().map(decode_record).transpose()
}

fn decode_record(record: &str) -> Result<Organisation, CodedError> {
    serde_json::from_str(record).map_err(storage_error)
}

fn storage_error(error: impl std::fmt::Display) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Organisation directory: {error}"),
        "Check the data directory and retry.",
    )
}
