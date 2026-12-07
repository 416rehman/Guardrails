// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Relational schema migration rules shared by SQLite and PostgreSQL.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use grdr_model::CodedError;

pub const CODE_MIGRATION_SCHEMA_TOO_NEW: &str = "GRDR-MIGRATION-0001";
pub const CODE_MIGRATION_CATALOGUE: &str = "GRDR-MIGRATION-0002";
pub const CODE_MIGRATION_RELEASE: &str = "GRDR-MIGRATION-0003";
pub const CODE_MIGRATION_DIVERGED: &str = "GRDR-MIGRATION-0004";
pub const CODE_MIGRATION_LOCK_TIMEOUT: &str = "GRDR-MIGRATION-0005";
pub const CODE_MIGRATION_PENDING: &str = "GRDR-MIGRATION-0006";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPhase {
    Expand,
    Backfill,
    Contract,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationStep {
    pub version: u32,
    pub name: &'static str,
    pub phase: MigrationPhase,
    /// First release to ship this step, in MAJOR.MINOR.PATCH form.
    pub release: &'static str,
    /// The prerequisite expand version for a contract, or zero for other phases.
    pub requires: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialectMigration {
    pub step: &'static MigrationStep,
    pub sql: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRecord {
    pub version: u32,
    pub name: String,
    pub phase: MigrationPhase,
    pub release: String,
    pub requires: u32,
    pub applied_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMigration {
    pub version: u32,
    pub name: String,
    pub phase: MigrationPhase,
    pub release: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaStatus {
    pub known_version: u32,
    pub database_version: u32,
    pub required_version: u32,
    pub applied: Vec<MigrationRecord>,
    pub pending: Vec<PendingMigration>,
    pub unknown: Vec<MigrationRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaReport {
    pub applied_now: Vec<PendingMigration>,
    pub status: SchemaStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaApply {
    Inspect,
    Additive,
    Contract,
}

pub trait SchemaLedger {
    fn applied(&mut self) -> Result<Vec<MigrationRecord>, CodedError>;
    fn apply(&mut self, step: &MigrationStep, sql: &str) -> Result<(), CodedError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ReleaseVersion(u64, u64, u64);

impl MigrationPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Expand => "expand",
            Self::Backfill => "backfill",
            Self::Contract => "contract",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "expand" => Some(Self::Expand),
            "backfill" => Some(Self::Backfill),
            "contract" => Some(Self::Contract),
            _ => None,
        }
    }
}

impl MigrationRecord {
    /// Unreadable metadata requires the row's own version so unknown changes fail closed.
    pub fn from_stored(
        version: u32,
        name: String,
        phase: &str,
        release: String,
        requires: Option<u32>,
        applied_at: String,
    ) -> Self {
        let has_metadata = !name.trim().is_empty() && ReleaseVersion::parse(&release).is_some();
        let (phase, requires) = match (MigrationPhase::parse(phase), requires) {
            (Some(MigrationPhase::Contract), Some(r)) if has_metadata && r > 0 && r < version => {
                (MigrationPhase::Contract, r)
            }
            (Some(p @ (MigrationPhase::Expand | MigrationPhase::Backfill)), Some(0))
                if has_metadata =>
            {
                (p, 0)
            }
            _ => (MigrationPhase::Contract, version),
        };
        Self {
            version,
            name,
            phase,
            release,
            requires,
            applied_at,
        }
    }
}

impl PendingMigration {
    fn from_step(step: &MigrationStep) -> Self {
        Self {
            version: step.version,
            name: step.name.into(),
            phase: step.phase,
            release: step.release.into(),
        }
    }
}

impl SchemaStatus {
    pub fn compute(
        catalogue: &[DialectMigration],
        applied: Vec<MigrationRecord>,
    ) -> Result<Self, CodedError> {
        validate_catalogue(catalogue)?;
        let known: BTreeMap<u32, &MigrationStep> =
            catalogue.iter().map(|m| (m.step.version, m.step)).collect();
        let mut status = Self {
            known_version: known.keys().next_back().copied().unwrap_or(0),
            database_version: 0,
            required_version: 0,
            applied: Vec::new(),
            pending: Vec::new(),
            unknown: Vec::new(),
        };
        let mut seen = BTreeMap::new();
        for row in &applied {
            let metadata = (row.phase, ReleaseVersion::parse(&row.release));
            if row.version == 0 || seen.insert(row.version, metadata).is_some() {
                return Err(diverged(row.version, "has an invalid or repeated version"));
            }
        }
        for row in applied {
            if row.phase == MigrationPhase::Contract
                && row.requires < row.version
                && !matches!(
                    (seen.get(&row.requires), ReleaseVersion::parse(&row.release)),
                    (Some((MigrationPhase::Expand, Some(expand))), Some(contract)) if *expand < contract
                )
            {
                return Err(diverged(
                    row.version,
                    "has no applied expand step from an earlier release",
                ));
            }
            status.database_version = status.database_version.max(row.version);
            status.required_version = status.required_version.max(row.requires);
            match known.get(&row.version) {
                Some(step)
                    if step.name != row.name
                        || step.phase != row.phase
                        || step.requires != row.requires
                        || step.release != row.release =>
                {
                    return Err(diverged(
                        row.version,
                        "has metadata that differs from this release",
                    ));
                }
                Some(_) => status.applied.push(row),
                None if row.version < status.known_version => {
                    return Err(diverged(
                        row.version,
                        "is absent from this release's history",
                    ));
                }
                None => status.unknown.push(row),
            }
        }
        status.pending = known
            .values()
            .filter(|step| !seen.contains_key(&step.version))
            .map(|step| PendingMigration::from_step(step))
            .collect();
        if status.is_runnable()
            && let Some(step) = status.pending.iter().find(|step| {
                step.version < status.database_version && step.phase != MigrationPhase::Contract
            })
        {
            return Err(diverged(
                step.version,
                "is missing before a later applied step",
            ));
        }
        Ok(status)
    }

    pub fn is_runnable(&self) -> bool {
        self.required_version <= self.known_version
    }

    pub fn ensure_runnable(&self) -> Result<(), CodedError> {
        if self.is_runnable() {
            return Ok(());
        }
        Err(CodedError::new(
            CODE_MIGRATION_SCHEMA_TOO_NEW,
            format!(
                "The database schema is at version {} and needs a program that knows migration {}; this program knows up to {}.",
                self.database_version, self.required_version, self.known_version
            ),
            "Start the release that applied the newer schema, or roll back by restoring the pre-upgrade backup (RB-02).",
        ))
    }

    pub fn ensure_ready(&self) -> Result<(), CodedError> {
        self.ensure_runnable()?;
        if let Some(step) = self
            .pending
            .iter()
            .find(|step| step.phase != MigrationPhase::Contract)
        {
            return Err(CodedError::new(
                CODE_MIGRATION_PENDING,
                format!(
                    "The database still needs migration {} `{}`.",
                    step.version, step.name
                ),
                "Run grdr server migrate --schema with the migration role before starting the server.",
            ));
        }
        Ok(())
    }
}

pub fn validate_catalogue(catalogue: &[DialectMigration]) -> Result<(), CodedError> {
    let mut previous: Option<(u32, ReleaseVersion)> = None;
    let mut names = BTreeSet::new();
    let mut expands = BTreeMap::new();
    for m in catalogue {
        let step = m.step;
        let release = ReleaseVersion::parse(step.release).ok_or_else(|| {
            CodedError::new(
                CODE_MIGRATION_RELEASE,
                format!(
                    "Release `{}` is not a MAJOR.MINOR.PATCH version.",
                    step.release
                ),
                "Record migrations and the running release as MAJOR.MINOR.PATCH.",
            )
        })?;
        if step.version == 0
            || step.name.trim().is_empty()
            || step.name.contains('\'')
            || step.name.bytes().any(|b| b.is_ascii_control())
            || !names.insert(step.name)
        {
            return Err(catalogue_err(
                step,
                "needs a non-zero version and a safe unique name",
            ));
        }
        if let Some((prev_version, prev_release)) = previous
            && (step.version <= prev_version || release < prev_release)
        {
            return Err(catalogue_err(
                step,
                "must follow the previous step in version and release order",
            ));
        }
        let requires_ok = match step.phase {
            MigrationPhase::Expand | MigrationPhase::Backfill => step.requires == 0,
            MigrationPhase::Contract => {
                step.requires > 0
                    && step.requires < step.version
                    && expands
                        .get(&step.requires)
                        .is_some_and(|shipped| *shipped < release)
            }
        };
        if !requires_ok {
            return Err(catalogue_err(
                step,
                "contract steps must require a step shipped in an earlier release; expand and backfill steps require 0",
            ));
        }
        if step.phase == MigrationPhase::Expand {
            expands.insert(step.version, release);
        }
        previous = Some((step.version, release));
    }
    Ok(())
}

/// Applying steps requires the caller to hold the database migration lock.
pub fn run_schema(
    ledger: &mut impl SchemaLedger,
    catalogue: &[DialectMigration],
    apply: SchemaApply,
) -> Result<SchemaReport, CodedError> {
    let status = SchemaStatus::compute(catalogue, ledger.applied()?)?;
    if apply == SchemaApply::Inspect {
        return Ok(SchemaReport {
            applied_now: Vec::new(),
            status,
        });
    }
    status.ensure_runnable()?;
    let mut applied_now = Vec::new();
    let pending: BTreeSet<_> = status.pending.iter().map(|step| step.version).collect();
    for m in catalogue.iter().filter(|m| {
        pending.contains(&m.step.version)
            && (m.step.phase != MigrationPhase::Contract || apply == SchemaApply::Contract)
    }) {
        ledger.apply(m.step, m.sql)?;
        applied_now.push(PendingMigration::from_step(m.step));
    }
    let status = if applied_now.is_empty() {
        status
    } else {
        SchemaStatus::compute(catalogue, ledger.applied()?)?
    };
    Ok(SchemaReport {
        applied_now,
        status,
    })
}

impl ReleaseVersion {
    fn parse(raw: &str) -> Option<Self> {
        let (core, suffix) = match raw.split_once(['-', '+']) {
            Some((core, tag)) => (core, Some(tag)),
            None => (raw, None),
        };
        if let Some(tag) = suffix
            && (tag.is_empty()
                || !tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+')))
        {
            return None;
        }
        let parse_part = |part: &str| {
            (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                .then(|| part.parse::<u64>().ok())
                .flatten()
        };
        let mut parts = core.split('.').map(parse_part);
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(Some(a)), Some(Some(b)), Some(Some(c)), None) => Some(Self(a, b, c)),
            _ => None,
        }
    }
}

fn catalogue_err(step: &MigrationStep, rule: &str) -> CodedError {
    CodedError::new(
        CODE_MIGRATION_CATALOGUE,
        format!("Migration {} `{}` {rule}.", step.version, step.name),
        "Fix the migration list before shipping the release.",
    )
}

fn diverged(version: u32, reason: &str) -> CodedError {
    CodedError::new(
        CODE_MIGRATION_DIVERGED,
        format!("The ledger record for migration {version} {reason}."),
        "Run the release that created this database, or restore the pre-upgrade backup (RB-02).",
    )
}

#[cfg(test)]
#[path = "schema_migration_tests.rs"]
mod tests;
