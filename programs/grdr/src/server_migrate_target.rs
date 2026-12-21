// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;

use grdr_bus_nats::{NatsConfig, NatsJetStreamBus};
use grdr_model::CodedError;
use grdr_ports::transport::BackendTransportPolicy;
use grdr_ports::{
    FencingToken, JobPort, KvSnapshotRepo, LeaseAcquireOutcome, LeaseState, OutboxImportPort,
    OutboxRowCount, ProfileKind, SingleCtx, TenantCtx,
};
use grdr_rel_postgres::{
    PostgresConfig, PostgresOperatorStore, PostgresOrganisationDirectory, PostgresRelationalStore,
};
use grdr_server_config::state_layout::{IMPORT_LEASE, event_store_lease};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::server_migrate::lake::ClusterLayout;
use crate::server_migrate::objects::LakeBucket;
use crate::server_migrate::organisations::DirectoryTarget;
use crate::server_migrate::{
    CODE_MIGRATE_INVALID_TARGET, CODE_MIGRATE_TARGET_NOT_EMPTY, CODE_MIGRATE_TARGET_UNREADY,
    MigrateOptions,
};
use crate::server_preflight::{CheckOutcome, PreflightOptions, build_preflight_report_with_probes};

const MARKER_NAMESPACE: &str = "server_migration";
const MARKER_KEY: &str = "embedded_import";
/// The import lease is held until the run completes, however long that takes.
const IMPORT_LEASE_TTL_MS: i64 = i64::MAX;
/// Preflight's check for an unfinished import; the migration admits its own import itself.
const IMPORT_PREFLIGHT_CHECK: &str = "postgres_unfinished_import";

/// Progress of an embedded import, recorded in each target organisation so a failed run
/// is visibly incomplete and can only be resumed deliberately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum MarkerState {
    InProgress,
    Complete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Marker {
    pub(super) state: MarkerState,
    pub(super) source_dir: String,
    pub(super) source_fingerprint: String,
    updated_at: String,
}

/// The cluster a migration writes into.
pub(super) struct Targets {
    pub(super) relational: Arc<PostgresRelationalStore>,
    /// The operator realm's own database connection (`grdr_operator`), serving `organisation` and
    /// `operator_kv`; the runtime role holds no grant on either table.
    pub(super) organisations: Arc<dyn DirectoryTarget>,
    /// The database's lease table, through which the import fences off cluster servers.
    pub(super) leases: Arc<dyn JobPort>,
    pub(super) bus: Option<NatsJetStreamBus>,
    /// The shared outbox, sealed under the cluster's outbox key; set when the source outbox
    /// holds anything to move.
    pub(super) outbox: Option<Arc<dyn OutboxImportPort>>,
    /// The shared outbox's row count, which needs no key, so a populated target is refused
    /// even when nothing moves into it.
    pub(super) outbox_rows: Arc<dyn OutboxRowCount>,
    /// The lake bucket, when the cluster keeps its lake in one rather than a directory.
    pub(super) lake_bucket: Option<Box<dyn LakeBucket>>,
}

/// The deployment-scoped lease this run holds while it writes.
pub(super) struct ImportLease {
    holder: String,
    fence: FencingToken,
    /// Taken by this run rather than inherited from an earlier one.
    pub(super) fresh: bool,
}

/// The profile to migrate into; `embedded` is the source, never a target.
pub(super) fn parse_target_profile(raw: &str) -> Result<ProfileKind, CodedError> {
    let invalid = || {
        CodedError::new(
            CODE_MIGRATE_INVALID_TARGET,
            format!("Unsupported migration target `{raw}`."),
            "Run `grdr server migrate --to ha` or `--to distributed`.",
        )
    };
    match ProfileKind::parse(raw.trim()).map_err(|_| invalid())? {
        ProfileKind::Embedded => Err(invalid()),
        other => Ok(other),
    }
}

pub(super) fn required_targets(
    profile: ProfileKind,
    opts: &MigrateOptions<'_>,
) -> Result<(), CodedError> {
    if opts.postgres_dsn.is_none_or(|d| d.trim().is_empty()) {
        return Err(missing_target(
            profile,
            "--postgres-dsn",
            "GRDR_POSTGRES_DSN",
        ));
    }
    if opts
        .operator_postgres_dsn
        .is_none_or(|d| d.trim().is_empty())
    {
        return Err(missing_target(
            profile,
            "--operator-postgres-dsn",
            "GRDR_OPERATOR_POSTGRES_DSN",
        ));
    }
    if opts
        .operator_postgres_dsn
        .is_none_or(|d| d.trim().is_empty())
    {
        return Err(CodedError::new(
            CODE_MIGRATE_INVALID_TARGET,
            format!(
                "Migrating to `{}` needs the directory-only database role.",
                profile.as_str()
            ),
            "Set GRDR_OPERATOR_POSTGRES_DSN in the environment.",
        ));
    }
    if profile == ProfileKind::Distributed && opts.nats_url.is_none_or(|u| u.trim().is_empty()) {
        return Err(missing_target(profile, "--nats-url", "GRDR_NATS_URL"));
    }
    Ok(())
}

fn missing_target(profile: ProfileKind, flag: &str, env: &str) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_INVALID_TARGET,
        format!("Migrating to `{}` needs {flag}.", profile.as_str()),
        format!("Pass {flag} or set {env}."),
    )
}

/// Runs the same database and bus probes as `grdr server preflight` and refuses to write
/// when any of them fails.
pub(super) fn preflight_gate(
    profile: ProfileKind,
    opts: &MigrateOptions<'_>,
    layout: &ClusterLayout,
) -> Result<(), CodedError> {
    let mut pf = PreflightOptions::for_profile(profile.as_str());
    pf.postgres_dsn = opts.postgres_dsn;
    pf.operator_postgres_dsn = opts.operator_postgres_dsn;
    pf.boot_ca_pem = opts.ca_pem;
    pf.nats_url = opts.nats_url;
    pf.nats_credentials = opts.nats_credentials;
    layout.apply_to_preflight(&mut pf);
    let report = build_preflight_report_with_probes(&pf, true);
    let failed: Vec<String> = report
        .checks
        .iter()
        .filter(|c| c.outcome == CheckOutcome::Fail && c.name != IMPORT_PREFLIGHT_CHECK)
        .map(|c| match &c.code {
            Some(code) => format!("{} [{code}]: {}", c.name, c.detail),
            None => format!("{}: {}", c.name, c.detail),
        })
        .collect();
    if failed.is_empty() {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_MIGRATE_TARGET_UNREADY,
        format!(
            "The `{}` target failed preflight, so nothing was written: {}",
            profile.as_str(),
            failed.join("; ")
        ),
        "Run `grdr server preflight` against the target, fix what it reports (apply the schema with `grdr server migrate --schema`), then retry.",
    ))
}

pub(super) fn connect(
    profile: ProfileKind,
    opts: &MigrateOptions<'_>,
    layout: &ClusterLayout,
) -> Result<Targets, CodedError> {
    let policy = BackendTransportPolicy::for_profile(profile)?;
    let dsn = opts
        .postgres_dsn
        .filter(|d| !d.trim().is_empty())
        .ok_or_else(|| missing_target(profile, "--postgres-dsn", "GRDR_POSTGRES_DSN"))?;
    let operator_dsn = opts
        .operator_postgres_dsn
        .filter(|d| !d.trim().is_empty())
        .ok_or_else(|| {
            missing_target(
                profile,
                "--operator-postgres-dsn",
                "GRDR_OPERATOR_POSTGRES_DSN",
            )
        })?;
    let config = PostgresConfig::parse_dsn_for_policy(dsn, policy, opts.ca_pem)?;
    let relational = Arc::new(PostgresRelationalStore::connect(config)?);
    relational.check_runtime_schema()?;
    let operator_config =
        PostgresOperatorStore::config_for(dsn, operator_dsn, policy, opts.ca_pem)?;
    let operator = PostgresOperatorStore::connect(operator_config.clone())?;
    operator.verify_paired_with(&relational)?;
    let organisations = Arc::new(PostgresOrganisationDirectory::connect(operator_config)?);
    let bus = match profile {
        ProfileKind::Distributed => {
            let url = opts
                .nats_url
                .filter(|u| !u.trim().is_empty())
                .ok_or_else(|| missing_target(profile, "--nats-url", "GRDR_NATS_URL"))?;
            let cfg = NatsConfig::for_policy(url, opts.ca_pem, opts.nats_credentials, policy)?;
            Some(NatsJetStreamBus::connect(cfg)?)
        }
        ProfileKind::Embedded | ProfileKind::Ha => None,
    };
    Ok(Targets {
        leases: relational.clone(),
        outbox_rows: relational.clone(),
        relational,
        organisations,
        bus,
        outbox: None,
        lake_bucket: layout.open_bucket()?,
    })
}

/// Refuses a database a cluster server is writing: an event-store lease of a migrated
/// organisation is held.
pub(super) fn refuse_running_cluster(
    dst: &dyn JobPort,
    orgs: &[SingleCtx],
) -> Result<(), CodedError> {
    let now_ms = Timestamp::now().as_millisecond();
    for org in orgs {
        let lease = event_store_lease(org.organisation_id().as_str());
        if let LeaseState::Held { holder, .. } = dst.inspect_lease(&lease, now_ms)?.state {
            return Err(CodedError::new(
                CODE_MIGRATE_TARGET_UNREADY,
                format!("A cluster server (`{holder}`) is running against this database."),
                "Stop every cluster server that uses this database, then retry the migration.",
            ));
        }
    }
    Ok(())
}

/// Takes the import lease for this source, or keeps it when an earlier run of the same
/// migration still holds it. A cluster server refuses to start while it is held.
pub(super) fn take_import_lease(
    dst: &dyn JobPort,
    fingerprint: &str,
) -> Result<ImportLease, CodedError> {
    let holder = lease_holder(fingerprint);
    let now_ms = Timestamp::now().as_millisecond();
    let inherited = matches!(
        dst.inspect_lease(IMPORT_LEASE, now_ms)?.state,
        LeaseState::Held { holder: ref h, .. } if *h == holder
    );
    match dst.acquire_lease(IMPORT_LEASE, &holder, now_ms, IMPORT_LEASE_TTL_MS)? {
        LeaseAcquireOutcome::Acquired(record) => match record.state {
            LeaseState::Held { fence, .. } => Ok(ImportLease {
                holder,
                fence,
                fresh: !inherited,
            }),
            LeaseState::Vacant | LeaseState::Expired { .. } => Err(contended("an unknown run")),
        },
        LeaseAcquireOutcome::Contended { current_holder, .. } => Err(contended(&current_holder)),
    }
}

pub(super) fn release_import_lease(
    dst: &dyn JobPort,
    lease: &ImportLease,
) -> Result<(), CodedError> {
    dst.release_lease(IMPORT_LEASE, &lease.holder, lease.fence)
        .map(|_| ())
}

fn lease_holder(fingerprint: &str) -> String {
    let short = fingerprint.get(..16).unwrap_or(fingerprint);
    format!("grdr-server-migrate:{short}")
}

fn contended(holder: &str) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_TARGET_NOT_EMPTY,
        format!("Another embedded import into this database is in progress ({holder})."),
        "Finish that import with --resume from its own embedded directory, or migrate into an empty database.",
    )
}

pub(super) fn read_marker(
    dst: &PostgresRelationalStore,
    org: &SingleCtx,
) -> Result<Option<Marker>, CodedError> {
    let raw = dst.get_kv(
        &TenantCtx::Single(org.clone()),
        MARKER_NAMESPACE,
        MARKER_KEY,
    )?;
    raw.map(|text| {
        serde_json::from_str::<Marker>(&text).map_err(|e| {
            CodedError::new(
                CODE_MIGRATE_TARGET_NOT_EMPTY,
                format!("The target's migration record is unreadable: {e}"),
                "Migrate into an empty database.",
            )
        })
    })
    .transpose()
}

pub(super) fn write_marker(
    dst: &PostgresRelationalStore,
    org: &SingleCtx,
    state: MarkerState,
    source_dir: &str,
    fingerprint: &str,
) -> Result<(), CodedError> {
    let marker = Marker {
        state,
        source_dir: source_dir.to_string(),
        source_fingerprint: fingerprint.to_string(),
        updated_at: Timestamp::now().to_string(),
    };
    let text = serde_json::to_string(&marker).map_err(|e| {
        CodedError::new(
            CODE_MIGRATE_TARGET_NOT_EMPTY,
            format!("Failed encoding the migration record: {e}"),
            "Retry the migration.",
        )
    })?;
    dst.put_kv(org, MARKER_NAMESPACE, MARKER_KEY, &text)
}

/// Decides whether this organisation may be written, from its marker and existing rows. A
/// resumed run must come from the same embedded install as the run that started it.
pub(super) fn admit_org(
    marker: Option<&Marker>,
    resume: bool,
    fingerprint: &str,
    org: &SingleCtx,
    ensure_empty: impl FnOnce() -> Result<(), CodedError>,
) -> Result<(), CodedError> {
    let org_id = org.organisation_id().as_str();
    match (marker, resume) {
        (Some(m), _) if m.state == MarkerState::Complete => Err(CodedError::new(
            CODE_MIGRATE_TARGET_NOT_EMPTY,
            format!("Organisation `{org_id}` was already migrated into this database."),
            "Point --postgres-dsn at an empty database.",
        )),
        (Some(m), true) if m.source_fingerprint == fingerprint => Ok(()),
        (Some(m), true) => Err(CodedError::new(
            CODE_MIGRATE_TARGET_NOT_EMPTY,
            format!(
                "Organisation `{org_id}` is being imported from a different embedded install (`{}`).",
                m.source_dir
            ),
            "Resume from the embedded directory that started the import.",
        )),
        (Some(_), false) => Err(CodedError::new(
            CODE_MIGRATE_TARGET_NOT_EMPTY,
            format!(
                "An earlier migration of organisation `{org_id}` into this database did not finish."
            ),
            "Rerun with --resume to finish it from the same embedded directory.",
        )),
        (None, _) => ensure_empty(),
    }
}
