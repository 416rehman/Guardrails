// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "server_migrate_bus.rs"]
mod bus;
#[path = "server_migrate_copy.rs"]
mod copy;
#[path = "server_migrate_jobs.rs"]
mod jobs;
#[path = "server_migrate_keys.rs"]
mod keys;
#[path = "server_migrate_lake.rs"]
mod lake;
#[path = "server_migrate_objects.rs"]
mod objects;
#[path = "server_migrate_operator.rs"]
mod operator;
#[path = "server_migrate_organisations.rs"]
mod organisations;
#[path = "server_migrate_outbox.rs"]
mod outbox;
#[path = "server_migrate_outbox_stream.rs"]
mod outbox_stream;
#[path = "server_migrate_report.rs"]
mod report;
#[path = "server_migrate_schema.rs"]
pub(crate) mod schema;
#[path = "server_migrate_source.rs"]
mod source;
#[path = "server_migrate_stage.rs"]
mod stage;
#[path = "server_migrate_state.rs"]
mod state;
#[path = "server_migrate_target.rs"]
mod target;
#[path = "server_migrate_trust.rs"]
pub(crate) mod trust;

use std::path::Path;
use std::process::ExitCode;

use std::sync::Arc;

use grdr_crypto::AeadKey;
use grdr_model::CodedError;
use grdr_ports::{
    BusPort, OutboxDeliveryKey, OutboxDeliverySigner, OutboxImportPort, ProfileKind, SingleCtx,
};
use grdr_rel_postgres::{OutboxSeal, SealedOutboxImport};
use grdr_rel_sqlite::SqliteRelationalStore;
use grdr_server_config::S3Lake;
use grdr_server_config::state_layout::{
    BLOBS_DIR, BUS_FILE, ClusterHome, Migration, ORGANISATION_FILE, RELATIONAL_FILE, dirs_overlap,
};
pub use lake::LakeReport;
use lake::{ClusterLayout, LakeTarget};
pub use report::{DeliverySigningReport, MigrationReport};
use source::SourceInventory;
use stage::StagedPair;
pub use state::ParityRecord;
use target::{ImportLease, MarkerState, Targets};

pub const CODE_MIGRATE_BUCKET_NOT_EMPTY: &str = "GRDR-MIGRATE-0001";
pub const CODE_MIGRATE_INVALID_TARGET: &str = "GRDR-MIGRATE-0002";
pub const CODE_MIGRATE_SOURCE_INVALID: &str = "GRDR-MIGRATE-0003";
pub const CODE_MIGRATE_TARGET_UNREADY: &str = "GRDR-MIGRATE-0006";
pub const CODE_MIGRATE_TARGET_NOT_EMPTY: &str = "GRDR-MIGRATE-0007";
pub const CODE_MIGRATE_PARITY: &str = "GRDR-MIGRATE-0008";
pub const CODE_MIGRATE_INCOMPLETE: &str = "GRDR-MIGRATE-0009";
pub const CODE_MIGRATE_TARGET_IO: &str = "GRDR-MIGRATE-0010";
pub const CODE_MIGRATE_SOURCE_RUNNING: &str = "GRDR-MIGRATE-0011";
pub const CODE_MIGRATE_OUTBOX_SECRET: &str = "GRDR-MIGRATE-0012";
pub const CODE_MIGRATE_OUTBOX_QUEUED: &str = "GRDR-MIGRATE-0013";
pub const CODE_MIGRATE_OUTBOX_KEY: &str = "GRDR-MIGRATE-0014";
pub const CODE_MIGRATE_OUTBOX_FEED: &str = "GRDR-MIGRATE-0015";

pub struct MigrateOptions<'a> {
    pub to_profile: Option<&'a str>,
    pub from_data_dir: &'a Path,
    /// The cluster's `server.data_dir`.
    pub target_data_dir: Option<&'a Path>,
    /// The cluster's `storage.object_store.dir`; never together with `target_s3_lake`.
    pub target_object_store_dir: Option<&'a Path>,
    /// The cluster's lake bucket (`storage.object_store.bucket` and its settings).
    pub target_s3_lake: Option<&'a S3Lake>,
    pub postgres_dsn: Option<&'a str>,
    /// The cluster's operator realm DSN (`grdr_operator`), which holds `organisation` and `operator_kv`.
    pub operator_postgres_dsn: Option<&'a str>,
    pub nats_url: Option<&'a str>,
    pub nats_credentials: Option<&'a str>,
    pub ca_pem: Option<&'a str>,
    /// The cluster's Keys back end settings (`keys.config_file`); unset means a `local` root
    /// key that moves into the cluster's state directory with the other state.
    pub keys_config: Option<&'a str>,
    /// The cluster's shared outbox key (`storage.outbox.key_file`).
    pub outbox_key_file: Option<&'a Path>,
    pub dry_run: bool,
    pub resume: bool,
}

struct Plan {
    profile: ProfileKind,
    inventory: SourceInventory,
    directory: Vec<organisations::SourceOrganisation>,
    operator: operator::OperatorRows,
    outbox: outbox::SourceOutbox,
    /// From [`outbox::SourceOutbox::needs_import`].
    outbox_import: bool,
    /// Read when `outbox_import` is set, and handed to the outbox import when the run
    /// connects.
    outbox_key: Option<AeadKey>,
    keys: keys::PreparedKeys,
    layout: ClusterLayout,
    resume: bool,
    chunk_bytes: usize,
    bus_batch: usize,
    key_bounds: state::KeyFileBounds,
}

impl Plan {
    fn source(&self, name: &str) -> Result<&Path, CodedError> {
        self.inventory.path_of(name).ok_or_else(|| {
            CodedError::new(
                CODE_MIGRATE_SOURCE_INVALID,
                format!("The source has no {name}."),
                "Point --from-data-dir at the stopped embedded server's data directory.",
            )
        })
    }
}

pub fn run_migrate_command(opts: &MigrateOptions<'_>, json: bool) -> ExitCode {
    match migrate_embedded(opts) {
        Ok(report) => report::print(&report, json),
        Err(err) => {
            eprintln!("{} (next: {})", err, err.next_step);
            ExitCode::FAILURE
        }
    }
}

/// Moves a stopped embedded installation into an `ha` or `distributed` cluster. The target
/// must pass preflight first; nothing reaches the target directories until every copy
/// verifies.
pub fn migrate_embedded(opts: &MigrateOptions<'_>) -> Result<MigrationReport, CodedError> {
    let mut plan = plan(opts)?;
    target::preflight_gate(plan.profile, opts, &plan.layout)?;
    if opts.dry_run {
        return execute(&plan, opts, None);
    }
    let mut targets = target::connect(plan.profile, opts, &plan.layout)?;
    targets.outbox = plan.outbox_key.take().map(|key| {
        Arc::new(SealedOutboxImport::new(
            Arc::clone(&targets.relational),
            OutboxSeal::new(key),
        )) as Arc<dyn OutboxImportPort>
    });
    execute(&plan, opts, Some(&targets))
}

fn plan(opts: &MigrateOptions<'_>) -> Result<Plan, CodedError> {
    let to = opts.to_profile.ok_or_else(|| {
        CodedError::new(
            CODE_MIGRATE_INVALID_TARGET,
            "The migration needs a target profile.",
            "Pass --to ha or --to distributed, or --config with the target's boot configuration.",
        )
    })?;
    let profile = target::parse_target_profile(to)?;
    target::required_targets(profile, opts)?;
    let inventory = source::inspect_source(opts.from_data_dir)?;
    let layout = ClusterLayout::resolve(profile.as_str(), opts)?;
    for (entry, path) in &inventory.entries {
        if entry.migration == Migration::Keys {
            keys::plan_entry(entry, path)?;
        }
    }
    for (dir, _) in layout.local_dirs() {
        if dirs_overlap(opts.from_data_dir, dir) {
            return Err(CodedError::new(
                CODE_MIGRATE_INVALID_TARGET,
                format!(
                    "Target directory `{}` overlaps the embedded source `{}`.",
                    dir.display(),
                    opts.from_data_dir.display()
                ),
                "Migrate into directories outside the embedded data directory.",
            ));
        }
    }
    let fingerprint = &inventory.fingerprint;
    for (dir, label) in layout.local_dirs() {
        stage::target_dir_state(dir, label, opts.resume, fingerprint)?;
    }
    let limits = grdr_schema::limits::load_embedded_limits().map_err(|e| {
        CodedError::new(
            CODE_MIGRATE_SOURCE_INVALID,
            format!("Embedded operational limits failed to load: {e}"),
            "Rebuild grdr from a tree with a valid contracts/limits.toml.",
        )
    })?;
    let directory = organisations::read_source(inventory.path_of(ORGANISATION_FILE))?;
    let operator = operator::read_source(inventory.path_of(ORGANISATION_FILE))?;
    let outbox = outbox::read_source(&inventory)?;
    let outbox_import = outbox.needs_import(opts.resume);
    let outbox_key = if outbox_import {
        let path = opts
            .outbox_key_file
            .ok_or_else(|| outbox::missing_key(&outbox))?;
        Some(crate::server_preflight::boot::read_outbox_key(path)?)
    } else {
        None
    };
    let key_bounds = state::KeyFileBounds {
        deployment_key_set_bytes: usize::try_from(limits.server.keys.max_deployment_key_set_bytes)
            .unwrap_or(usize::MAX),
        root_key_bytes: grdr_keys::max_root_key_file_bytes(
            limits.server.keys.max_root_key_versions,
        ),
    };
    let keys = keys::prepare(opts.keys_config, limits.server.keys)?;
    let plan = Plan {
        profile,
        inventory,
        directory,
        operator,
        outbox,
        outbox_import,
        outbox_key,
        keys,
        layout,
        resume: opts.resume,
        chunk_bytes: limits.server.relational.migration_copy_chunk_bytes,
        bus_batch: limits.server.relational.migration_bus_batch,
        key_bounds,
    };
    copy::check_source_tables(plan.source(RELATIONAL_FILE)?)?;
    if matches!(plan.layout.lake, LakeTarget::Bucket(_))
        && let Some(blobs) = plan.inventory.path_of(BLOBS_DIR)
    {
        objects::validate_source_for_bucket(blobs)?;
    }
    Ok(plan)
}

/// Runs a migration against connected targets; `None` counts and digests the source
/// without writing anything.
fn execute(
    plan: &Plan,
    opts: &MigrateOptions<'_>,
    targets: Option<&Targets>,
) -> Result<MigrationReport, CodedError> {
    let rel_path = plan.source(RELATIONAL_FILE)?;
    let owners = copy::discover_organisations(rel_path)?;
    organisations::check_covers(&plan.directory, &owners)?;
    let orgs: Vec<SingleCtx> = owners.into_iter().map(SingleCtx::new).collect();
    outbox::check_organisations(&plan.outbox, &orgs)?;
    let (verification, signer) = match targets {
        None => (copy_everything(plan, &orgs, None, None)?, None),
        Some(t) => write_targets(plan, opts, t, &orgs)?,
    };
    let signed = plan.outbox.signed_webhooks();
    let delivery_signing = (!signed.is_empty()).then(|| DeliverySigningReport {
        destinations: signed,
        key_id: signer.as_ref().map(|s| s.key_id.clone()),
        public_key_b64: signer.map(|s| s.public_key_b64),
    });
    Ok(MigrationReport {
        target_profile: plan.profile.as_str().to_string(),
        dry_run: targets.is_none(),
        organisations_migrated: orgs.len(),
        state_dir: plan.layout.state_dir.display().to_string(),
        lake: plan.layout.report(),
        verification,
        delivery_signing,
        internal_egress: plan.outbox.internal_egress(),
        destination_secrets: plan.outbox.destination_secrets(),
    })
}

fn write_targets(
    plan: &Plan,
    opts: &MigrateOptions<'_>,
    t: &Targets,
    orgs: &[SingleCtx],
) -> Result<(Vec<ParityRecord>, Option<OutboxDeliverySigner>), CodedError> {
    let fingerprint = plan.inventory.fingerprint.as_str();
    let source_dir = opts.from_data_dir.display().to_string();
    let lease = target::take_import_lease(t.leases.as_ref(), fingerprint)?;
    let admitted = admit(plan, opts, t, orgs, &lease).and_then(|()| delivery_signer(t));
    let signer = match admitted {
        Ok(signer) => signer,
        Err(err) => {
            if lease.fresh {
                let _ = target::release_import_lease(t.leases.as_ref(), &lease);
            }
            return Err(err);
        }
    };
    for org in orgs {
        target::write_marker(
            &t.relational,
            org,
            MarkerState::InProgress,
            &source_dir,
            fingerprint,
        )
        .map_err(incomplete)?;
    }
    let staged = StagedPair::create(plan.layout.lake_dir(), &plan.layout.state_dir, fingerprint)
        .map_err(incomplete)?;
    let copied = copy_everything(plan, orgs, Some(t), Some(&staged)).and_then(|v| {
        t.leases
            .raise_fence_floor(jobs::fence_floor(&plan.inventory)?)
            .map(|()| v)
    });
    let mut verification = match copied {
        Ok(v) => v,
        Err(err) => {
            staged.discard();
            return Err(incomplete(err));
        }
    };
    if let Some(bad) = verification.iter().find(|r| !r.matches()) {
        staged.discard();
        return Err(incomplete(CodedError::new(
            CODE_MIGRATE_PARITY,
            format!(
                "`{}` did not verify: source {} items ({} {}), target {} items ({} {}).",
                bad.item,
                bad.source_count,
                bad.digest_algorithm.label(),
                bad.source_digest,
                bad.target_count,
                bad.digest_algorithm.label(),
                bad.target_digest
            ),
            "Inspect the target.",
        )));
    }
    // Last before the commit, so a run that stops earlier creates no root key and stores no
    // wrapped server secret; once import begins, any generated root.key lives in state_dir.
    let initial_org = plan
        .directory
        .iter()
        .find(|org| org.initial)
        .map(organisations::SourceOrganisation::id)
        .cloned()
        .or_else(|| orgs.first().map(|ctx| ctx.organisation_id().clone()));
    match keys::import_into(plan, t, &staged, initial_org) {
        Ok(imported) => verification.extend(imported),
        Err(err) => {
            staged.discard();
            return Err(incomplete(err));
        }
    }
    staged.commit().map_err(incomplete)?;
    for org in orgs {
        target::write_marker(
            &t.relational,
            org,
            MarkerState::Complete,
            &source_dir,
            fingerprint,
        )
        .map_err(incomplete)?;
    }
    target::release_import_lease(t.leases.as_ref(), &lease).map_err(incomplete)?;
    for (dir, _) in plan.layout.local_dirs() {
        stage::clear_stamp(dir);
    }
    Ok((verification, signer))
}

/// Opens the cluster's delivery signing key with the supplied outbox key, creating it on a
/// database no cluster server has started on, so a wrong key fails here and not as a
/// cluster that silently drops every destination.
fn delivery_signer(t: &Targets) -> Result<Option<OutboxDeliverySigner>, CodedError> {
    let Some(port) = t.outbox.as_deref() else {
        return Ok(None);
    };
    match port.delivery_signer()? {
        OutboxDeliveryKey::Opened(signer) => Ok(Some(signer)),
        OutboxDeliveryKey::SealedByAnotherKey => Err(CodedError::new(
            CODE_MIGRATE_OUTBOX_KEY,
            "The outbox key file is not the key this cluster's servers use: it does not open the database's delivery signing key.",
            "Pass the cluster's storage.outbox.key_file with --config or --outbox-key-file, then retry.",
        )),
    }
}

/// Refuses an organisation, operator realm or bus partition the target already holds, unless
/// it belongs to an earlier run of this very migration and `--resume` was passed.
fn admit(
    plan: &Plan,
    opts: &MigrateOptions<'_>,
    t: &Targets,
    orgs: &[SingleCtx],
    lease: &ImportLease,
) -> Result<(), CodedError> {
    organisations::ensure_target_free(t.organisations.as_ref(), &plan.directory)?;
    target::refuse_running_cluster(t.leases.as_ref(), orgs)?;
    let rel_path = plan.source(RELATIONAL_FILE)?;
    // A cluster server cannot start while an import lease is held, so operator rows under a
    // lease this run inherited were written by its own earlier attempt.
    if !(opts.resume && !lease.fresh) {
        operator::ensure_target_empty(t.organisations.as_ref(), &plan.operator)?;
    }
    for org in orgs {
        let marker = target::read_marker(&t.relational, org)?;
        target::admit_org(
            marker.as_ref(),
            opts.resume,
            &plan.inventory.fingerprint,
            org,
            || {
                copy::ensure_target_org_empty(&t.relational, rel_path, org)?;
                outbox::ensure_org_empty(t.outbox_rows.as_ref(), org)
            },
        )?;
    }
    if let (Some(nats), false) = (&t.bus, opts.resume) {
        let partitions = bus::source_partitions(plan.source(BUS_FILE)?)?;
        bus::ensure_target_empty(nats, &partitions)?;
    }
    if let (Some(bucket), Some(blobs), false) = (
        t.lake_bucket.as_deref(),
        plan.inventory.path_of(BLOBS_DIR),
        opts.resume,
    ) {
        objects::ensure_bucket_empty(blobs, bucket)?;
    }
    Ok(())
}

fn copy_everything(
    plan: &Plan,
    orgs: &[SingleCtx],
    targets: Option<&Targets>,
    staged: Option<&StagedPair>,
) -> Result<Vec<ParityRecord>, CodedError> {
    let rel_path = plan.source(RELATIONAL_FILE)?;
    let src_rel = SqliteRelationalStore::open(rel_path)?;
    let mut ledger = copy::RowLedger::default();
    let dst_rel = targets.map(|t| t.relational.as_ref());
    for org in orgs {
        copy::copy_org(&src_rel, dst_rel, rel_path, org, &mut ledger)?;
    }
    organisations::copy(
        &plan.directory,
        targets.map(|t| t.organisations.as_ref()),
        &mut ledger,
    )?;
    operator::copy(
        &plan.operator,
        targets.map(|t| t.organisations.as_ref()),
        &mut ledger,
    )?;
    let mut verification = ledger.records(dst_rel.is_some());
    let lake_dir = staged.and_then(StagedPair::lake_staging);
    let state = staged.map(|s| s.state.staging.as_path());
    let home = |h: ClusterHome| match h {
        ClusterHome::StateDir => state,
        ClusterHome::ObjectStoreDir => lake_dir.or(state),
    };
    for (entry, path) in &plan.inventory.entries {
        let dst = match (entry.migration, plan.profile) {
            (Migration::Copy(h), _) => home(h).map(|d| d.join(entry.name)),
            (Migration::Objects, _) => match &plan.layout.lake {
                LakeTarget::Directory(_) => lake_dir.map(Path::to_path_buf),
                LakeTarget::Bucket(_) => {
                    let bucket = targets.and_then(|t| t.lake_bucket.as_deref());
                    verification.push(objects::copy_into_bucket(path, bucket, plan.resume)?);
                    continue;
                }
            },
            (Migration::Bus, ProfileKind::Ha) => state.map(|d| d.join(entry.name)),
            (Migration::Bus, _) => {
                verification.push(replay_bus(plan, path, targets)?);
                continue;
            }
            (Migration::Jobs, _) => {
                let leases = targets.map(|t| t.leases.as_ref() as &dyn grdr_ports::JobPort);
                verification.push(jobs::copy_jobs(path, leases)?);
                continue;
            }
            (Migration::Outbox, _) => {
                verification.push(match targets {
                    None => outbox::plan_outbox(&plan.outbox)?,
                    Some(t) => outbox::copy_outbox(
                        &plan.outbox,
                        outbox::target_port(t, plan.outbox_import)?,
                        orgs,
                        plan.chunk_bytes,
                        plan.bus_batch,
                    )?,
                });
                continue;
            }
            // Keystore secrets are sealed to this host, the lock file belongs to a running
            // server, and the relational rows and organisation directory were copied above.
            (Migration::Keys, _) => {
                if targets.is_none() {
                    verification.push(keys::plan_entry(entry, path)?);
                }
                continue;
            }
            (
                Migration::Rows
                | Migration::HostBound
                | Migration::Runtime
                | Migration::Organisations,
                _,
            ) => continue,
        };
        verification.push(state::copy_entry(
            entry,
            path,
            dst.as_deref(),
            plan.chunk_bytes,
            &plan.key_bounds,
        )?);
    }
    Ok(verification)
}

fn replay_bus(
    plan: &Plan,
    bus_path: &Path,
    targets: Option<&Targets>,
) -> Result<ParityRecord, CodedError> {
    let nats = targets
        .and_then(|t| t.bus.as_ref())
        .map(|b| b as &dyn BusPort);
    if targets.is_some() && nats.is_none() {
        return Err(CodedError::new(
            CODE_MIGRATE_INVALID_TARGET,
            "The distributed target has no NATS connection.",
            "Pass --nats-url.",
        ));
    }
    let partitions = bus::source_partitions(bus_path)?;
    bus::replay_unconsumed_tail(bus_path, &partitions, nats, plan.bus_batch)
}

fn incomplete(err: CodedError) -> CodedError {
    CodedError::new(
        CODE_MIGRATE_INCOMPLETE,
        format!(
            "Migration stopped before finishing; the database is marked incomplete and cluster servers refuse to start on it. Cause: {} {}",
            err.code, err.message
        ),
        format!(
            "{} Then rerun with --resume from the same embedded directory.",
            err.next_step
        ),
    )
}

#[cfg(test)]
fn migrate_with_targets(
    opts: &MigrateOptions<'_>,
    targets: &Targets,
) -> Result<MigrationReport, CodedError> {
    let plan = plan(opts)?;
    execute(&plan, opts, Some(targets))
}

#[cfg(test)]
fn offline_targets(
    relational: grdr_rel_postgres::PostgresRelationalStore,
    organisations: Arc<dyn organisations::DirectoryTarget>,
    leases: Arc<dyn grdr_ports::JobPort>,
    bus: Option<grdr_bus_nats::NatsJetStreamBus>,
    outbox: Option<Arc<dyn OutboxImportPort>>,
) -> Targets {
    let outbox_rows: Arc<dyn grdr_ports::OutboxRowCount> = match &outbox {
        Some(port) => Arc::clone(port) as Arc<dyn grdr_ports::OutboxRowCount>,
        None => Arc::new(grdr_ports_testkit::MemoryOutboxImport::default()),
    };
    let relational = Arc::new(relational);
    Targets {
        relational,
        organisations,
        leases,
        bus,
        outbox,
        outbox_rows,
        lake_bucket: None,
    }
}

#[cfg(test)]
#[path = "server_migrate_tests.rs"]
mod tests;
