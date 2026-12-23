// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr server lake rebuild`: repairs the lake segments of one organisation through the
//! library's own rebuild. The command opens the lake the way the embedded server does and
//! holds the writer lease while it runs (design 20 section 7).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use jiff::Timestamp;
use serde::Serialize;

use grdr_blob::FilesystemBlobStore;
use grdr_crypto::{KeyFileScope, read_existing_keypair_with_scope};
use grdr_jobs::SqliteJobJournal;
use grdr_lake::{LakeRebuildResult, LakeStore};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{
    FencingToken, JobPort, LeaseAcquireOutcome, LeaseState, OrgId, ProfileKind, SingleCtx,
};
use grdr_server_config::dir_lock::DirLock;
use grdr_server_config::state_layout::{
    BLOBS_DIR, EVENT_STORE_LEASE, JOBS_FILE, LAKE_CATALOGUE_FILE, LAKE_KEK_FILE,
};
use grdr_server_config::{BOOT_CONFIG_PATH_ENV, BootSettings};

use crate::server_preflight::boot::verify_boot_file_trust;

pub const CODE_LAKE_WRITER_ACTIVE: &str = "GRDR-LAKE-0007";
pub const CODE_LAKE_REBUILD_TARGET: &str = "GRDR-LAKE-0008";

/// The key derivation domain `grdr-server` uses for the lake key in
/// `programs/grdr-server/src/store/persistence.rs`; a different domain reads nothing.
const LAKE_KEK_DOMAIN: &str = "lake.kek.v1";
const REBUILD_HOLDER_PREFIX: &str = "grdr-server-lake-rebuild";

#[derive(Debug, Subcommand)]
pub enum LakeCommand {
    /// Rewrite an organisation's oversized lake segments into readable ones, so its searches
    /// and session views work again.
    Rebuild(RebuildArgs),
}

#[derive(Debug, Args)]
pub struct RebuildArgs {
    /// The organisation whose lake to repair.
    #[arg(long)]
    org: String,

    /// The server's boot configuration; its data directory is used unless --data-dir is given.
    #[arg(long, env = BOOT_CONFIG_PATH_ENV)]
    config: Option<PathBuf>,

    /// The embedded server's data directory. The server must be stopped.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct RebuildReport {
    pub organisation: String,
    pub segments_rewritten: usize,
    pub segments_created: usize,
    /// Segments left alone because a legal hold covers them.
    pub segments_held: usize,
    pub rows_rewritten: u64,
}

/// The event-store writer lease, taken under this command's own holder name.
struct WriterLease<'a> {
    jobs: &'a dyn JobPort,
    holder: String,
    fence: FencingToken,
}

impl From<LakeRebuildResult> for RebuildReport {
    fn from(result: LakeRebuildResult) -> Self {
        Self {
            organisation: result.organisation_id.as_str().to_owned(),
            segments_rewritten: result.segments_rewritten,
            segments_created: result.segments_created,
            segments_held: result.segments_held,
            rows_rewritten: result.rows_rewritten,
        }
    }
}

impl<'a> WriterLease<'a> {
    fn acquire(jobs: &'a dyn JobPort, now_ms: i64) -> Result<Self, CodedError> {
        let holder = format!("{REBUILD_HOLDER_PREFIX}/{}", uuid::Uuid::now_v7().simple());
        let outcome = jobs.acquire_lease(EVENT_STORE_LEASE, &holder, now_ms, lease_ttl_ms()?)?;
        match outcome {
            LeaseAcquireOutcome::Acquired(record) => match record.state {
                LeaseState::Held { fence, .. } => Ok(Self {
                    jobs,
                    holder,
                    fence,
                }),
                LeaseState::Vacant | LeaseState::Expired { .. } => {
                    Err(writer_active("an unknown holder"))
                }
            },
            LeaseAcquireOutcome::Contended { current_holder, .. } => {
                Err(writer_active(&current_holder))
            }
        }
    }

    fn release(self) -> Result<(), CodedError> {
        self.jobs
            .release_lease(EVENT_STORE_LEASE, &self.holder, self.fence)
            .map(|_| ())
    }
}

pub fn handle_lake_command(cmd: LakeCommand) -> ExitCode {
    match cmd {
        LakeCommand::Rebuild(args) => run_rebuild(&args),
    }
}

fn run_rebuild(args: &RebuildArgs) -> ExitCode {
    let env = |name: &str| std::env::var(name).ok();
    let outcome = resolve_data_dir(args, &env)
        .and_then(|dir| rebuild_embedded_lake(&dir, &args.org, Timestamp::now().as_millisecond()));
    let report = match outcome {
        Ok(report) => report,
        Err(err) => {
            eprintln!("{} (next: {})", err, err.next_step);
            return ExitCode::FAILURE;
        }
    };
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(out) => println!("{out}"),
            Err(err) => {
                eprintln!("{CODE_STORE_IO}: failed encoding the rebuild report: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        print_human(&report);
    }
    ExitCode::SUCCESS
}

fn resolve_data_dir(
    args: &RebuildArgs,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<PathBuf, CodedError> {
    if let Some(dir) = &args.data_dir {
        return Ok(dir.clone());
    }
    let settings =
        BootSettings::load_installed(args.config.as_deref(), env, &verify_boot_file_trust)?;
    let boot = settings.resolve()?;
    match (boot.profile, boot.data_dir) {
        (ProfileKind::Embedded, Some(dir)) => Ok(dir),
        (ProfileKind::Embedded, None) => Err(rebuild_target(
            "The boot configuration names no data directory.",
            "Set server.data_dir in the boot configuration, or pass --data-dir.",
        )),
        (ProfileKind::Ha | ProfileKind::Distributed, _) => Err(rebuild_target(
            "`grdr server lake rebuild` reads an embedded server's data directory; the cluster profiles keep the writer lease in the database.",
            "Run it against the embedded data directory with --data-dir.",
        )),
    }
}

/// Rebuilds `org`'s oversized segments in the embedded lake under `dir`.
///
/// The directory lock keeps a server off the directory for the whole run; the lease is
/// held with the ordinary expiry because that lock, not the lease, covers a long rebuild.
pub fn rebuild_embedded_lake(
    dir: &Path,
    org: &str,
    now_ms: i64,
) -> Result<RebuildReport, CodedError> {
    let ctx = SingleCtx::new(OrgId::new(org)?);
    require_lake(dir)?;
    let _dir_lock = DirLock::acquire(dir)?;
    let lake = open_lake(dir)?;
    let jobs = SqliteJobJournal::open(&dir.join(JOBS_FILE))?;
    let lease = WriterLease::acquire(&jobs, now_ms)?;
    let rebuilt = lake.rebuild_oversized_segments(&ctx, lease.fence, now_ms);
    if let Err(err) = lease.release() {
        eprintln!("{err} (next: the lease lapses by itself; a server can start once it has)");
    }
    rebuilt.map(RebuildReport::from)
}

/// Refuses a directory that holds no lake, so a mistyped path never gets an empty one.
fn require_lake(dir: &Path) -> Result<(), CodedError> {
    let missing = [LAKE_CATALOGUE_FILE, LAKE_KEK_FILE]
        .into_iter()
        .find(|name| !dir.join(name).is_file());
    match missing {
        None => Ok(()),
        Some(name) => Err(rebuild_target(
            format!("`{}` has no `{name}`, so it holds no lake.", dir.display()),
            "Pass the data directory of the embedded server whose lake you want to repair.",
        )),
    }
}

pub(crate) fn open_lake(dir: &Path) -> Result<LakeStore<FilesystemBlobStore>, CodedError> {
    let kek_path = dir.join(LAKE_KEK_FILE);
    let keypair = read_existing_keypair_with_scope(&kek_path, KeyFileScope::User)
        .map_err(|err| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Failed reading the lake key: {err}"),
                "Verify the key file's owner and permissions in the data directory.",
            )
        })?
        .ok_or_else(|| {
            rebuild_target(
                format!("`{}` has no lake key.", kek_path.display()),
                "Pass the data directory of the embedded server whose lake you want to repair.",
            )
        })?;
    LakeStore::open(
        &dir.join(LAKE_CATALOGUE_FILE),
        FilesystemBlobStore::open(&dir.join(BLOBS_DIR))?,
        keypair.derive_aead_key(LAKE_KEK_DOMAIN),
    )
}

fn lease_ttl_ms() -> Result<i64, CodedError> {
    let limits = grdr_schema::limits::embedded_limits().map_err(|err| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Embedded operational limits failed to load: {err}"),
            "Reinstall from a release with a valid limits file.",
        )
    })?;
    i64::try_from(limits.server.relational.writer_lease_ttl_ms).map_err(|_| {
        CodedError::new(
            CODE_STORE_IO,
            "The writer lease expiry does not fit a timestamp.",
            "Reinstall from a release with a valid limits file.",
        )
    })
}

fn writer_active(holder: &str) -> CodedError {
    CodedError::new(
        CODE_LAKE_WRITER_ACTIVE,
        format!("`{holder}` holds the lake's writer lease, so nothing was rebuilt."),
        "Stop the server, wait for its lease to lapse if it crashed, then run the rebuild again.",
    )
}

fn rebuild_target(message: impl Into<String>, next_step: &str) -> CodedError {
    CodedError::new(CODE_LAKE_REBUILD_TARGET, message, next_step)
}

fn print_human(report: &RebuildReport) {
    println!(
        "Lake rebuild for {}: {} segments rewritten into {}, {} rows rewritten.",
        report.organisation,
        report.segments_rewritten,
        report.segments_created,
        report.rows_rewritten
    );
    if report.segments_held > 0 {
        println!(
            "{} segments were left as they are because a legal hold covers them.",
            report.segments_held
        );
    }
}

#[cfg(test)]
#[path = "server_lake_tests.rs"]
mod tests;
