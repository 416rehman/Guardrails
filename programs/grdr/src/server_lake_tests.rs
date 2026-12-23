// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use clap::Parser;

use grdr_crypto::load_or_create_keypair;
use grdr_ports::{EventsPort, LakeBatch, LakeQueryIr, LakeRecord, RetentionClass, TenantCtx};
use grdr_server_config::dir_lock::CODE_DIR_IN_USE;

use super::*;
use crate::server_cmd::ServerCommand;

const ORG: &str = "org-embedded";
const SESSION: &str = "sess-rebuild";
const OBSERVED_MS: i64 = 1_700_000_000_000;
const SERVER_HOLDER: &str = "grdr-server/local";
const SERVER_TTL_MS: i64 = 15_000;
const RECORDS: u64 = 5;

#[derive(Parser)]
struct ServerCli {
    #[command(subcommand)]
    cmd: ServerCommand,
}

struct DataDir(PathBuf);

impl DataDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "grdr-lake-rebuild-{label}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn catalogue(&self) -> PathBuf {
        self.0.join(LAKE_CATALOGUE_FILE)
    }
}

impl Drop for DataDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn record(seq: u64) -> LakeRecord {
    LakeRecord {
        event_id: format!("evt-{seq}"),
        device_id: "dev-1".into(),
        epoch: 1,
        lane: "activity".into(),
        seq,
        retention_class: RetentionClass::Activity,
        category: "tool".into(),
        root_session_id: SESSION.into(),
        session_id: SESSION.into(),
        tool_call_id: None,
        observed_time_ms: OBSERVED_MS,
        monotonic_ns: seq,
        received_at_ms: OBSERVED_MS,
        schema_rev: 1,
        fields: BTreeMap::new(),
        content_fields: BTreeMap::new(),
        observables: Vec::new(),
    }
}

fn ctx() -> SingleCtx {
    SingleCtx::new(OrgId::new(ORG).unwrap())
}

fn open_test_lake(dir: &DataDir) -> LakeStore<FilesystemBlobStore> {
    open_lake(&dir.0).unwrap()
}

fn timeline(lake: &LakeStore<FilesystemBlobStore>) -> Result<Vec<String>, CodedError> {
    let result = lake.execute_query_ir(
        &TenantCtx::Single(ctx()),
        &LakeQueryIr::Timeline {
            root_session_id: SESSION.into(),
            time_window: None,
            include_content: false,
            limit: 1_000,
        },
    )?;
    Ok(result
        .rows
        .into_iter()
        .filter_map(|row| row.event_id)
        .collect())
}

fn expected_event_ids() -> Vec<String> {
    (0..RECORDS).map(|seq| format!("evt-{seq}")).collect()
}

/// A data directory a server has written and stopped: one flushed segment, its lease freed.
fn stopped_server_dir(label: &str) -> DataDir {
    let dir = DataDir::new(label);
    load_or_create_keypair(&dir.0.join(LAKE_KEK_FILE)).unwrap();
    let jobs = SqliteJobJournal::open(&dir.0.join(JOBS_FILE)).unwrap();
    let held = jobs
        .acquire_lease(EVENT_STORE_LEASE, SERVER_HOLDER, OBSERVED_MS, SERVER_TTL_MS)
        .unwrap();
    let LeaseAcquireOutcome::Acquired(record_held) = held else {
        panic!("the seeded server must take the lease");
    };
    let LeaseState::Held { fence, .. } = record_held.state else {
        panic!("the seeded lease must be held");
    };
    let lake = open_test_lake(&dir);
    lake.append(
        &ctx(),
        fence,
        &LakeBatch {
            partition: 0,
            bus_offset: 1,
            lane: "activity".into(),
            records: (0..RECORDS).map(record).collect(),
            archive_bytes: Vec::new(),
        },
    )
    .unwrap();
    lake.flush(&ctx(), fence, OBSERVED_MS + 1_000, OBSERVED_MS)
        .unwrap();
    jobs.release_lease(EVENT_STORE_LEASE, SERVER_HOLDER, fence)
        .unwrap();
    dir
}

/// The catalogue decides which segments are oversized, and the current writer cannot seal
/// one above a bound, so the seeded segment is recorded as one above the byte bound.
fn record_segment_above_the_byte_bound(dir: &DataDir) {
    let catalogue = rusqlite::Connection::open(dir.catalogue()).unwrap();
    let changed = catalogue
        .execute(
            "UPDATE lake_segments SET size_bytes = ?1",
            rusqlite::params![byte_bound_i64() + 1],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

fn segment_sizes(dir: &DataDir) -> Vec<i64> {
    let catalogue = rusqlite::Connection::open(dir.catalogue()).unwrap();
    let mut stmt = catalogue
        .prepare("SELECT size_bytes FROM lake_segments WHERE logical_deleted_at_ms IS NULL")
        .unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn byte_bound_i64() -> i64 {
    let bound = grdr_schema::limits::embedded_limits()
        .unwrap()
        .server
        .lake
        .segment_max_bytes;
    i64::try_from(bound).unwrap()
}

#[test]
fn rebuild_rewrites_the_oversized_segment_and_the_timeline_reads_afterwards() {
    let dir = stopped_server_dir("repair");
    record_segment_above_the_byte_bound(&dir);

    let report = rebuild_embedded_lake(&dir.0, ORG, OBSERVED_MS + 2_000).unwrap();

    assert_eq!(
        report,
        RebuildReport {
            organisation: ORG.into(),
            segments_rewritten: 1,
            segments_created: 1,
            segments_held: 0,
            rows_rewritten: RECORDS,
        }
    );
    let sizes = segment_sizes(&dir);
    assert_eq!(sizes.len(), 1);
    assert!(sizes.iter().all(|size| *size <= byte_bound_i64()));
    assert_eq!(
        timeline(&open_test_lake(&dir)).unwrap(),
        expected_event_ids()
    );
}

#[test]
fn a_second_rebuild_finds_nothing_to_rewrite() {
    let dir = stopped_server_dir("idempotent");
    record_segment_above_the_byte_bound(&dir);
    rebuild_embedded_lake(&dir.0, ORG, OBSERVED_MS + 2_000).unwrap();

    let again = rebuild_embedded_lake(&dir.0, ORG, OBSERVED_MS + 3_000).unwrap();

    assert_eq!(again.segments_rewritten, 0);
    assert_eq!(again.rows_rewritten, 0);
}

#[test]
fn the_rebuild_frees_the_lease_so_the_server_can_start_again() {
    let dir = stopped_server_dir("release");
    rebuild_embedded_lake(&dir.0, ORG, OBSERVED_MS + 2_000).unwrap();

    let jobs = SqliteJobJournal::open(&dir.0.join(JOBS_FILE)).unwrap();
    let outcome = jobs
        .acquire_lease(
            EVENT_STORE_LEASE,
            SERVER_HOLDER,
            OBSERVED_MS + 2_001,
            SERVER_TTL_MS,
        )
        .unwrap();

    assert!(matches!(outcome, LeaseAcquireOutcome::Acquired(_)));
}

#[test]
fn rebuild_refuses_while_another_writer_holds_the_lease() {
    let dir = stopped_server_dir("lease");
    record_segment_above_the_byte_bound(&dir);
    let jobs = SqliteJobJournal::open(&dir.0.join(JOBS_FILE)).unwrap();
    jobs.acquire_lease(
        EVENT_STORE_LEASE,
        SERVER_HOLDER,
        OBSERVED_MS + 1_500,
        SERVER_TTL_MS,
    )
    .unwrap();

    let err = rebuild_embedded_lake(&dir.0, ORG, OBSERVED_MS + 2_000).unwrap_err();

    assert_eq!(err.code, CODE_LAKE_WRITER_ACTIVE);
    assert!(err.message.contains(SERVER_HOLDER));
    assert!(
        segment_sizes(&dir)
            .iter()
            .all(|size| *size > byte_bound_i64())
    );
}

#[test]
fn rebuild_refuses_while_a_server_process_holds_the_directory() {
    let dir = stopped_server_dir("dirlock");
    let _server = DirLock::acquire(&dir.0).unwrap();

    let err = rebuild_embedded_lake(&dir.0, ORG, OBSERVED_MS + 2_000).unwrap_err();

    assert_eq!(err.code, CODE_DIR_IN_USE);
}

#[test]
fn rebuild_refuses_a_directory_that_holds_no_lake_and_creates_nothing() {
    let dir = DataDir::new("empty");

    let err = rebuild_embedded_lake(&dir.0, ORG, OBSERVED_MS).unwrap_err();

    assert_eq!(err.code, CODE_LAKE_REBUILD_TARGET);
    assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 0);
}

#[test]
fn rebuild_refuses_an_invalid_organisation_before_touching_the_directory() {
    let dir = stopped_server_dir("org");

    let err = rebuild_embedded_lake(&dir.0, " ", OBSERVED_MS).unwrap_err();

    assert_eq!(err.code, grdr_ports::CODE_TENANT_INVALID_ID);
}

#[test]
fn the_report_serialises_the_counts_for_scripts() {
    let json = serde_json::to_value(RebuildReport {
        organisation: ORG.into(),
        segments_rewritten: 2,
        segments_created: 5,
        segments_held: 1,
        rows_rewritten: 300,
    })
    .unwrap();

    assert_eq!(json["segments_rewritten"], 2);
    assert_eq!(json["segments_created"], 5);
    assert_eq!(json["rows_rewritten"], 300);
}

#[test]
fn the_command_needs_an_organisation_and_accepts_json() {
    assert!(ServerCli::try_parse_from(["grdr", "lake", "rebuild"]).is_err());

    let parsed = ServerCli::try_parse_from([
        "grdr",
        "lake",
        "rebuild",
        "--org",
        ORG,
        "--data-dir",
        "state",
        "--json",
    ])
    .unwrap();
    let ServerCommand::Lake {
        action: LakeCommand::Rebuild(args),
    } = parsed.cmd
    else {
        panic!("expected the lake rebuild command");
    };
    assert_eq!(args.org, ORG);
    assert!(args.json);
}

fn boot_args() -> RebuildArgs {
    RebuildArgs {
        org: ORG.into(),
        config: None,
        data_dir: None,
        json: false,
    }
}

#[test]
fn an_embedded_boot_configuration_names_the_data_directory() {
    let env = |name: &str| match name {
        "GRDR_SERVER_PROFILE" => Some("embedded".to_owned()),
        "GRDR_DATA_DIR" => Some("state".to_owned()),
        _ => None,
    };

    let dir = resolve_data_dir(&boot_args(), &env).unwrap();

    assert!(dir.ends_with("state"));
}

#[test]
fn a_cluster_profile_is_refused_with_its_own_code() {
    let env = |name: &str| match name {
        "GRDR_SERVER_PROFILE" => Some("ha".to_owned()),
        _ => None,
    };

    let err = resolve_data_dir(&boot_args(), &env).unwrap_err();

    assert_eq!(err.code, CODE_LAKE_REBUILD_TARGET);
}

#[test]
fn a_failed_command_exits_non_zero() {
    let dir = DataDir::new("exit");
    let code = handle_lake_command(LakeCommand::Rebuild(RebuildArgs {
        org: ORG.into(),
        config: None,
        data_dir: Some(dir.0.clone()),
        json: true,
    }));

    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
}
