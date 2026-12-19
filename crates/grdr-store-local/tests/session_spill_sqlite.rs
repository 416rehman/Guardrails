// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The SQLite cold tier behind the core session hot caches (`docs/design/06`, `11` section 4).

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_model::ApprovalGrade;
use grdr_schema::cold_store::{ColdRow, ColdStore, ColdTable};
use grdr_schema::limits::EndpointSessionLimits;
use grdr_session_join::{
    EdgeKind, GraphNodeKind, LineageDepthConstraints, LineageEdge, LineageGraph,
    SessionCloseTrigger, SessionRegistry, StartBasis,
};
use grdr_store_local::session_spill::SessionSpillDb;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new() -> Result<Self, Box<dyn Error>> {
        let id = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("grdr-session-spill-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn db_path(&self) -> PathBuf {
        self.path.join("session-spill.db")
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn limits() -> EndpointSessionLimits {
    EndpointSessionLimits {
        hot_lineage_edges: 4,
        hot_tracked_sessions: 3,
        hot_engine_counters: 2,
        spill_batch: 2,
        cold_lineage_edges_max: 1_000,
        cold_sessions_max: 1_000,
    }
}

fn open(path: &Path, limits: &EndpointSessionLimits) -> Result<SessionSpillDb, Box<dyn Error>> {
    Ok(SessionSpillDb::open_fresh(path, limits)?)
}

fn edge(from: &str, to: &str, at_ms: u64) -> LineageEdge {
    LineageEdge {
        from_id: from.to_owned(),
        from_kind: GraphNodeKind::Process,
        to_id: to.to_owned(),
        to_kind: GraphNodeKind::Process,
        kind: EdgeKind::Fork,
        grade: ApprovalGrade::G1,
        observed_at_ms: at_ms,
    }
}

fn chain(graph: &mut LineageGraph, length: u64) -> Result<(), Box<dyn Error>> {
    for n in 0..length {
        graph.add_edge(edge(&format!("n{n}"), &format!("n{}", n + 1), n))?;
    }
    Ok(())
}

fn row(key: &str, link: &str, payload: &[u8]) -> ColdRow {
    ColdRow {
        key: key.to_owned(),
        link: link.to_owned(),
        payload: payload.to_vec(),
    }
}

#[test]
fn lineage_past_the_hot_limit_spills_to_sqlite_and_ancestors_resolve() {
    let dir = ScratchDir::new().unwrap();
    let limits = limits();
    let db = open(&dir.db_path(), &limits).unwrap();
    let mut graph = LineageGraph::with_cold_store(&limits, Box::new(db.clone())).unwrap();
    chain(&mut graph, 30).unwrap();

    assert!(graph.hot_edges().len() <= limits.hot_lineage_edges);
    assert!(!db.by_key(ColdTable::LineageEdges, "n0").unwrap().is_empty());
    let ancestors = graph.ancestors_bounded("n30", 32).unwrap();
    let expected: Vec<String> = (0..30).rev().map(|n| format!("n{n}")).collect();
    assert_eq!(ancestors, expected);
}

#[test]
fn ended_sessions_spill_to_sqlite_and_resume_restores_their_metadata() {
    let dir = ScratchDir::new().unwrap();
    let limits = limits();
    let db = open(&dir.db_path(), &limits).unwrap();
    let mut reg =
        SessionRegistry::with_cold_store("boot-1", &limits, Box::new(db.clone())).unwrap();
    let depth = LineageDepthConstraints {
        max_depth: 5,
        current_depth: 2,
    };
    reg.adopt_running_session("s0", "agent-alpha", true, depth, 0)
        .unwrap();
    reg.apply_close_trigger("s0", SessionCloseTrigger::SocketSilenceTimeout, 1)
        .unwrap();
    for n in 1..20_u64 {
        let id = format!("s{n}");
        reg.open_default_session(&id, "agent", StartBasis::Launched, n)
            .unwrap();
        reg.apply_close_trigger(&id, SessionCloseTrigger::SocketSilenceTimeout, n)
            .unwrap();
    }

    assert!(reg.sessions().len() <= limits.hot_tracked_sessions);
    assert!(reg.get("s0").is_none());
    assert_eq!(db.by_key(ColdTable::Sessions, "s0").unwrap().len(), 1);

    let resumed = reg.resume_session("s0", "s0-resumed", 100).unwrap();
    assert!(resumed.started_before_install());
    assert_eq!(resumed.agent_id, "agent-alpha");
    assert_eq!(resumed.depth, depth);

    assert!(reg.recall("s0").unwrap());
    assert!(db.by_key(ColdTable::Sessions, "s0").unwrap().is_empty());
    let recalled = reg.get("s0").unwrap();
    assert!(recalled.started_before_install());
    assert_eq!(recalled.agent_id, "agent-alpha");
    assert_eq!(recalled.depth, depth);
}

#[test]
fn the_cold_table_keeps_only_its_newest_rows() {
    let dir = ScratchDir::new().unwrap();
    let mut limits = limits();
    limits.cold_lineage_edges_max = 5;
    let mut db = open(&dir.db_path(), &limits).unwrap();
    let rows: Vec<ColdRow> = (0..9)
        .map(|n| row(&format!("k{n}"), &format!("l{n}"), &[n]))
        .collect();
    db.append(ColdTable::LineageEdges, &rows).unwrap();

    assert!(db.by_key(ColdTable::LineageEdges, "k3").unwrap().is_empty());
    assert_eq!(
        db.by_key(ColdTable::LineageEdges, "k4").unwrap(),
        vec![vec![4]]
    );
    assert_eq!(
        db.by_link(ColdTable::LineageEdges, "l8").unwrap(),
        vec![vec![8]]
    );
}

#[test]
fn a_failed_append_changes_nothing() {
    let dir = ScratchDir::new().unwrap();
    let mut db = open(&dir.db_path(), &limits()).unwrap();
    db.append(ColdTable::Sessions, &[row("s1", "", b"one")])
        .unwrap();
    let err = db
        .append(
            ColdTable::Sessions,
            &[row("s2", "", b"two"), row("s1", "", b"duplicate")],
        )
        .unwrap_err();
    assert!(err.detail.starts_with("GRDR-LSTORE-0020"), "{err}");
    assert!(db.by_key(ColdTable::Sessions, "s2").unwrap().is_empty());
    assert_eq!(
        db.by_key(ColdTable::Sessions, "s1").unwrap(),
        vec![b"one".to_vec()]
    );
}

#[test]
fn taking_a_row_removes_it() {
    let dir = ScratchDir::new().unwrap();
    let mut db = open(&dir.db_path(), &limits()).unwrap();
    db.append(ColdTable::Sessions, &[row("s1", "", b"one")])
        .unwrap();
    assert_eq!(
        db.take_by_key(ColdTable::Sessions, "s1").unwrap(),
        vec![b"one".to_vec()]
    );
    assert!(
        db.take_by_key(ColdTable::Sessions, "s1")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn opening_again_discards_what_an_earlier_run_spilled() {
    let dir = ScratchDir::new().unwrap();
    let limits = limits();
    let mut first = open(&dir.db_path(), &limits).unwrap();
    first
        .append(ColdTable::Sessions, &[row("s1", "", b"one")])
        .unwrap();
    first
        .append(ColdTable::LineageEdges, &[row("a", "b", b"edge")])
        .unwrap();
    drop(first);

    let second = open(&dir.db_path(), &limits).unwrap();
    assert!(second.by_key(ColdTable::Sessions, "s1").unwrap().is_empty());
    assert!(
        second
            .by_key(ColdTable::LineageEdges, "a")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_database_file_is_not_world_readable() {
    let dir = ScratchDir::new().unwrap();
    let _db = open(&dir.db_path(), &limits()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.db_path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "mode {mode:o}");
    }
    assert!(dir.db_path().is_file());
}
