// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The session hot caches spill to a cold tier instead of refusing work (`docs/design/06`).

use std::collections::BTreeSet;

use grdr_core::session::{
    EdgeKind, GraphNodeKind, LineageEdge, LineageGraph, RefuseSpill, SessionCloseTrigger,
    SessionConstraints, SessionLifecyclePhase, SessionRegistry, StartBasis,
};
use grdr_model::{ApprovalGrade, CodedError};
use grdr_schema::cold_store::{ColdRow, ColdStore, ColdStoreError, ColdTable};
use grdr_schema::limits::EndpointSessionLimits;

#[derive(Debug, Default)]
struct MemoryCold {
    edges: Vec<ColdRow>,
    sessions: Vec<ColdRow>,
}

impl MemoryCold {
    fn rows(&self, table: ColdTable) -> &Vec<ColdRow> {
        match table {
            ColdTable::LineageEdges => &self.edges,
            ColdTable::Sessions => &self.sessions,
        }
    }
}

impl ColdStore for MemoryCold {
    fn append(&mut self, table: ColdTable, rows: &[ColdRow]) -> Result<(), ColdStoreError> {
        match table {
            ColdTable::LineageEdges => self.edges.extend_from_slice(rows),
            ColdTable::Sessions => self.sessions.extend_from_slice(rows),
        }
        Ok(())
    }

    fn by_key(&self, table: ColdTable, key: &str) -> Result<Vec<Vec<u8>>, ColdStoreError> {
        Ok(self
            .rows(table)
            .iter()
            .filter(|row| row.key == key)
            .map(|row| row.payload.clone())
            .collect())
    }

    fn by_link(&self, table: ColdTable, link: &str) -> Result<Vec<Vec<u8>>, ColdStoreError> {
        Ok(self
            .rows(table)
            .iter()
            .filter(|row| row.link == link)
            .map(|row| row.payload.clone())
            .collect())
    }

    fn take_by_key(&mut self, table: ColdTable, key: &str) -> Result<Vec<Vec<u8>>, ColdStoreError> {
        let rows = match table {
            ColdTable::LineageEdges => &mut self.edges,
            ColdTable::Sessions => &mut self.sessions,
        };
        let (taken, kept): (Vec<ColdRow>, Vec<ColdRow>) =
            rows.drain(..).partition(|row| row.key == key);
        *rows = kept;
        Ok(taken.into_iter().map(|row| row.payload).collect())
    }
}

fn small_limits() -> EndpointSessionLimits {
    EndpointSessionLimits {
        hot_lineage_edges: 4,
        hot_tracked_sessions: 3,
        hot_engine_counters: 2,
        spill_batch: 2,
        cold_lineage_edges_max: 1_000,
        cold_sessions_max: 1_000,
    }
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
        labels_carried: BTreeSet::new(),
    }
}

fn chain(graph: &mut LineageGraph, length: u64) -> Result<(), CodedError> {
    for n in 0..length {
        graph.add_edge(edge(&format!("n{n}"), &format!("n{}", n + 1), n))?;
    }
    Ok(())
}

#[test]
fn graph_past_its_hot_limit_spills_and_still_resolves_ancestors_and_descendants() {
    let limits = small_limits();
    let mut graph = LineageGraph::new(&limits, Box::new(MemoryCold::default()));
    chain(&mut graph, 12).unwrap();

    assert!(graph.hot_edges().len() <= limits.hot_lineage_edges);
    let ancestors = graph.ancestors_bounded("n12", 32).unwrap();
    let expected: Vec<String> = (0..12).rev().map(|n| format!("n{n}")).collect();
    assert_eq!(ancestors, expected);
    let descendants = graph.descendants_bounded("n0", 32).unwrap();
    let expected: Vec<String> = (1..=12).map(|n| format!("n{n}")).collect();
    assert_eq!(descendants, expected);
}

#[test]
fn graph_walk_respects_the_hop_bound_across_hot_and_spilled_edges() {
    let mut graph = LineageGraph::new(&small_limits(), Box::new(MemoryCold::default()));
    chain(&mut graph, 12).unwrap();
    assert_eq!(
        graph.ancestors_bounded("n12", 3).unwrap(),
        vec!["n11", "n10", "n9"]
    );
}

#[test]
fn graph_with_no_store_reports_the_spill_failure_and_keeps_its_edges() {
    let limits = small_limits();
    let mut graph = LineageGraph::new(&limits, Box::new(RefuseSpill));
    chain(&mut graph, 4).unwrap();
    let err = graph.add_edge(edge("n4", "n5", 4)).unwrap_err();
    assert_eq!(err.code, "GRDR-SESS-0005");
    assert_eq!(graph.hot_edges().len(), limits.hot_lineage_edges);
}

fn end_session(reg: &mut SessionRegistry, id: &str, at_ms: u64) -> Result<(), CodedError> {
    reg.apply_close_trigger(id, SessionCloseTrigger::SocketSilenceTimeout, at_ms)?;
    Ok(())
}

fn registry(cold: Box<dyn ColdStore>) -> SessionRegistry {
    SessionRegistry::new("boot-1", &small_limits(), cold)
}

#[test]
fn ended_sessions_spill_and_a_resume_restores_their_labels() {
    let mut reg = registry(Box::new(MemoryCold::default()));
    reg.open_session(
        "s0",
        "agent",
        StartBasis::Launched,
        SessionConstraints::default(),
        0,
    )
    .unwrap();
    reg.add_taint("s0", "credential_accessed").unwrap();
    reg.add_taint("s0", "untrusted_web_fetched").unwrap();
    reg.record_denial("s0").unwrap();
    end_session(&mut reg, "s0", 1).unwrap();
    for n in 1..8_u64 {
        let id = format!("s{n}");
        reg.open_session(
            &id,
            "agent",
            StartBasis::Launched,
            SessionConstraints::default(),
            n,
        )
        .unwrap();
        end_session(&mut reg, &id, n + 1).unwrap();
    }

    assert!(reg.sessions().len() <= 3);
    assert!(
        reg.get("s0").is_none(),
        "the oldest ended session is spilled"
    );

    let resumed = reg.resume_session("s0", "s0-resumed", 100).unwrap();
    let want: BTreeSet<String> = ["credential_accessed", "untrusted_web_fetched"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(resumed.taint_labels, want);
    assert_eq!(resumed.prior_denials, 1);
    assert_eq!(resumed.resumed_from_session_id.as_deref(), Some("s0"));
}

#[test]
fn a_spilled_session_id_cannot_be_opened_again() {
    let mut reg = registry(Box::new(MemoryCold::default()));
    for n in 0..6_u64 {
        let id = format!("s{n}");
        reg.open_session(
            &id,
            "agent",
            StartBasis::Launched,
            SessionConstraints::default(),
            n,
        )
        .unwrap();
        end_session(&mut reg, &id, n).unwrap();
    }
    assert!(reg.get("s0").is_none());
    let err = reg
        .open_session(
            "s0",
            "agent",
            StartBasis::Launched,
            SessionConstraints::default(),
            9,
        )
        .unwrap_err();
    assert_eq!(err.code, "GRDR-SESS-0001");
}

#[test]
fn recall_brings_a_spilled_session_back_and_later_events_still_land() {
    let mut reg = registry(Box::new(MemoryCold::default()));
    for n in 0..6_u64 {
        let id = format!("s{n}");
        reg.open_session(
            &id,
            "agent",
            StartBasis::Launched,
            SessionConstraints::default(),
            n,
        )
        .unwrap();
        end_session(&mut reg, &id, n).unwrap();
    }
    assert!(reg.get("s0").is_none());
    reg.add_taint("s0", "late-label").unwrap();
    let recalled = reg.get("s0").unwrap();
    assert_eq!(recalled.phase, SessionLifecyclePhase::Ended);
    assert!(recalled.taint_labels.contains("late-label"));
    assert!(!reg.recall("never-opened").unwrap());
}

#[test]
fn live_and_frozen_sessions_never_spill_and_a_full_live_registry_says_so() {
    let mut reg = registry(Box::new(MemoryCold::default()));
    for id in ["a", "b", "c"] {
        reg.open_session(
            id,
            "agent",
            StartBasis::Launched,
            SessionConstraints::default(),
            0,
        )
        .unwrap();
    }
    reg.freeze_session("a").unwrap();
    let err = reg
        .open_session(
            "d",
            "agent",
            StartBasis::Launched,
            SessionConstraints::default(),
            1,
        )
        .unwrap_err();
    assert_eq!(err.code, "GRDR-SESS-0002");
    assert_eq!(reg.sessions().len(), 3);
    assert_eq!(reg.get("a").unwrap().phase, SessionLifecyclePhase::Frozen);
}

#[test]
fn registry_with_no_store_reports_the_spill_failure_and_keeps_its_sessions() {
    let mut reg = registry(Box::new(RefuseSpill));
    for n in 0..3_u64 {
        let id = format!("s{n}");
        reg.open_session(
            &id,
            "agent",
            StartBasis::Launched,
            SessionConstraints::default(),
            n,
        )
        .unwrap();
        end_session(&mut reg, &id, n).unwrap();
    }
    let err = reg
        .open_session(
            "s3",
            "agent",
            StartBasis::Launched,
            SessionConstraints::default(),
            4,
        )
        .unwrap_err();
    assert_eq!(err.code, "GRDR-SESS-0005");
    assert_eq!(reg.sessions().len(), 3);
}
