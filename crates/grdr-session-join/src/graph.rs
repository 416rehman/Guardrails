// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Causal session graph, depth narrowing, lineage breaks, and outward P8 identity (`docs/design/06`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use grdr_crypto::{domain_hmac_sha256, encode_lower_hex};
use grdr_model::{ApprovalGrade, CodedError, IdentityMode, sanitize_log_fragment};
use grdr_schema::cold_store::{ColdStore, ColdTable};
use grdr_schema::limits::{EndpointSessionJoinLimits, EndpointSessionLimits};
use serde::{Deserialize, Serialize};

use super::lifecycle::LineageDepthConstraints;
use super::outward::MIN_OUTWARD_HMAC_KEY_LEN;
use super::spill::{RefuseSpill, cold_error, decode, encode_edge};

const OUTWARD_PSEUDONYM_DOMAIN: &str = "grdr.session.outward.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphNodeKind {
    Session,
    Process,
    Socket,
    Credential,
    Artefact,
    ExternalSink,
    Subagent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Fork,
    Exec,
    Member,
    Bound,
    Ipc,
    Brokered,
    Artefact,
    InfluencedBy,
    ChildSession,
    Resume,
    Handoff,
    Outward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineageBreakKind {
    MissingParentExec,
    PidReuseMismatch,
    OrphanedCrossSessionIpc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageEdge {
    pub from_id: String,
    pub from_kind: GraphNodeKind,
    pub to_id: String,
    pub to_kind: GraphNodeKind,
    pub kind: EdgeKind,
    pub grade: ApprovalGrade,
    pub observed_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildSessionSpawnPlan {
    pub parent_session_id: String,
    pub child_session_id: String,
    pub depth: LineageDepthConstraints,
    pub edge: LineageEdge,
}

#[derive(Debug, Clone)]
pub struct ChildSpawnRequest<'a> {
    pub parent_id: &'a str,
    pub child_id: &'a str,
    pub parent_depth: &'a LineageDepthConstraints,
    pub requested_max_depth: u8,
    pub grade: ApprovalGrade,
    pub observed_at_ms: u64,
}

/// Recent lineage edges in memory, oldest first, with older ones in a cold store.
#[derive(Debug)]
pub struct LineageGraph {
    limits: EndpointSessionJoinLimits,
    hot: Vec<LineageEdge>,
    hot_limit: usize,
    spill_batch: usize,
    cold: Box<dyn ColdStore>,
}

#[derive(Debug, Clone, Copy)]
enum LineageDirection {
    Ancestors,
    Descendants,
}

impl LineageGraph {
    pub fn new() -> Result<Self, CodedError> {
        Ok(Self::with_limits(grdr_model::session_join_limits()?))
    }

    #[must_use]
    pub fn with_limits(limits: EndpointSessionJoinLimits) -> Self {
        let hot_limit = limits.max_graph_edges;
        Self {
            limits,
            hot: Vec::new(),
            hot_limit,
            spill_batch: 1,
            cold: Box::new(RefuseSpill),
        }
    }

    pub fn with_cold_store(
        session_limits: &EndpointSessionLimits,
        cold: Box<dyn ColdStore>,
    ) -> Result<Self, CodedError> {
        let limits = grdr_model::session_join_limits()?;
        Ok(Self {
            limits,
            hot: Vec::new(),
            hot_limit: session_limits.hot_lineage_edges,
            spill_batch: session_limits.spill_batch,
            cold,
        })
    }

    #[must_use]
    pub const fn limits(&self) -> &EndpointSessionJoinLimits {
        &self.limits
    }

    /// The edges still in memory; older ones are in the cold store.
    #[must_use]
    pub fn hot_edges(&self) -> &[LineageEdge] {
        &self.hot
    }

    pub fn add_edge(&mut self, edge: LineageEdge) -> Result<(), CodedError> {
        if edge.from_id.trim().is_empty() || edge.to_id.trim().is_empty() {
            return Err(CodedError::new(
                "GRDR-SESS-0003",
                "lineage edge endpoints must not be empty",
                "Provide non-empty from_id and to_id.",
            ));
        }
        if edge.from_id == edge.to_id && edge.from_kind == edge.to_kind {
            return Err(CodedError::new(
                "GRDR-SESS-0003",
                "self-referential lineage edge rejected",
                "Ensure from_id/from_kind differs from to_id/to_kind.",
            ));
        }
        if self.hot.len() >= self.hot_limit {
            self.spill_oldest()?;
        }
        self.hot.push(edge);
        Ok(())
    }

    fn spill_oldest(&mut self) -> Result<(), CodedError> {
        let count = self.spill_batch.min(self.hot.len());
        let (oldest, _) = self.hot.split_at(count);
        let rows = oldest
            .iter()
            .map(encode_edge)
            .collect::<Result<Vec<_>, _>>()?;
        self.cold
            .append(ColdTable::LineageEdges, &rows)
            .map_err(cold_error)?;
        self.hot.drain(..count);
        Ok(())
    }

    fn spilled_adjacent(
        &self,
        node_id: &str,
        direction: LineageDirection,
    ) -> Result<Vec<LineageEdge>, CodedError> {
        let payloads = match direction {
            LineageDirection::Descendants => self.cold.by_key(ColdTable::LineageEdges, node_id),
            LineageDirection::Ancestors => self.cold.by_link(ColdTable::LineageEdges, node_id),
        }
        .map_err(cold_error)?;
        payloads.iter().map(|p| decode(p)).collect()
    }

    pub fn spawn_child_session(
        &mut self,
        req: &ChildSpawnRequest<'_>,
    ) -> Result<ChildSessionSpawnPlan, CodedError> {
        if req.parent_id.trim().is_empty()
            || req.child_id.trim().is_empty()
            || req.parent_id == req.child_id
        {
            return Err(CodedError::new(
                "GRDR-SESS-0003",
                "child session spawn requires distinct non-empty parent and child IDs",
                "Provide valid parent_id and child_id.",
            ));
        }
        if req.parent_depth.max_depth == 0 {
            return Err(CodedError::new(
                "GRDR-SESS-0003",
                "child session spawn exceeds parent max_depth constraint",
                "Deny nested subagent spawn or increase top-level max_depth.",
            ));
        }
        let child_depth = req.parent_depth.narrow_for_child(req.requested_max_depth);
        let edge = LineageEdge {
            from_id: req.parent_id.to_owned(),
            from_kind: GraphNodeKind::Session,
            to_id: req.child_id.to_owned(),
            to_kind: GraphNodeKind::Subagent,
            kind: EdgeKind::ChildSession,
            grade: req.grade,
            observed_at_ms: req.observed_at_ms,
        };
        self.add_edge(edge.clone())?;
        Ok(ChildSessionSpawnPlan {
            parent_session_id: req.parent_id.to_owned(),
            child_session_id: req.child_id.to_owned(),
            depth: child_depth,
            edge,
        })
    }

    pub fn ancestors(&self, start_id: &str) -> Result<Vec<String>, CodedError> {
        self.ancestors_bounded(start_id, self.limits.lineage_walk_max_hops)
    }

    pub fn descendants(&self, start_id: &str) -> Result<Vec<String>, CodedError> {
        self.descendants_bounded(start_id, self.limits.lineage_walk_max_hops)
    }

    pub fn ancestors_bounded(
        &self,
        start_id: &str,
        max_hops: usize,
    ) -> Result<Vec<String>, CodedError> {
        self.walk_bounded(start_id, max_hops, LineageDirection::Ancestors)
    }

    pub fn descendants_bounded(
        &self,
        start_id: &str,
        max_hops: usize,
    ) -> Result<Vec<String>, CodedError> {
        self.walk_bounded(start_id, max_hops, LineageDirection::Descendants)
    }

    /// Breaks among the edges in memory; an edge already spilled is not compared again.
    #[must_use]
    pub fn detect_lineage_breaks(
        &self,
        known_nodes: &BTreeSet<String>,
    ) -> Vec<(String, LineageBreakKind)> {
        let mut breaks = Vec::new();
        let mut spawn_parents: BTreeMap<&str, (&str, u64)> = BTreeMap::new();
        let mut exec_times: BTreeMap<&str, u64> = BTreeMap::new();
        for edge in &self.hot {
            if matches!(edge.kind, EdgeKind::Fork | EdgeKind::Exec) {
                exec_times
                    .entry(edge.to_id.as_str())
                    .and_modify(|ts| *ts = (*ts).min(edge.observed_at_ms))
                    .or_insert(edge.observed_at_ms);
                if !known_nodes.contains(&edge.from_id) {
                    breaks.push((edge.to_id.clone(), LineageBreakKind::MissingParentExec));
                }
                if let Some((prev_parent, _)) = spawn_parents.insert(
                    edge.to_id.as_str(),
                    (edge.from_id.as_str(), edge.observed_at_ms),
                ) && prev_parent != edge.from_id
                {
                    breaks.push((edge.to_id.clone(), LineageBreakKind::PidReuseMismatch));
                }
            }
            if edge.kind == EdgeKind::Ipc
                && (!known_nodes.contains(&edge.from_id) || !known_nodes.contains(&edge.to_id))
            {
                breaks.push((
                    edge.to_id.clone(),
                    LineageBreakKind::OrphanedCrossSessionIpc,
                ));
            }
        }
        for edge in &self.hot {
            if matches!(
                edge.kind,
                EdgeKind::Fork | EdgeKind::Exec | EdgeKind::ChildSession
            ) && let Some(&parent_start) = exec_times.get(edge.from_id.as_str())
                && parent_start > edge.observed_at_ms
            {
                breaks.push((edge.to_id.clone(), LineageBreakKind::PidReuseMismatch));
            }
        }
        breaks
    }

    fn walk_bounded(
        &self,
        start_id: &str,
        max_hops: usize,
        direction: LineageDirection,
    ) -> Result<Vec<String>, CodedError> {
        let bounded_hops = max_hops.min(self.limits.lineage_walk_max_hops);
        let mut visited = BTreeSet::new();
        let mut out = Vec::new();
        let mut queue = VecDeque::new();
        visited.insert(start_id.to_owned());
        queue.push_back((start_id.to_owned(), 0usize));

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= bounded_hops {
                continue;
            }
            let spilled = self.spilled_adjacent(&cur, direction)?;
            for edge in self.hot.iter().chain(&spilled) {
                let next = match direction {
                    LineageDirection::Descendants if edge.from_id == cur => Some(&edge.to_id),
                    LineageDirection::Ancestors if edge.to_id == cur => Some(&edge.from_id),
                    _ => None,
                };
                if let Some(target) = next
                    && visited.insert(target.clone())
                {
                    out.push(target.clone());
                    queue.push_back((target.clone(), depth.saturating_add(1)));
                }
            }
        }
        Ok(out)
    }
}

pub fn try_format_outward_identity(
    mode: IdentityMode,
    raw_session_id: &str,
    hmac_key: &[u8],
) -> Result<String, CodedError> {
    match mode {
        IdentityMode::Named => Ok(sanitize_log_fragment(raw_session_id, raw_session_id.len())),
        IdentityMode::Pseudonymous => {
            if hmac_key.len() < MIN_OUTWARD_HMAC_KEY_LEN {
                return Err(CodedError::new(
                    "GRDR-SESS-0003",
                    "outward identity HMAC key must be at least 32 bytes",
                    "Provide a >= 32-byte per-tenant HMAC key.",
                ));
            }
            let input = format!("{}:{}", raw_session_id.len(), raw_session_id);
            let digest = encode_lower_hex(&domain_hmac_sha256(
                hmac_key,
                OUTWARD_PSEUDONYM_DOMAIN,
                input.as_bytes(),
            ));
            let prefix: String = digest.chars().take(16).collect();
            Ok(format!("ses_{prefix}"))
        }
    }
}
