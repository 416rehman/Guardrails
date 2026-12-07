// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_discover::discover::DiscoveryVisibilityTier as Visibility;
use grdr_model::CodedError;
use serde::{Deserialize, Serialize};

const MAX_RUNS: usize = 20_000;
const MAX_TURNS: u8 = 16;
const MAX_TOOL_DELAY_MS: u64 = 3_000;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Partition {
    Public,
    HeldOut,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Packaging {
    NativeBinary,
    RenamedBinary,
    PythonScript,
    NodeScript,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tool {
    None,
    Exec,
    File,
    InProcess,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Label {
    Agent,
    LlmClient,
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub enum Connection {
    Fresh,
    Reused,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub enum Composition {
    Requirements,
    PackageJson,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub manifest: Composition,
    pub package: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cell {
    pub label: Label,
    pub packaging: Packaging,
    pub visibility: Visibility,
    pub connection: Connection,
    pub turns: u8,
    pub requested_tool: Tool,
    pub unrelated_tool: Tool,
    pub tool_delay_ms: u64,
    pub dependency: Option<Dependency>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suite {
    pub runs_per_cell: usize,
    pub cells: Vec<Cell>,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct CellKey {
    packaging: Packaging,
    connection: Connection,
    requested_tool: Tool,
    unrelated_tool: Tool,
    dependency: Option<Dependency>,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unreachable {
    NoFlowTiming,
    NetIndirect,
    InProcess,
}

impl Cell {
    fn key(&self) -> CellKey {
        CellKey {
            packaging: self.packaging,
            connection: self.connection,
            requested_tool: self.requested_tool,
            unrelated_tool: self.unrelated_tool,
            dependency: self.dependency.clone(),
        }
    }

    pub fn unreachable(&self) -> Option<Unreachable> {
        match (self.visibility, self.connection, self.requested_tool) {
            (Visibility::NetIndirect, _, _) => Some(Unreachable::NetIndirect),
            (Visibility::ConnectOnlyNoFlowTiming, Connection::Fresh, Tool::Exec) => None,
            (Visibility::ConnectOnlyNoFlowTiming, _, _) => Some(Unreachable::NoFlowTiming),
            (Visibility::ConnectSni, _, Tool::InProcess) => Some(Unreachable::InProcess),
            _ => None,
        }
    }
}

impl Suite {
    pub fn parse(bytes: &[u8]) -> Result<Self, CodedError> {
        let suite: Self = serde_json::from_slice(bytes)
            .map_err(|_| invalid_suite("invalid recall suite JSON"))?;
        let mut unique = BTreeSet::new();
        if suite.runs_per_cell == 0
            || suite.cells.len().saturating_mul(suite.runs_per_cell) > MAX_RUNS
            || !suite
                .cells
                .iter()
                .any(|cell| cell.label == Label::Agent && cell.unreachable().is_none())
            || !suite
                .cells
                .iter()
                .any(|cell| cell.label == Label::LlmClient)
        {
            return Err(invalid_suite(
                "the suite needs reachable agents and LLM clients within the run limit",
            ));
        }
        for cell in &suite.cells {
            if !(1..=MAX_TURNS).contains(&cell.turns)
                || cell.tool_delay_ms > MAX_TOOL_DELAY_MS
                || (cell.label == Label::Agent) != (cell.requested_tool != Tool::None)
                || !unique.insert((cell.key(), cell.visibility, cell.turns, cell.tool_delay_ms))
            {
                return Err(invalid_suite("invalid or duplicate workload cell"));
            }
            if let Some(dependency) = &cell.dependency
                && (dependency.package.is_empty()
                    || dependency.package.len() > 128
                    || !dependency
                        .package
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"@/._-".contains(&byte)))
            {
                return Err(invalid_suite("invalid dependency name"));
            }
        }
        Ok(suite)
    }

    pub fn check_disjoint(&self, public: &Self) -> Result<(), CodedError> {
        let known: BTreeSet<_> = public.cells.iter().map(Cell::key).collect();
        if self.cells.iter().any(|cell| known.contains(&cell.key())) {
            return Err(invalid_suite(
                "the held-out suite repeats a public workload cell",
            ));
        }
        Ok(())
    }
}

pub fn invalid_suite(message: &str) -> CodedError {
    CodedError::new(
        "GRDR-DISC-0101",
        message,
        "Check the discovery recall suite format.",
    )
}
