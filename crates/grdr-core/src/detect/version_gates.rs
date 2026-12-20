// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Version ranges in which an agent behaviour holds, read from
//! `packs/lists/agent-version-gates.yaml` so a detection names a gate and never a version.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use grdr_discover::yaml::{YamlValue, parse_yaml};

use crate::detect::config_integrity::AgentAdapterVersion;

const GATES_FORMAT: &str = "grdr.agent-version-gates.v1";
const EMBEDDED_GATES_YAML: &str = include_str!("../../../../packs/lists/agent-version-gates.yaml");
const GATE_KEYS: [&str; 3] = ["id", "effective_from", "effective_before"];
const TOP_KEYS: [&str; 3] = ["format", "pack_id", "gates"];

/// The gate for an agent's project settings being able to switch permission prompts off.
pub const PROJECT_BYPASS_GATE: &str = "project-bypass-permissions";

static EMBEDDED_GATES: OnceLock<Option<VersionGates>> = OnceLock::new();

/// The agent versions a behaviour holds in: from `from` (inclusive) up to `before` (exclusive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionRange {
    from: Option<AgentAdapterVersion>,
    before: Option<AgentAdapterVersion>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionGates {
    ranges: BTreeMap<String, VersionRange>,
}

impl VersionRange {
    #[must_use]
    pub fn contains(&self, version: AgentAdapterVersion) -> bool {
        self.from.is_none_or(|from| version >= from) && self.before.is_none_or(|end| version < end)
    }
}

impl VersionGates {
    /// The gates built into this binary. `None` when the shipped list does not parse.
    #[must_use]
    pub fn embedded() -> Option<&'static Self> {
        EMBEDDED_GATES
            .get_or_init(|| Self::parse(EMBEDDED_GATES_YAML))
            .as_ref()
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let doc = parse_yaml(raw).ok()?;
        let doc_map = doc.as_map()?;
        if doc_map.keys().any(|k| !TOP_KEYS.contains(&k.as_str())) {
            return None;
        }
        if doc.get("format").and_then(YamlValue::as_str) != Some(GATES_FORMAT) {
            return None;
        }
        let mut ranges = BTreeMap::new();
        for gate in doc.get("gates").and_then(YamlValue::as_seq)? {
            let gate = gate.as_map()?;
            if gate.keys().any(|k| !GATE_KEYS.contains(&k.as_str())) {
                return None;
            }
            let id = gate
                .get("id")
                .and_then(YamlValue::as_str)
                .filter(|s| !s.trim().is_empty())?;
            let from = optional_version(gate.get("effective_from"))?;
            let before = optional_version(gate.get("effective_before"))?;
            if let (Some(f), Some(b)) = (from, before)
                && f >= b
            {
                return None;
            }
            let range = VersionRange { from, before };
            if ranges.insert(id.to_owned(), range).is_some() {
                return None;
            }
        }
        Some(Self { ranges })
    }

    /// Whether the gate holds for `version`. A gate the list does not name, and an unknown
    /// version, both hold: the check stays on rather than quietly turning off.
    #[must_use]
    pub fn holds(&self, gate: &str, version: Option<AgentAdapterVersion>) -> bool {
        let (Some(range), Some(version)) = (self.ranges.get(gate), version) else {
            return true;
        };
        range.contains(version)
    }
}

fn optional_version(value: Option<&YamlValue>) -> Option<Option<AgentAdapterVersion>> {
    match value {
        None => Some(None),
        Some(raw) => AgentAdapterVersion::parse(raw.as_str()?).map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GATES: &str = "format: grdr.agent-version-gates.v1
gates:
  - id: fixture-gate
    effective_from: 1.2.0
    effective_before: 3.0.0
";

    #[test]
    fn a_range_holds_from_its_start_up_to_but_not_including_its_end() {
        let gates = VersionGates::parse(GATES).expect("parses");
        let at = |v: &str| AgentAdapterVersion::parse(v);
        assert!(!gates.holds("fixture-gate", at("1.1.9")));
        assert!(gates.holds("fixture-gate", at("1.2.0")));
        assert!(gates.holds("fixture-gate", at("2.9.9")));
        assert!(!gates.holds("fixture-gate", at("3.0.0")));
    }

    #[test]
    fn an_unknown_gate_or_version_keeps_the_check_on() {
        let gates = VersionGates::parse(GATES).expect("parses");
        assert!(gates.holds("no-such-gate", AgentAdapterVersion::parse("9.9.9")));
        assert!(gates.holds("fixture-gate", None));
    }

    #[test]
    fn a_malformed_list_is_refused() {
        assert!(VersionGates::parse("format: other\ngates: []\n").is_none());
        assert!(
            VersionGates::parse(
                "format: grdr.agent-version-gates.v1\ngates:\n  - id: a\n    effective_before: 2.x\n"
            )
            .is_none()
        );
        assert!(
            VersionGates::parse(
                "format: grdr.agent-version-gates.v1\ngates:\n  - id: a\n  - id: a\n"
            )
            .is_none()
        );
        assert!(
            VersionGates::parse("format: grdr.agent-version-gates.v1\ngates:\n  - id: \"\"\n")
                .is_none()
        );
        assert!(
            VersionGates::parse(
                "format: grdr.agent-version-gates.v1\ngates:\n  - id: a\n    extra: 1\n"
            )
            .is_none()
        );
        assert!(
            VersionGates::parse(
                "format: grdr.agent-version-gates.v1\ngates:\n  - id: a\n    effective_from: 2.0.0\n    effective_before: 2.0.0\n"
            )
            .is_none()
        );
        assert!(AgentAdapterVersion::parse("+1.2.3").is_none());
    }

    #[test]
    fn the_shipped_list_gates_project_bypass_below_its_fix() {
        let gates = VersionGates::embedded().expect("shipped list parses");
        assert!(gates.holds(PROJECT_BYPASS_GATE, AgentAdapterVersion::parse("2.1.256")));
        assert!(!gates.holds(PROJECT_BYPASS_GATE, AgentAdapterVersion::parse("2.1.257")));
    }
}
