// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What the daemon and the engine exchange to discover agents (`docs/design/05`). The daemon reads
//! files and the process table and parses none of it; the engine parses the bytes it is handed.
//! Every type here is plain data so neither side links the other's parsers.

use serde::{Deserialize, Serialize};

use crate::{DiscoveryReport, InstallProfile};

/// Where a probed path hangs from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeRoot {
    Home,
    AppData,
}

/// How much of a route the daemon captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    /// One file, read in full.
    File,
    /// Whether the directory exists.
    Dir,
    /// A directory and every file below it.
    Tree,
}

/// One path template the catalogue says to look at, relative to a root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RouteProbe {
    pub root: ProbeRoot,
    pub rel_path: String,
    pub kind: ProbeKind,
}

/// Everything the catalogue makes worth looking at, in the form the daemon can act on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogueRoutePlan {
    pub probes: Vec<RouteProbe>,
    /// Model hosts of every catalogued agent, lower case.
    pub llm_hosts: Vec<String>,
    /// Command-line markers of catalogued agents for local matching before IPC.
    #[serde(default)]
    pub cmdline_markers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeEntry {
    pub root: ProbeRoot,
    pub rel_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryProbeFile {
    pub root: ProbeRoot,
    pub rel_path: String,
    #[serde(with = "base64_bytes")]
    pub bytes: Vec<u8>,
}

/// The files and directories the daemon captured for one scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryProbeSnapshot {
    pub has_home: bool,
    pub has_appdata: bool,
    pub dirs: Vec<ProbeEntry>,
    pub files: Vec<DiscoveryProbeFile>,
}

/// One row of the process table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRow {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_name: String,
    pub executable_path: Option<String>,
    pub command_line: Option<String>,
}

/// What the sensors saw one process do inside the observation window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessObservation {
    pub process_name: String,
    pub llm_request_timestamps_ms: Vec<u64>,
    pub tool_effect_timestamps_ms: Vec<u64>,
    pub child_exec_timestamps_ms: Vec<u64>,
    pub observed_hosts: Vec<String>,
}

/// Everything one four-pass run reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryRequest {
    pub device_name: String,
    pub profile: InstallProfile,
    pub snapshot: DiscoveryProbeSnapshot,
    pub processes: Vec<ProcessRow>,
    pub observations: Vec<ProcessObservation>,
    /// Raw `grdr-agent.toml` declarations; the engine parses them.
    pub declaration_tomls: Vec<String>,
}

/// One agent's declared-versus-observed state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDrift {
    pub agent_id: String,
    pub diff_state: String,
    pub drift_kinds: Vec<String>,
}

/// What one four-pass run found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryResult {
    pub report: DiscoveryReport,
    pub drift: Vec<AgentDrift>,
}

/// The layer a catalogue pack belongs to. Layers apply in the order of their variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CataloguePackKind {
    /// Content of the product's own catalogue: may replace an entry.
    Catalogue,
    /// A provider's entries for the organisations it serves: add types, never modify a global entry.
    ProviderCatalogue,
    /// An organisation's entries: add types, never modify a global or provider entry.
    OrgCatalogue,
}

impl CataloguePackKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Catalogue => "catalogue",
            Self::ProviderCatalogue => "provider-catalogue",
            Self::OrgCatalogue => "org-catalogue",
        }
    }

    /// Whether an entry of this layer may replace an entry of a lower layer that has the same id.
    #[must_use]
    pub const fn may_replace(self) -> bool {
        matches!(self, Self::Catalogue)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CataloguePackSource {
    pub name: String,
    pub kind: CataloguePackKind,
    /// One catalogue agent entry, in the format of `packs/catalogue/agents/<id>.yaml`.
    pub yaml: String,
}

/// The verified catalogue entries a daemon hands the engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CataloguePacksSync {
    pub packs: Vec<CataloguePackSource>,
    /// Names of pack files that failed verification now. The engine keeps the last pack it
    /// accepted under each name, so a damaged file never removes an agent from the catalogue.
    #[serde(default)]
    pub unverified: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CataloguePacksReport {
    pub loaded: usize,
    pub refused: Vec<String>,
    /// Pack files whose last accepted entry stays in force because the file now fails.
    #[serde(default)]
    pub held: Vec<String>,
    pub route_plan: CatalogueRoutePlan,
}

mod base64_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_bytes_travel_as_base64_text() {
        let file = DiscoveryProbeFile {
            root: ProbeRoot::Home,
            rel_path: ".claude/settings.json".to_owned(),
            bytes: b"{\"a\":1}".to_vec(),
        };
        let json = serde_json::to_string(&file).expect("encode");
        assert!(json.contains("eyJhIjoxfQ=="), "{json}");
        let back: DiscoveryProbeFile = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, file);
    }

    #[test]
    fn corrupt_base64_is_refused() {
        let json = r#"{"root":"home","rel_path":"a","bytes":"***"}"#;
        assert!(serde_json::from_str::<DiscoveryProbeFile>(json).is_err());
    }
}
