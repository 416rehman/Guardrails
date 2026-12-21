// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Counts an item once when several routes reach the same real path, keeping every agent that did
//! and unioning artifact risk flags plus missing plugin metadata.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_model::{ArtifactEntry, McpServerEntry};
use grdr_ports::LocalFsPort;

pub(crate) trait AgentSourced {
    fn source_agents(&self) -> &[String];
    /// Stores the agents sorted and without repeats; `source_agent` becomes the first of them.
    fn set_source_agents(&mut self, agents: Vec<String>);
    /// Unions secondary metadata when another route reaches the same canonical path.
    fn merge_from(&mut self, _other: &Self) {}
}

pub(crate) struct ResolvedSet<E> {
    entries: Vec<(PathBuf, String, E)>,
    slots: BTreeMap<(PathBuf, String), usize>,
}

impl AgentSourced for ArtifactEntry {
    fn source_agents(&self) -> &[String] {
        &self.source_agents
    }

    fn set_source_agents(&mut self, agents: Vec<String>) {
        self.source_agents = sorted_unique(agents);
        self.source_agent = self.source_agents.first().cloned().unwrap_or_default();
    }

    fn merge_from(&mut self, other: &Self) {
        for signal in &other.risk_signals {
            if !self
                .risk_signals
                .iter()
                .any(|held| held.rule_id == signal.rule_id)
            {
                self.risk_signals.push(signal.clone());
            }
        }
        self.risk_signals.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        self.scan_incomplete |= other.scan_incomplete;
        if self.kind_other.is_none() {
            self.kind_other.clone_from(&other.kind_other);
        }
        if self.parent_id.is_none() {
            self.parent_id.clone_from(&other.parent_id);
        }
        if self.version.is_none() {
            self.version.clone_from(&other.version);
        }
        if self.source_marketplace.is_none() {
            self.source_marketplace
                .clone_from(&other.source_marketplace);
        }
        if self.enabled.is_none() {
            self.enabled = other.enabled;
        }
        if self.link_target.is_none() {
            self.link_target.clone_from(&other.link_target);
        }
    }
}

impl AgentSourced for McpServerEntry {
    fn source_agents(&self) -> &[String] {
        &self.source_agents
    }

    fn set_source_agents(&mut self, agents: Vec<String>) {
        self.source_agents = sorted_unique(agents);
        self.source_agent = self.source_agents.first().cloned().unwrap_or_default();
    }
}

impl<E> Default for ResolvedSet<E> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            slots: BTreeMap::new(),
        }
    }
}

impl<E: AgentSourced> ResolvedSet<E> {
    /// Adds `entry`, or merges its agents and metadata into the entry already held for the same
    /// real path and `variant`. Returns the slot.
    pub(crate) fn absorb(&mut self, resolved: PathBuf, variant: &str, entry: E) -> usize {
        let key = (resolved.clone(), variant.to_owned());
        let Some(&slot) = self.slots.get(&key) else {
            let slot = self.entries.len();
            self.entries.push((resolved, variant.to_owned(), entry));
            self.slots.insert(key, slot);
            return slot;
        };
        if let Some((_, _, held)) = self.entries.get_mut(slot) {
            let mut agents = held.source_agents().to_vec();
            agents.extend_from_slice(entry.source_agents());
            held.set_source_agents(agents);
            held.merge_from(&entry);
        }
        slot
    }

    pub(crate) fn into_entries(self) -> Vec<E> {
        self.entries
            .into_iter()
            .map(|(_, _, entry)| entry)
            .collect()
    }

    pub(crate) fn into_keyed_entries(self) -> Vec<(PathBuf, String, E)> {
        self.entries
    }
}

pub(crate) fn resolved_path_via(fs: &dyn LocalFsPort, path: &Path) -> PathBuf {
    fs.canonicalize_dir(path)
        .unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn resolved_path(path: &Path) -> PathBuf {
    if !grdr_ports::is_local_non_network_path(path) {
        return path.to_path_buf();
    }
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn sorted_unique(mut agents: Vec<String>) -> Vec<String> {
    agents.sort();
    agents.dedup();
    agents
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::{ArtifactKind, ArtifactRiskSignal, ArtifactScope, FindingSeverity};
    use jiff::Timestamp;

    #[test]
    fn absorb_unions_risk_signals_scan_state_and_backfills_plugin_metadata() {
        let base = ArtifactEntry {
            id: "skl_a".into(),
            name: "s".into(),
            kind: ArtifactKind::Skill,
            kind_other: None,
            scope: ArtifactScope::User,
            source_agent: "A".into(),
            source_agents: vec!["A".into()],
            path: "/p".into(),
            content_digest: "d".into(),
            file_count: 1,
            total_bytes: 10,
            usage_count: 0,
            pinned: false,
            risk_signals: vec![ArtifactRiskSignal {
                rule_id: "has-scripts".into(),
                severity: FindingSeverity::Medium,
                message: "Contains scripts.".into(),
            }],
            device_id: "dev".into(),
            device_name: "h".into(),
            user_id: None,
            parent_id: None,
            version: None,
            source_marketplace: None,
            enabled: None,
            link_target: None,
            scan_incomplete: false,
            detected_at: Timestamp::UNIX_EPOCH,
        };
        let mut second = base.clone();
        second.source_agents = vec!["B".into()];
        second.risk_signals = Vec::new();
        second.scan_incomplete = true;
        second.parent_id = Some("plg_1".into());
        second.version = Some("1.0.0".into());
        second.source_marketplace = Some("acme".into());
        second.enabled = Some(true);

        let mut set = ResolvedSet::default();
        set.absorb(PathBuf::from("/real/p"), "skl", base);
        set.absorb(PathBuf::from("/real/p"), "skl", second);
        let merged = set.into_entries();
        assert_eq!(merged.len(), 1);
        let entry = &merged[0];
        assert_eq!(entry.source_agents, vec!["A", "B"]);
        assert!(
            entry
                .risk_signals
                .iter()
                .any(|s| s.rule_id == "has-scripts")
        );
        assert!(entry.scan_incomplete);
        assert_eq!(entry.parent_id.as_deref(), Some("plg_1"));
        assert_eq!(entry.version.as_deref(), Some("1.0.0"));
        assert_eq!(entry.source_marketplace.as_deref(), Some("acme"));
        assert_eq!(entry.enabled, Some(true));
    }
}
