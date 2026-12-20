// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Counts an item once when several routes reach the same real path, keeping every agent that did.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use grdr_model::{ArtifactEntry, McpServerEntry};

pub(crate) trait AgentSourced {
    fn source_agents(&self) -> &[String];
    /// Stores the agents sorted and without repeats; `source_agent` becomes the first of them.
    fn set_source_agents(&mut self, agents: Vec<String>);
}

pub(crate) struct ResolvedSet<E> {
    entries: Vec<E>,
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
    /// Adds `entry`, or merges its agents into the entry already held for the same real path and
    /// `variant` (the kind or name that tells two items at one path apart). Returns the slot.
    pub(crate) fn absorb(&mut self, resolved: PathBuf, variant: &str, entry: E) -> usize {
        let key = (resolved, variant.to_owned());
        let Some(&slot) = self.slots.get(&key) else {
            let slot = self.entries.len();
            self.entries.push(entry);
            self.slots.insert(key, slot);
            return slot;
        };
        if let Some(held) = self.entries.get_mut(slot) {
            let mut agents = held.source_agents().to_vec();
            agents.extend_from_slice(entry.source_agents());
            held.set_source_agents(agents);
        }
        slot
    }

    pub(crate) fn into_entries(self) -> Vec<E> {
        self.entries
    }
}

/// The real path of `path`. One that cannot be resolved stands for itself, so it only ever
/// collapses with an identical path.
pub(crate) fn resolved_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn sorted_unique(mut agents: Vec<String>) -> Vec<String> {
    agents.sort();
    agents.dedup();
    agents
}
