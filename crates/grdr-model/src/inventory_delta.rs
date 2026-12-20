// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Per-item content hashes, snapshot digests and delta merges of a device's inventory
//! (`docs/design/05` DI-31). The endpoint and the server both build the index here, so a
//! digest that matches on both sides proves they hold the same inventory.

use std::collections::BTreeMap;

use grdr_crypto::sha256_hex;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::error::{CODE_INVALID_INPUT, CodedError};
use crate::{ArtifactEntry, DiscoveredAgent, McpServerEntry};

const DIGEST_DOMAIN: &str = "grdr.inventory-snapshot.v1";

/// What a check-in changed in the device's inventory since the snapshot the sender last saw
/// the server hold. A check-in without one carries the full inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryDelta {
    /// Keys of items that no longer exist on the endpoint.
    #[serde(default)]
    pub removed_item_keys: Vec<String>,
    /// Digest of the endpoint's whole inventory after this change.
    pub inventory_digest: String,
}

/// The agents, MCP servers and artifacts of one device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inventory {
    pub agents: Vec<DiscoveredAgent>,
    pub mcp_servers: Vec<McpServerEntry>,
    pub artifacts: Vec<ArtifactEntry>,
}

/// Item key to content hash of an inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InventoryIndex(BTreeMap<String, String>);

/// A delta whose merged result does not hash to the digest the sender claimed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestMismatch {
    pub claimed: String,
    pub merged: String,
}

impl InventoryIndex {
    pub fn of(inventory: &Inventory) -> Result<Self, CodedError> {
        let mut items = BTreeMap::new();
        for agent in &inventory.agents {
            let mut stable = agent.clone();
            stable.detected_at = Timestamp::UNIX_EPOCH;
            items.insert(format!("agent:{}", agent.id), content_hash(&stable)?);
        }
        for server in &inventory.mcp_servers {
            items.insert(
                format!("mcp:{}:{}", server.source_agent, server.name),
                content_hash(server)?,
            );
        }
        for artifact in &inventory.artifacts {
            let mut stable = artifact.clone();
            stable.detected_at = Timestamp::UNIX_EPOCH;
            items.insert(format!("artifact:{}", artifact.id), content_hash(&stable)?);
        }
        Ok(Self(items))
    }

    #[must_use]
    pub fn digest(&self) -> String {
        let mut body = String::from(DIGEST_DOMAIN);
        body.push('\n');
        for (key, hash) in &self.0 {
            body.push_str(key);
            body.push('\0');
            body.push_str(hash);
            body.push('\n');
        }
        sha256_hex(body.as_bytes())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn changed_keys(&self, acked: &Self) -> impl Iterator<Item = &String> {
        self.0
            .iter()
            .filter(|(key, hash)| acked.0.get(*key) != Some(hash))
            .map(|(key, _)| key)
    }

    fn removed_keys(&self, acked: &Self) -> Vec<String> {
        acked
            .0
            .keys()
            .filter(|key| !self.0.contains_key(*key))
            .cloned()
            .collect()
    }
}

impl Inventory {
    pub fn index(&self) -> Result<InventoryIndex, CodedError> {
        InventoryIndex::of(self)
    }

    /// The items that differ from `acked`, and the delta that says what else disappeared.
    pub fn delta_against(
        &self,
        acked: &InventoryIndex,
    ) -> Result<(Self, InventoryDelta), CodedError> {
        let index = self.index()?;
        let changed: Vec<&String> = index.changed_keys(acked).collect();
        let keep = |key: String| changed.iter().any(|candidate| **candidate == key);
        let changed_items = Self {
            agents: self
                .agents
                .iter()
                .filter(|a| keep(format!("agent:{}", a.id)))
                .cloned()
                .collect(),
            mcp_servers: self
                .mcp_servers
                .iter()
                .filter(|m| keep(format!("mcp:{}:{}", m.source_agent, m.name)))
                .cloned()
                .collect(),
            artifacts: self
                .artifacts
                .iter()
                .filter(|a| keep(format!("artifact:{}", a.id)))
                .cloned()
                .collect(),
        };
        let delta = InventoryDelta {
            removed_item_keys: index.removed_keys(acked),
            inventory_digest: index.digest(),
        };
        Ok((changed_items, delta))
    }

    /// The inventory a server holds once `changed` and `delta` are applied to it. The merge is
    /// refused when the result does not hash to the digest the endpoint reported.
    pub fn apply_delta(
        &self,
        changed: Self,
        delta: &InventoryDelta,
    ) -> Result<Result<Self, DigestMismatch>, CodedError> {
        let changed_index = changed.index()?;
        let dropped = |key: &str| {
            delta.removed_item_keys.iter().any(|removed| removed == key)
                || changed_index.0.contains_key(key)
        };
        let merged = Self {
            agents: self
                .agents
                .iter()
                .filter(|a| !dropped(&format!("agent:{}", a.id)))
                .cloned()
                .chain(changed.agents)
                .collect(),
            mcp_servers: self
                .mcp_servers
                .iter()
                .filter(|m| !dropped(&format!("mcp:{}:{}", m.source_agent, m.name)))
                .cloned()
                .chain(changed.mcp_servers)
                .collect(),
            artifacts: self
                .artifacts
                .iter()
                .filter(|a| !dropped(&format!("artifact:{}", a.id)))
                .cloned()
                .chain(changed.artifacts)
                .collect(),
        };
        let digest = merged.index()?.digest();
        if digest == delta.inventory_digest {
            Ok(Ok(merged))
        } else {
            Ok(Err(DigestMismatch {
                claimed: delta.inventory_digest.clone(),
                merged: digest,
            }))
        }
    }
}

fn content_hash<T: Serialize>(item: &T) -> Result<String, CodedError> {
    serde_json::to_vec(item)
        .map(|bytes| sha256_hex(&bytes))
        .map_err(|_| {
            CodedError::new(
                CODE_INVALID_INPUT,
                "An inventory item could not be encoded for hashing.",
                "Report the item that failed to encode.",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AssuranceLevel, AssuranceRecord, ControlStrength, OnFailure, TamperGrade, Visibility,
    };

    fn agent(id: &str, hook: bool, at: i64) -> DiscoveredAgent {
        DiscoveredAgent {
            id: id.to_owned(),
            name: id.to_owned(),
            kind: id.to_owned(),
            config_path: format!("~/.{id}"),
            hook_installed: hook,
            mcp_count: 0,
            assurance: AssuranceRecord {
                visibility: Visibility::Observed,
                control: ControlStrength::None,
                on_failure: OnFailure::Open,
                tamper: TamperGrade::User,
            },
            assurance_level: AssuranceLevel::Al1Observed,
            sponsor: None,
            detected_at: Timestamp::from_second(at).expect("timestamp"),
        }
    }

    fn mcp(name: &str) -> McpServerEntry {
        McpServerEntry {
            name: name.to_owned(),
            transport: "stdio".to_owned(),
            command: "npx".to_owned(),
            source_agent: "claude-code".to_owned(),
            source_agents: vec!["claude-code".to_owned()],
            config_path: "~/.claude/settings.json".to_owned(),
            pinned: false,
        }
    }

    fn inventory(agents: Vec<DiscoveredAgent>, mcp_servers: Vec<McpServerEntry>) -> Inventory {
        Inventory {
            agents,
            mcp_servers,
            artifacts: Vec::new(),
        }
    }

    #[test]
    fn rescan_with_new_timestamps_hashes_the_same() {
        let first = inventory(vec![agent("a", true, 10)], vec![mcp("github")]);
        let second = inventory(vec![agent("a", true, 99)], vec![mcp("github")]);
        assert_eq!(
            first.index().expect("index").digest(),
            second.index().expect("index").digest()
        );
        let (changed, delta) = second
            .delta_against(&first.index().expect("index"))
            .expect("delta");
        assert!(changed.agents.is_empty() && changed.mcp_servers.is_empty());
        assert!(delta.removed_item_keys.is_empty());
    }

    #[test]
    fn delta_carries_only_changed_and_removed_items() {
        let acked = inventory(
            vec![agent("a", false, 1), agent("b", false, 1)],
            vec![mcp("github")],
        );
        let now = inventory(
            vec![agent("a", true, 2), agent("c", false, 2)],
            vec![mcp("github")],
        );
        let (changed, delta) = now
            .delta_against(&acked.index().expect("index"))
            .expect("delta");
        let ids: Vec<&str> = changed.agents.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, ["a", "c"]);
        assert!(changed.mcp_servers.is_empty());
        assert_eq!(delta.removed_item_keys, ["agent:b"]);
        assert_eq!(delta.inventory_digest, now.index().expect("index").digest());
    }

    #[test]
    fn server_merge_reproduces_the_endpoint_inventory() {
        let held = inventory(
            vec![agent("a", false, 1), agent("b", false, 1)],
            vec![mcp("github")],
        );
        let now = inventory(
            vec![agent("a", true, 2), agent("c", false, 2)],
            vec![mcp("github"), mcp("docs")],
        );
        let (changed, delta) = now
            .delta_against(&held.index().expect("index"))
            .expect("delta");
        let merged = held
            .apply_delta(changed, &delta)
            .expect("hash")
            .expect("merge");
        assert_eq!(
            merged.index().expect("index").digest(),
            now.index().expect("index").digest()
        );
        assert_eq!(merged.agents.len(), 2);
        assert_eq!(merged.mcp_servers.len(), 2);
    }

    #[test]
    fn merge_onto_a_different_base_is_refused() {
        let endpoint_base = inventory(vec![agent("a", false, 1)], Vec::new());
        let now = inventory(vec![agent("a", false, 1), agent("b", false, 1)], Vec::new());
        let (changed, delta) = now
            .delta_against(&endpoint_base.index().expect("index"))
            .expect("delta");
        let server_holds_nothing = Inventory::default();
        let refusal = server_holds_nothing
            .apply_delta(changed, &delta)
            .expect("hash")
            .expect_err("a base without agent a cannot reach the claimed digest");
        assert_eq!(refusal.claimed, delta.inventory_digest);
        assert_ne!(refusal.merged, refusal.claimed);
    }
}
