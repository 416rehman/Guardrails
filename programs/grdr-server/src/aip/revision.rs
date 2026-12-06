// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_crypto::sha256_hex;
use grdr_proto::common::{CollectionKind, RevisionMeta};

// One list makes both the table's keys and the key lookup; the match is exhaustive, so a new
// collection kind does not compile until it is listed here.
macro_rules! collections {
    ($($kind:ident => $key:literal,)*) => {
        const ALL_COLLECTIONS: &[CollectionKind] = &[$(CollectionKind::$kind),*];

        fn collection_key(kind: CollectionKind) -> &'static str {
            match kind {
                $(CollectionKind::$kind => $key,)*
            }
        }
    };
}

collections! {
    Overview => "overview",
    Keys => "keys",
    Packs => "packs",
    BrowserPolicies => "browser_policies",
    Devices => "devices",
    Agents => "agents",
    McpServers => "mcp_servers",
    Artifacts => "artifacts",
    ConnectConfig => "connect_config",
    Integrations => "integrations",
    Sessions => "sessions",
    Users => "users",
    PrivacyConfig => "privacy_config",
    Approvals => "approvals",
    Findings => "findings",
    Incidents => "incidents",
    KillSwitch => "kill_switch",
    AuditEvents => "audit_events",
    ReviewQueue => "review_queue",
    ComplianceWorkspace => "compliance_workspace",
    ProviderWorkspace => "provider_workspace",
    OperatorState => "operator_state",
    SavedViews => "saved_views",
}

#[derive(Debug)]
pub struct RevisionTable {
    entries: BTreeMap<&'static str, AtomicU64>,
}

impl Default for RevisionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RevisionTable {
    pub fn new() -> Self {
        let mut entries = BTreeMap::new();
        for &kind in ALL_COLLECTIONS {
            entries.insert(collection_key(kind), AtomicU64::new(1));
        }
        Self { entries }
    }

    pub fn current(&self, collection: CollectionKind) -> u64 {
        self.entries
            .get(collection_key(collection))
            .map(|v| v.load(Ordering::Acquire))
            .unwrap_or(1)
    }

    pub fn bump(&self, collection: CollectionKind) -> u64 {
        let rev = self
            .entries
            .get(collection_key(collection))
            .map(|v| v.fetch_add(1, Ordering::AcqRel).saturating_add(1))
            .unwrap_or(1);
        if let Some(overview) = self.entries.get("overview") {
            overview.fetch_add(1, Ordering::AcqRel);
        }
        rev
    }

    pub fn meta_for(
        &self,
        collection: CollectionKind,
        tenant: &str,
        params_digest_seed: &str,
    ) -> RevisionMeta {
        let hwm = self.current(collection);
        let raw = format!(
            "{tenant}:{}:{hwm}:{params_digest_seed}",
            collection_key(collection)
        );
        let hash = sha256_hex(raw.as_bytes());
        let short: String = hash.chars().take(16).collect();
        RevisionMeta {
            etag: format!("\"{short}-v{hwm}\""),
            high_water_mark: hwm,
        }
    }
}

pub fn etag_matches(if_none_match: Option<&str>, current_etag: &str) -> bool {
    let Some(header) = if_none_match else {
        return false;
    };
    let trimmed = header.trim();
    if trimmed == "*" {
        return true;
    }
    let normalized_cur = current_etag.trim().trim_start_matches("W/");
    trimmed.split(',').any(|candidate| {
        let norm = candidate.trim().trim_start_matches("W/");
        norm == normalized_cur
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_collection_keeps_its_own_revision() {
        let table = RevisionTable::new();
        for &kind in ALL_COLLECTIONS {
            let before = table.meta_for(kind, "org_a", "");
            table.bump(kind);
            let after = table.meta_for(kind, "org_a", "");
            assert!(
                after.high_water_mark > before.high_water_mark && after.etag != before.etag,
                "{kind:?} did not move"
            );
        }
    }
}
