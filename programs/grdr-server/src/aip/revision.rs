// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_crypto::sha256_hex;
use grdr_proto::common::{CollectionKind, RevisionMeta};

const DIGEST_CHARS: usize = 16;

/// The in-process change counters of each collection, which make a cached read stale
/// (`If-None-Match`), and the etag format. An etag is `"<variant>-<scope>"`: `scope` names the
/// organisation, the collection and its durable write revision, and is all `If-Match` compares
/// (AIP-154); `variant` also covers this process's counter and the request's parameters, so a
/// cached page is never served for a different request or after any change.
#[derive(Debug)]
pub struct RevisionTable {
    entries: BTreeMap<&'static str, AtomicU64>,
    instance: String,
}

impl Default for RevisionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RevisionTable {
    pub fn new() -> Self {
        let mut entries = BTreeMap::new();
        for key in [
            "overview",
            "keys",
            "packs",
            "browser_policies",
            "devices",
            "agents",
            "mcp_servers",
            "artifacts",
            "connect_config",
            "integrations",
            "sessions",
            "users",
            "privacy_config",
            "approvals",
            "findings",
            "incidents",
            "kill_switch",
            "audit_events",
            "review_queue",
            "compliance_workspace",
            "provider_workspace",
            "operator_state",
        ] {
            entries.insert(key, AtomicU64::new(1));
        }
        Self {
            entries,
            instance: uuid::Uuid::new_v4().simple().to_string(),
        }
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
        write_revision: u64,
        params_digest_seed: &str,
    ) -> RevisionMeta {
        let hwm = self.current(collection);
        let scope = scope_tag(collection, tenant, write_revision);
        let variant = digest(&format!(
            "{}:{scope}:{hwm}:{params_digest_seed}",
            self.instance
        ));
        RevisionMeta {
            etag: format!("\"{variant}-{scope}\""),
            high_water_mark: hwm,
        }
    }
}

/// The part of an etag `If-Match` compares: the organisation, collection and write revision.
pub fn scope_tag(collection: CollectionKind, tenant: &str, write_revision: u64) -> String {
    digest(&format!(
        "{tenant}:{}:{write_revision}",
        collection_key(collection)
    ))
}

/// The scope an etag names, or `None` for a string that is not one of ours.
pub fn tag_scope(tag: &str) -> Option<&str> {
    tag.trim()
        .trim_start_matches("W/")
        .trim_matches('"')
        .rsplit_once('-')
        .map(|(_, scope)| scope)
        .filter(|scope| scope.len() == DIGEST_CHARS)
}

fn digest(raw: &str) -> String {
    sha256_hex(raw.as_bytes())
        .chars()
        .take(DIGEST_CHARS)
        .collect()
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

pub(crate) fn collection_key(kind: CollectionKind) -> &'static str {
    match kind {
        CollectionKind::Overview => "overview",
        CollectionKind::Keys => "keys",
        CollectionKind::Packs => "packs",
        CollectionKind::BrowserPolicies => "browser_policies",
        CollectionKind::Devices => "devices",
        CollectionKind::Agents => "agents",
        CollectionKind::McpServers => "mcp_servers",
        CollectionKind::Artifacts => "artifacts",
        CollectionKind::ConnectConfig => "connect_config",
        CollectionKind::Integrations => "integrations",
        CollectionKind::Sessions => "sessions",
        CollectionKind::Users => "users",
        CollectionKind::PrivacyConfig => "privacy_config",
        CollectionKind::Approvals => "approvals",
        CollectionKind::Findings => "findings",
        CollectionKind::Incidents => "incidents",
        CollectionKind::KillSwitch => "kill_switch",
        CollectionKind::AuditEvents => "audit_events",
        CollectionKind::ReviewQueue => "review_queue",
        CollectionKind::ComplianceWorkspace => "compliance_workspace",
        CollectionKind::ProviderWorkspace => "provider_workspace",
        CollectionKind::OperatorState => "operator_state",
    }
}
