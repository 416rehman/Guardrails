// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_model::{
    ActionAttempt, ApprovalRequest, AuditEntry, BrowserAppPolicy, ContainmentRecord,
    DecisionReceipt, Device, Finding, Grant, IntegrationEntry, OrgPrivacyConfig, OtlpFanoutConfig,
    PolicyPack, UpdateReport,
};
use grdr_ports::{ErasureReceipt, LakeManifest};
#[cfg(test)]
use grdr_ports::{LakeCompactionResult, LakeFlushResult, LakeQueryIr, LakeQueryResult};

use super::defaults_source::coded_store_io;
use super::operator_ceiling::{HeldCeiling, OperatorCeiling};
use super::persistence::EmbeddedStorage;
use super::{AppState, surfaces_respond, surfaces_types, users};

static BASELINE_RULE_IDS: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
    let mut ids: BTreeSet<String> = grdr_model::eval::essentials_rules()
        .into_iter()
        .map(|r| r.id)
        .collect();
    if let Ok(pack) = grdr_core::policy::canonical_essentials_pack() {
        ids.extend(pack.rules.into_iter().map(|r| r.id));
    }
    ids
});

fn default_backup_eligible() -> bool {
    true
}

/// One verified approver vote recorded while a multi-approver request awaits quorum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalQuorumVote {
    pub principal_id: String,
    pub proven_grade: grdr_model::ApprovalGrade,
    // Fail closed if a stored vote predates backup-eligibility tracking.
    #[serde(default = "default_backup_eligible")]
    pub backup_eligible: bool,
}

/// Who created or last updated a policy rule, for Review Queue promotion separation (D-55).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleAuthor {
    pub author: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_sponsor: Option<String>,
}

/// The person a device belongs to, as bound when the device was admitted. A device's own
/// check-in cannot set or change it, so it is what an Ask is attributed to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceOwner {
    pub user_id: String,
    pub bound_at: Timestamp,
}

/// What the store has let go of for one organisation to stay within `MAX_RETAINED_EVENTS`, so
/// its Activity reads can say which stretch they could not read and carry a revision that never
/// goes backwards.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedHorizon {
    /// Receipts dropped since the store began.
    pub dropped_receipts: u64,
    /// Newest decision time among the dropped receipts, never later than when each was dropped.
    pub dropped_through: Option<Timestamp>,
}

/// Each organisation's [`RetainedHorizon`], so one organisation's receipts never move another's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedHorizons {
    pub by_org: BTreeMap<String, RetainedHorizon>,
    /// Receipts no organisation owned when they were dropped.
    pub unassigned: RetainedHorizon,
}

/// Per-organisation runtime rule hit counters stored outside signed policy packs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHitCounters {
    pub hits: u64,
    pub would_ask_hits: u64,
    pub would_block_hits: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreData {
    pub packs: Vec<PolicyPack>,
    #[serde(default)]
    pub user_directory: Vec<users::DirectoryUserRecord>,
    #[serde(default)]
    pub privacy: OrgPrivacyConfig,
    #[serde(default)]
    pub privacy_by_org: BTreeMap<String, OrgPrivacyConfig>,
    #[serde(default)]
    pub integrations: Vec<IntegrationEntry>,
    #[serde(default)]
    pub integrations_by_org: BTreeMap<String, Vec<IntegrationEntry>>,
    #[serde(default)]
    pub packs_by_org: BTreeMap<String, Vec<PolicyPack>>,
    #[serde(default)]
    pub rule_hits_by_org: BTreeMap<String, BTreeMap<String, RuleHitCounters>>,
    #[serde(default)]
    pub otlp_config: OtlpFanoutConfig,
    #[serde(default)]
    pub browser_policies: Vec<BrowserAppPolicy>,
    #[serde(default)]
    pub browser_policies_by_org: BTreeMap<String, Vec<BrowserAppPolicy>>,
    pub devices: Vec<Device>,
    pub attempts: Vec<ActionAttempt>,
    pub receipts: Vec<DecisionReceipt>,
    pub approvals: Vec<ApprovalRequest>,
    #[serde(default)]
    pub approval_quorum_by_org: BTreeMap<String, BTreeMap<String, Vec<ApprovalQuorumVote>>>,
    pub grants: Vec<Grant>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub update_reports: Vec<UpdateReport>,
    #[serde(default)]
    pub device_owners: BTreeMap<String, DeviceOwner>,
    #[serde(default)]
    pub rule_authors: BTreeMap<String, RuleAuthor>,
    #[serde(default)]
    pub containments_by_org: BTreeMap<String, Vec<ContainmentRecord>>,
    #[serde(default)]
    pub session_devices_by_org: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    pub audit: Vec<AuditEntry>,
    #[serde(default)]
    pub retained: RetainedHorizons,
    #[serde(default)]
    pub surfaces: surfaces_types::SurfacesGovernanceState,
    #[serde(default)]
    pub respond: surfaces_respond::RespondOperationsState,
    #[serde(default)]
    pub detections: super::detection_packs::DetectionPacksState,
    /// The operator plane's applied ceiling, read from the operator realm and never persisted
    /// with tenant state.
    #[serde(skip)]
    pub held_ceiling: HeldCeiling,
    #[serde(skip)]
    pub(crate) ceiling_epoch: u64,
    /// Effective layered starting defaults (`contracts/defaults.toml`), never serialized with rows.
    #[serde(skip, default = "super::defaults_source::default_store_defaults")]
    pub defaults: Arc<grdr_wire::defaults::ResolvedDefaults>,
    /// Verified essentials baseline for seeding per-org pack forks without leaking unsigned packs.
    #[serde(skip)]
    pub(crate) signed_baseline: Option<PolicyPack>,
}

#[derive(Debug, Clone)]
pub(crate) struct LiveStreamTicket {
    pub ctx: crate::auth::AuthContext,
    pub expires_at: Timestamp,
}

impl StoreData {
    /// The operator ceiling this replica enforces now.
    pub(crate) fn operator_ceiling(&self) -> OperatorCeiling {
        self.held_ceiling.effective()
    }

    /// Owning organisation for a session/device record, falling back to `DEFAULT_TENANT`.
    pub fn org_for_record(&self, session_id: &str, device_id: &str) -> &str {
        self.respond
            .device_orgs
            .get(device_id)
            .or_else(|| self.respond.session_orgs.get(session_id))
            .map_or(crate::auth::DEFAULT_TENANT, String::as_str)
    }

    /// The baseline or per-organisation privacy configuration before applying the operator ceiling.
    pub fn org_privacy(&self, org_id: &str) -> &grdr_model::OrgPrivacyConfig {
        self.privacy_by_org.get(org_id).unwrap_or(&self.privacy)
    }

    /// Ensures an isolated per-organisation copy of the privacy configuration before mutating.
    pub fn org_privacy_mut(&mut self, org_id: &str) -> &mut grdr_model::OrgPrivacyConfig {
        let base = self.privacy.clone();
        self.privacy_by_org.entry(org_id.to_owned()).or_insert(base)
    }

    /// The organisation's privacy settings narrowed by the operator ceiling.
    pub fn effective_privacy_for(&self, org_id: &str) -> grdr_model::OrgPrivacyConfig {
        self.operator_ceiling().privacy(self.org_privacy(org_id))
    }

    /// Every containment record of `org_id`, newest first.
    pub fn containments_for(&self, org_id: &str) -> &[ContainmentRecord] {
        self.containments_by_org
            .get(org_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Records that `device_id` ran `session_id` (and its root lineage session, when present) so
    /// session-scoped containment survives eviction of the `attempts` ring.
    pub fn record_session_device(
        &mut self,
        org_id: &str,
        session_id: &str,
        device_id: &str,
        root_session_id: Option<&str>,
    ) {
        if org_id.trim().is_empty() || device_id.trim().is_empty() {
            return;
        }
        let sessions = self
            .session_devices_by_org
            .entry(org_id.to_owned())
            .or_default();
        if !session_id.trim().is_empty() {
            sessions
                .entry(session_id.to_owned())
                .or_default()
                .insert(device_id.to_owned());
        }
        if let Some(root) = root_session_id
            .map(str::trim)
            .filter(|root| !root.is_empty() && *root != session_id)
        {
            sessions
                .entry(root.to_owned())
                .or_default()
                .insert(device_id.to_owned());
        }
    }

    /// Drops session-device entries for `org_id` once no retained attempt or open session
    /// containment references them. Returns whether anything was removed.
    pub fn prune_session_devices(&mut self, org_id: &str) -> bool {
        let mut keep: BTreeSet<String> = self
            .containments_for(org_id)
            .iter()
            .filter(|record| {
                record.scope == grdr_model::KillScope::Session && record.state.is_open()
            })
            .map(|record| record.target_id.clone())
            .collect();
        for attempt in &self.attempts {
            if self.org_for_record(&attempt.session_id, &attempt.device_id) == org_id {
                keep.insert(attempt.session_id.clone());
            }
        }
        for receipt in &self.receipts {
            if self.org_for_record(&receipt.session_id, &receipt.device_id) == org_id
                && let Some(root) = &receipt.root_session_id
            {
                keep.insert(root.clone());
            }
        }
        let Some(sessions) = self.session_devices_by_org.get_mut(org_id) else {
            return false;
        };
        let before = sessions.len();
        sessions.retain(|sid, devices| keep.contains(sid) && !devices.is_empty());
        let empty = sessions.is_empty();
        let removed = sessions.len() < before;
        if empty {
            self.session_devices_by_org.remove(org_id);
        }
        removed
    }

    /// The effective integrations slice for `org_id`.
    pub fn integrations_for(&self, org_id: &str) -> &[IntegrationEntry] {
        self.integrations_by_org
            .get(org_id)
            .map_or(self.integrations.as_slice(), Vec::as_slice)
    }

    /// Ensures an isolated per-organisation copy of integrations before mutating.
    pub fn org_integrations_mut(&mut self, org_id: &str) -> &mut Vec<IntegrationEntry> {
        let base = self.integrations.clone();
        self.integrations_by_org
            .entry(org_id.to_owned())
            .or_insert(base)
    }

    /// The effective policy packs slice for `org_id`.
    pub fn packs_for(&self, org_id: &str) -> &[PolicyPack] {
        self.packs_by_org
            .get(org_id)
            .map_or(self.packs.as_slice(), Vec::as_slice)
    }

    /// Effective policy packs for `org_id` with per-organisation runtime rule hit counters overlaid.
    pub fn packs_with_hits_for(&self, org_id: &str) -> Vec<PolicyPack> {
        let mut packs = self.packs_for(org_id).to_vec();
        let Some(org_hits) = self.rule_hits_by_org.get(org_id) else {
            return packs;
        };
        for pack in &mut packs {
            for rule in &mut pack.rules {
                if let Some(counters) = org_hits.get(&rule.id) {
                    rule.hits = rule.hits.saturating_add(counters.hits);
                    rule.would_ask_hits =
                        rule.would_ask_hits.saturating_add(counters.would_ask_hits);
                    rule.would_block_hits = rule
                        .would_block_hits
                        .saturating_add(counters.would_block_hits);
                }
            }
        }
        packs
    }

    /// Effective browser AI policies for `org_id`.
    pub fn browser_policies_for(&self, org_id: &str) -> &[BrowserAppPolicy] {
        self.browser_policies_by_org
            .get(org_id)
            .map_or(self.browser_policies.as_slice(), Vec::as_slice)
    }

    /// Ensures an isolated per-organisation copy of browser AI policies before mutating.
    pub fn org_browser_policies_mut(&mut self, org_id: &str) -> &mut Vec<BrowserAppPolicy> {
        let base = self.browser_policies.clone();
        self.browser_policies_by_org
            .entry(org_id.to_owned())
            .or_insert(base)
    }

    /// Ensures an isolated per-organisation copy of policy packs before mutating.
    pub fn org_packs_mut(&mut self, org_id: &str) -> &mut Vec<PolicyPack> {
        let mut base = self.packs.clone();
        if let Some(baseline) = &self.signed_baseline {
            for pack in &mut base {
                if pack.signature.is_none() && pack.id == baseline.id {
                    *pack = baseline.clone();
                }
            }
        }
        self.packs_by_org.entry(org_id.to_owned()).or_insert(base)
    }

    pub fn prune_rule_hits_for(&mut self, org_id: &str, rule_id: &str) {
        let Some(org_hits) = self.rule_hits_by_org.get_mut(org_id) else {
            return;
        };
        org_hits.remove(rule_id);
        if org_hits.is_empty() {
            self.rule_hits_by_org.remove(org_id);
        }
    }

    pub fn prune_stale_rule_hits_for(&mut self, org_id: &str) {
        let active_ids: std::collections::BTreeSet<String> = self
            .packs_for(org_id)
            .iter()
            .flat_map(|pack| pack.rules.iter().map(|rule| rule.id.clone()))
            .collect();
        let Some(org_hits) = self.rule_hits_by_org.get_mut(org_id) else {
            return;
        };
        org_hits.retain(|rule_id, _| active_ids.contains(rule_id));
        if org_hits.is_empty() {
            self.rule_hits_by_org.remove(org_id);
        }
    }

    pub fn prune_all_stale_rule_hits(&mut self) {
        let org_ids: Vec<String> = self.rule_hits_by_org.keys().cloned().collect();
        for org_id in org_ids {
            self.prune_stale_rule_hits_for(&org_id);
        }
    }

    pub(crate) fn compliance_for(
        &self,
        org_id: &str,
    ) -> Option<&surfaces_types::ComplianceGovernanceState> {
        self.surfaces.compliance_by_org.get(org_id)
    }

    pub(crate) fn compliance_mut(
        &mut self,
        org_id: &str,
    ) -> Option<&mut surfaces_types::ComplianceGovernanceState> {
        self.surfaces.compliance_by_org.get_mut(org_id)
    }

    /// The organisation's compliance settings narrowed by the operator ceiling.
    pub(crate) fn effective_compliance_for(
        &self,
        org_id: &str,
    ) -> Option<surfaces_types::ComplianceGovernanceState> {
        self.compliance_for(org_id)
            .map(|c| self.operator_ceiling().compliance(c))
    }

    pub(crate) fn first_run_for(&self, org_id: &str) -> &surfaces_types::FirstRunPersistedState {
        self.surfaces
            .first_run_by_org
            .get(org_id)
            .unwrap_or(&self.surfaces.first_run)
    }

    pub(crate) fn org_first_run_mut(
        &mut self,
        org_id: &str,
    ) -> &mut surfaces_types::FirstRunPersistedState {
        let base = self.surfaces.first_run.clone();
        self.surfaces
            .first_run_by_org
            .entry(org_id.to_owned())
            .or_insert(base)
    }

    pub(crate) fn provider_for(
        &self,
        org_id: &str,
    ) -> Option<&surfaces_types::ProviderGovernanceState> {
        self.surfaces.provider_by_org.get(org_id)
    }

    pub(crate) fn provider_mut(
        &mut self,
        org_id: &str,
    ) -> Option<&mut surfaces_types::ProviderGovernanceState> {
        self.surfaces.provider_by_org.get_mut(org_id)
    }

    /// Binds a device to the person it was admitted for. Only an admission does this; a check-in
    /// from the device never does.
    pub fn bind_device_owner(&mut self, device_id: &str, owner: Option<&str>, now: Timestamp) {
        let Some(user_id) = owner.map(str::trim).filter(|o| !o.is_empty()) else {
            return;
        };
        self.device_owners.insert(
            device_id.to_owned(),
            DeviceOwner {
                user_id: user_id.to_owned(),
                bound_at: now,
            },
        );
    }
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            packs: Vec::new(),
            user_directory: Vec::new(),
            privacy: OrgPrivacyConfig::default(),
            privacy_by_org: BTreeMap::new(),
            integrations: Vec::new(),
            integrations_by_org: BTreeMap::new(),
            packs_by_org: BTreeMap::new(),
            rule_hits_by_org: BTreeMap::new(),
            otlp_config: OtlpFanoutConfig::default(),
            browser_policies: Vec::new(),
            browser_policies_by_org: BTreeMap::new(),
            devices: Vec::new(),
            attempts: Vec::new(),
            receipts: Vec::new(),
            approvals: Vec::new(),
            approval_quorum_by_org: BTreeMap::new(),
            grants: Vec::new(),
            findings: Vec::new(),
            update_reports: Vec::new(),
            device_owners: BTreeMap::new(),
            rule_authors: BTreeMap::new(),
            containments_by_org: BTreeMap::new(),
            session_devices_by_org: BTreeMap::new(),
            audit: Vec::new(),
            retained: RetainedHorizons::default(),
            surfaces: surfaces_types::SurfacesGovernanceState::default(),
            respond: surfaces_respond::RespondOperationsState::default(),
            detections: super::detection_packs::DetectionPacksState::default(),
            held_ceiling: HeldCeiling::Unread,
            ceiling_epoch: 0,
            defaults: super::defaults_source::default_store_defaults(),
            signed_baseline: None,
        }
    }
}

impl RetainedHorizon {
    /// Counts a receipt decided at `decided_at` and dropped at `now`. A device dates its own
    /// receipts, so a decision time past the drop is taken as the drop time.
    fn record(&mut self, decided_at: Timestamp, now: Timestamp) {
        self.dropped_receipts = self.dropped_receipts.saturating_add(1);
        self.dropped_through = self.dropped_through.max(Some(decided_at.min(now)));
    }

    fn merge(self, other: Self) -> Self {
        Self {
            dropped_receipts: self.dropped_receipts.saturating_add(other.dropped_receipts),
            dropped_through: self.dropped_through.max(other.dropped_through),
        }
    }
}

impl RetainedHorizons {
    /// Counts a dropped receipt against `owner`, or against no organisation.
    pub(crate) fn record(&mut self, owner: Option<&str>, decided_at: Timestamp, now: Timestamp) {
        let horizon = match owner {
            Some(org) => self.by_org.entry(org.to_owned()).or_default(),
            None => &mut self.unassigned,
        };
        horizon.record(decided_at, now);
    }

    /// The horizon of `org`, with the unassigned receipts when it owns those.
    pub(crate) fn for_org(&self, org: &str, owns_unassigned: bool) -> RetainedHorizon {
        let own = self.by_org.get(org).copied().unwrap_or_default();
        if owns_unassigned {
            own.merge(self.unassigned)
        } else {
            own
        }
    }
}

impl AppState {
    pub(super) fn disk_storage(
        &self,
        op: &str,
    ) -> Result<&EmbeddedStorage, grdr_model::CodedError> {
        self.storage.as_deref().ok_or_else(|| coded_store_io(op))
    }

    #[cfg(test)]
    pub(crate) fn flush_lake(
        &self,
        now_ms: i64,
    ) -> Result<LakeFlushResult, grdr_model::CodedError> {
        self.disk_storage("Lake flush")?.flush_lake(now_ms)
    }

    #[cfg(test)]
    pub(crate) fn compact_lake(
        &self,
        now_ms: i64,
    ) -> Result<LakeCompactionResult, grdr_model::CodedError> {
        self.disk_storage("Lake compaction")?.compact_lake(now_ms)
    }

    #[cfg(test)]
    pub(crate) fn query_lake(
        &self,
        query: &LakeQueryIr,
    ) -> Result<LakeQueryResult, grdr_model::CodedError> {
        self.disk_storage("Lake query")?.query_lake(query)
    }

    pub(crate) fn erase_lake_session(
        &self,
        root_session_id: &str,
        reason: &str,
        now_ms: i64,
    ) -> Result<ErasureReceipt, grdr_model::CodedError> {
        self.disk_storage("Lake session erasure")?
            .erase_lake_session(root_session_id, reason, now_ms)
    }

    pub(crate) fn lake_manifest(&self) -> Result<Option<LakeManifest>, grdr_model::CodedError> {
        self.disk_storage("Lake manifest")?.lake_manifest()
    }
}

pub(crate) fn resolve_rule_author(data: &StoreData, rule_id: &str) -> (String, Option<String>) {
    if let Some(entry) = data.rule_authors.get(rule_id) {
        return (entry.author.clone(), entry.author_sponsor.clone());
    }
    let actor = data
        .audit
        .iter()
        .find(|e| {
            e.target == rule_id
                && matches!(
                    e.kind.as_str(),
                    "policy.rule.updated"
                        | "policy.rule.created"
                        | "policy.rule.mode_updated"
                        | "detect.rule.promoted"
                        | "detect.rule.mode_updated"
                        | "review.promote"
                )
        })
        .map(|e| e.actor.clone())
        .unwrap_or_default();
    (actor, None)
}

pub(crate) fn is_baseline_rule(rule_id: &str) -> bool {
    BASELINE_RULE_IDS.contains(rule_id)
}
