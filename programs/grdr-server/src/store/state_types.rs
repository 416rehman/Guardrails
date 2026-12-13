// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_model::{
    ActionAttempt, ApprovalRequest, AuditEntry, BrowserAppPolicy, DecisionReceipt, Device, Finding,
    Grant, IntegrationEntry, KillSwitchState, OrgPrivacyConfig, OtlpFanoutConfig, PolicyPack,
};
use grdr_ports::{ErasureReceipt, LakeManifest};
#[cfg(test)]
use grdr_ports::{LakeCompactionResult, LakeFlushResult, LakeQueryIr, LakeQueryResult};

use super::defaults_source::coded_store_io;
use super::operator_ceiling::{HeldCeiling, OperatorCeiling};
use super::persistence::EmbeddedStorage;
use super::{AppState, surfaces_respond, surfaces_types, users};

/// The person a device belongs to, as bound when the device was admitted. A device's own
/// check-in cannot set or change it, so it is what an Ask is attributed to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceOwner {
    pub user_id: String,
    pub bound_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreData {
    pub packs: Vec<PolicyPack>,
    #[serde(default)]
    pub user_directory: Vec<users::DirectoryUserRecord>,
    #[serde(default)]
    pub privacy: OrgPrivacyConfig,
    #[serde(default)]
    pub integrations: Vec<IntegrationEntry>,
    #[serde(default)]
    pub otlp_config: OtlpFanoutConfig,
    #[serde(default)]
    pub browser_policies: Vec<BrowserAppPolicy>,
    pub devices: Vec<Device>,
    pub attempts: Vec<ActionAttempt>,
    pub receipts: Vec<DecisionReceipt>,
    pub approvals: Vec<ApprovalRequest>,
    pub grants: Vec<Grant>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub device_owners: BTreeMap<String, DeviceOwner>,
    pub kill_switch: KillSwitchState,
    pub audit: Vec<AuditEntry>,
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

    /// The tenant's privacy settings narrowed by the operator ceiling.
    pub fn effective_privacy(&self) -> grdr_model::OrgPrivacyConfig {
        self.operator_ceiling().privacy(&self.privacy)
    }

    /// The tenant's compliance settings narrowed by the operator ceiling.
    pub(crate) fn effective_compliance(&self) -> Option<surfaces_types::ComplianceGovernanceState> {
        self.surfaces
            .compliance
            .as_ref()
            .map(|c| self.operator_ceiling().compliance(c))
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
            integrations: Vec::new(),
            otlp_config: OtlpFanoutConfig::default(),
            browser_policies: Vec::new(),
            devices: Vec::new(),
            attempts: Vec::new(),
            receipts: Vec::new(),
            approvals: Vec::new(),
            grants: Vec::new(),
            findings: Vec::new(),
            device_owners: BTreeMap::new(),
            kill_switch: KillSwitchState::Inactive,
            audit: Vec::new(),
            surfaces: surfaces_types::SurfacesGovernanceState::default(),
            respond: surfaces_respond::RespondOperationsState::default(),
            detections: super::detection_packs::DetectionPacksState::default(),
            held_ceiling: HeldCeiling::Unread,
            ceiling_epoch: 0,
            defaults: super::defaults_source::default_store_defaults(),
        }
    }
}

impl AppState {
    fn disk_storage(&self, op: &str) -> Result<&EmbeddedStorage, grdr_model::CodedError> {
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
