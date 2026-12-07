// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_model::{
    ActionAttempt, ApprovalRequest, AuditEntry, BrowserAppPolicy, DecisionReceipt, Device, Finding,
    Grant, IntegrationEntry, KillSwitchState, OrgPrivacyConfig, OtlpFanoutConfig, PolicyPack,
};

use super::operator_ceiling::OperatorCeiling;
use super::{surfaces_respond, surfaces_types, users};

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
    pub operator_ceiling: OperatorCeiling,
}

#[derive(Debug, Clone)]
pub(crate) struct LiveStreamTicket {
    pub ctx: crate::auth::AuthContext,
    pub expires_at: Timestamp,
}

impl StoreData {
    /// The tenant's privacy settings narrowed by the operator ceiling.
    pub fn effective_privacy(&self) -> grdr_model::OrgPrivacyConfig {
        self.operator_ceiling.privacy(&self.privacy)
    }

    /// The tenant's compliance settings narrowed by the operator ceiling.
    pub(crate) fn effective_compliance(&self) -> Option<surfaces_types::ComplianceGovernanceState> {
        self.surfaces
            .compliance
            .as_ref()
            .map(|c| self.operator_ceiling.compliance(c))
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
            retained: RetainedHorizons::default(),
            surfaces: surfaces_types::SurfacesGovernanceState::default(),
            respond: surfaces_respond::RespondOperationsState::default(),
            detections: super::detection_packs::DetectionPacksState::default(),
            operator_ceiling: OperatorCeiling::default(),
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
