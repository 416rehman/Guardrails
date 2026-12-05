// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Core shared data structures for `grdr-daemon`.

use std::collections::{BTreeSet, VecDeque};
use std::path::PathBuf;

use grdr_crypto::SigningKeypair;
use grdr_model::{
    CheckinRefusal, DecisionReceipt, DiscoveryReport, Grant, InstallProfile, KillSwitchState,
    PolicyPack, TrustedKeyInfo,
};
use grdr_os_service::ladder::LadderRung;
use grdr_store_local::LocalStore;
use grdr_store_local::recorder::FlightRecorderDb;
use grdr_store_local::spool::SegmentedSpool;
use grdr_wire::floor_bin::FloorRuleRecord;
use grdr_wire::peer_auth::VerifiedPeer;

use crate::floor_compiler::CompiledFloorCache;
use crate::sensor_health::SensorReport;
use crate::supervisor::{RestartSpec, SupervisedChild};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionOrigin {
    Interactive,
    BuiltInSensor,
    ExternalSensor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonLifecycle {
    Healthy,
    Degraded,
    SafeRecovery {
        code: &'static str,
        snapshot_code: &'static str,
        detail: String,
    },
}

/// Whether the enrolment record gives this device a fleet server to check in with. Unlike
/// [`UplinkState`], it changes only when the record does, so a failing check-in cannot make an
/// enrolled device look local.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetEnrollment {
    Unenrolled,
    Enrolled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UplinkState {
    LocalOnly,
    Connected { server_url: String },
    Degraded { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerPrincipal {
    pub uid: Option<u32>,
    pub windows_sid: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalAccess {
    ReadOnly,
    StepUp,
    Privileged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedClientInfo {
    pub principal: CallerPrincipal,
    pub local_access: LocalAccess,
}

pub struct ChildSlot {
    pub spec: Option<RestartSpec>,
    pub child: Option<SupervisedChild>,
    pub retry_not_before_s: i64,
    pub last_ladder_rung: LadderRung,
}

pub(crate) struct ReceiptOwner {
    pub(crate) receipt_id: String,
    pub(crate) principal: CallerPrincipal,
}

pub struct DaemonData {
    pub device_id: String,
    pub hostname: String,
    pub install_profile: InstallProfile,
    pub uplink: UplinkState,
    pub fleet: FleetEnrollment,
    pub lifecycle: DaemonLifecycle,
    pub degraded_reason: String,
    pub sandbox_partial_reason: Option<String>,
    pub org_intel_degraded_reason: String,
    pub discovery: DiscoveryReport,
    pub packs: Vec<PolicyPack>,
    pub grants: Vec<Grant>,
    pub approvals: Vec<grdr_store_local::StoredLocalApproval>,
    pub(crate) approval_targets: std::collections::BTreeMap<String, String>,
    pub approval_streaks:
        std::collections::BTreeMap<String, grdr_store_local::StoredApprovalStreak>,
    pub grant_signer: crate::grant_signer::LocalGrantSigner,
    pub local_grant_owners: std::collections::HashMap<String, CallerPrincipal>,
    pub approvers: Vec<grdr_wire::approval::EnrolledApprover>,
    pub pending_approvals: Vec<crate::approval_ops::PendingApproval>,
    pub revoked_grant_ids: VecDeque<String>,
    pub forced_deny_rule_ids: BTreeSet<String>,
    pub prior_floor_rules: Vec<FloorRuleRecord>,
    pub signing_key: SigningKeypair,
    pub device_keystore: grdr_identity::device_keystore::ResolvedDeviceKeyStore,
    pub trusted_keys: Vec<TrustedKeyInfo>,
    /// The keys of `--pinned-key`; a check-in reply never changes them.
    pub operator_pinned_keys: Vec<TrustedKeyInfo>,
    /// Pins read from the enrolment record on each start, kept out of the snapshot.
    pub fleet_pinned_keys: Vec<TrustedKeyInfo>,
    pub kill_switch: KillSwitchState,
    pub last_checkin_server_s: Option<i64>,
    pub last_refusal: Option<CheckinRefusal>,
    pub server_pins: crate::server_pins::ServerPinState,
    pub data_dir: PathBuf,
    pub state_dir: PathBuf,
    pub local_store: LocalStore,
    pub spool: SegmentedSpool,
    pub recorder: FlightRecorderDb,
    pub floor: CompiledFloorCache,
    pub epoch: u64,
    pub receipts_total: u64,
    pub recent_receipts: Vec<DecisionReceipt>,
    pub(crate) receipt_owners: Vec<ReceiptOwner>,
    pub last_recorder_head_seq: u64,
    pub persistence_errors: u64,
    pub sensors: Vec<SensorReport>,
    pub recorded_sensor_gaps: Vec<SensorReport>,
    pub endpoint_gaps: Vec<SensorReport>,
    /// The join `grdr join` asked for, while it runs and after it settles.
    pub(crate) join: Option<crate::enrol_join::JoinAttempt>,
    /// The enrolment terms of the latest verified check-in reply.
    pub(crate) server_enrolment: ServerEnrolment,
}

/// The enrolment terms the server signed in its latest verified reply, and whether the enrolment
/// record holds them yet. Only the service writes them into the record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum ServerEnrolment {
    #[default]
    Unknown,
    Unapplied(grdr_model::DeviceEnrolment),
    Applied(grdr_model::DeviceEnrolment),
}

impl ServerEnrolment {
    /// Takes the terms of a verified reply; terms the record already holds stay applied.
    pub(crate) fn observe(&mut self, terms: grdr_model::DeviceEnrolment) {
        if !matches!(self, Self::Applied(held) if *held == terms) {
            *self = Self::Unapplied(terms);
        }
    }
}

impl DaemonLifecycle {
    #[must_use]
    pub const fn is_recovery(&self) -> bool {
        matches!(self, Self::SafeRecovery { .. })
    }

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::SafeRecovery { .. } => "safe_recovery",
        }
    }

    #[must_use]
    pub const fn recovery_code(&self) -> Option<&'static str> {
        match self {
            Self::SafeRecovery { code, .. } => Some(code),
            Self::Healthy | Self::Degraded => None,
        }
    }

    #[must_use]
    pub const fn recovery_snapshot_code(&self) -> Option<&'static str> {
        match self {
            Self::SafeRecovery { snapshot_code, .. } => Some(snapshot_code),
            Self::Healthy | Self::Degraded => None,
        }
    }

    #[must_use]
    pub fn recovery_reason_string(&self) -> Option<String> {
        match self {
            Self::SafeRecovery {
                code,
                snapshot_code,
                detail,
            } => Some(format!("{code}: safe-recovery ({snapshot_code}): {detail}")),
            Self::Healthy | Self::Degraded => None,
        }
    }
}

impl CallerPrincipal {
    #[must_use]
    pub fn from_peer(peer: &VerifiedPeer) -> Self {
        crate::dir_guard::caller_principal_from_peer(peer)
    }
}

impl ChildSlot {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            spec: None,
            child: None,
            retry_not_before_s: 0,
            last_ladder_rung: LadderRung::Normal,
        }
    }
}
