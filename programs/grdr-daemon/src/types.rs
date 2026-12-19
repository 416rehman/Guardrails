// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Core shared data structures for `grdr-daemon`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;

use grdr_crypto::SigningKeypair;
use grdr_model::{
    CheckinRefusal, DecisionReceipt, DiscoveryReport, Grant, InstallProfile, KillSwitchState,
    PolicyPack, TrustedKeyInfo,
};
use grdr_os_service::ladder::LadderRung;
use grdr_store_local::recorder::FlightRecorderDb;
use grdr_store_local::spool::SegmentedSpool;
use grdr_store_local::{LocalStore, StoredContainment, StoredPrincipal};
use grdr_wire::floor_bin::FloorRuleRecord;
use grdr_wire::peer_auth::VerifiedPeer;

use crate::floor_compiler::CompiledFloorCache;
use crate::sensor_health::SensorReport;
use crate::supervisor::{RestartSpec, SupervisedChild};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionOrigin {
    Interactive,
    SupervisedProxy,
    BuiltInSensor,
    ExternalSensor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub started_at_ticks: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SupervisedProxyIdentity {
    #[default]
    Inactive,
    Running(ProcessIdentity),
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

/// The local account behind a connection. It has no `PartialEq` on purpose: every check names
/// what it compares, [`CallerPrincipal::same_account`], [`CallerPrincipal::same_principal`], or
/// [`CallerPrincipal::may_use_grants_of`].
#[derive(Debug, Clone)]
pub struct CallerPrincipal {
    pub uid: Option<u32>,
    pub windows_sid: Option<String>,
    pub containment: Containment,
    pub process_key: Option<grdr_peer_os::decision::ProcessKey>,
    pub logon_session: Option<u32>,
    pub peer_hold: Option<Arc<grdr_peer_os::peer_hold::PeerProcessHold>>,
}

/// Whether the caller runs contained (an AppContainer or Low integrity), which only a Protected
/// `Decide` pipe admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Containment {
    #[default]
    Standard,
    Contained,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalAccess {
    ReadOnly,
    StepUp,
    Privileged,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedClientInfo {
    pub principal: CallerPrincipal,
    pub local_access: LocalAccess,
    pub decide_origin: DecisionOrigin,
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
    /// Who must own the daemon's private directories, fixed by the install profile.
    pub(crate) dir_trust: crate::dir_guard::DirTrust,
    pub uplink: UplinkState,
    pub fleet: FleetEnrollment,
    pub(crate) enrolled_deployment_id: Option<String>,
    pub(crate) enrolled_org_id: Option<String>,
    pub lifecycle: DaemonLifecycle,
    pub degraded_reason: String,
    pub sandbox_partial_reason: Option<String>,
    pub org_intel_degraded_reason: String,
    pub org_intel_packs: Vec<grdr_intel::SignedOrgIntelPack>,
    pub org_intel_watermarks: std::collections::BTreeMap<String, grdr_intel::OrgIntelWatermark>,
    pub org_intel_finding_keys: BTreeSet<String>,
    pub org_intel_active_on_engine: bool,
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
    pub last_state_reset_id: Option<String>,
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
    pub(crate) session_owners: crate::session_owners::SessionOwners,
    pub last_recorder_head_seq: u64,
    pub persistence_errors: u64,
    pub sensors: Vec<SensorReport>,
    pub recorded_sensor_gaps: Vec<SensorReport>,
    pub endpoint_gaps: Vec<SensorReport>,
    /// The join `grdr join` asked for, while it runs and after it settles.
    pub(crate) join: Option<crate::enrol_join::JoinAttempt>,
    /// The enrolment terms of the latest verified check-in reply.
    pub(crate) server_enrolment: ServerEnrolment,
    /// The enrolment record as the service last verified or wrote it.
    pub(crate) verified_record: crate::enrol_files::VerifiedRecord,
    /// Why the record on disk was last refused while the service kept `verified_record`.
    pub(crate) record_refusal: Option<String>,
    /// Incremented whenever enrolment auth changes on disk so cached uplink leases re-sync.
    pub(crate) enrolment_auth_epoch: u64,
    pub(crate) peer_reader: Arc<dyn grdr_peer_os::PeerReader>,
    pub(crate) process_sessions: crate::session_lineage::ProcessSessionTracker,
    pub update_authority: grdr_model::UpdateAuthority,
    pub update_status: Option<grdr_wire::update_ipc::UpdateStatusSnapshot>,
    pub update_missing_root_reason: Option<String>,
    pub pending_update_reports: VecDeque<grdr_model::UpdateReport>,
    pub executed_command_ids: BTreeMap<String, i64>,
    pub handover_consumed: bool,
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
    /// The organisation the held terms name.
    pub(crate) fn org_id(&self) -> Option<&str> {
        match self {
            Self::Unknown => None,
            Self::Unapplied(terms) | Self::Applied(terms) => Some(terms.org_id.as_str()),
        }
    }

    /// Takes the terms of a verified reply; terms the record already holds stay applied.
    pub(crate) fn observe(&mut self, terms: grdr_model::DeviceEnrolment) {
        if !matches!(self, Self::Applied(held) if *held == terms) {
            *self = Self::Unapplied(terms);
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct FastFloorMeta {
    inner: std::sync::Arc<std::sync::RwLock<(String, u64)>>,
}

pub(crate) struct InteractiveDecideGuard {
    pub(crate) counter: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

pub(crate) struct RuleStateBackup {
    packs: Vec<PolicyPack>,
    grants: Vec<grdr_model::Grant>,
    revoked_grant_ids: VecDeque<String>,
    local_grant_owners: std::collections::HashMap<String, CallerPrincipal>,
    approvals: Vec<grdr_store_local::StoredLocalApproval>,
    approval_targets: std::collections::BTreeMap<String, String>,
    approval_streaks: std::collections::BTreeMap<String, grdr_store_local::StoredApprovalStreak>,
    pending_approvals: Vec<crate::approval_ops::PendingApproval>,
    kill_switch: KillSwitchState,
    trusted_keys: Vec<TrustedKeyInfo>,
    org_intel_packs: Vec<grdr_intel::SignedOrgIntelPack>,
    org_intel_watermarks: std::collections::BTreeMap<String, grdr_intel::OrgIntelWatermark>,
    server_pins_published: Option<Vec<String>>,
    last_checkin_server_s: Option<i64>,
    epoch: u64,
    prior_floor_rules: Vec<FloorRuleRecord>,
    floor: CompiledFloorCache,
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
    pub fn from_peer_with_hold(
        peer: &VerifiedPeer,
        peer_hold: Option<Arc<grdr_peer_os::peer_hold::PeerProcessHold>>,
    ) -> Self {
        let process_key = peer_hold.as_ref().map(|h| h.process_key()).or_else(|| {
            peer.pid().map(|pid| grdr_peer_os::decision::ProcessKey {
                pid,
                started_at_ticks: peer.started_at_ticks().unwrap_or(0),
            })
        });
        Self {
            uid: peer.uid(),
            windows_sid: peer.windows_sid().map(ToOwned::to_owned),
            containment: Containment::from_integrity_rid(peer.integrity_rid()),
            process_key,
            logon_session: peer.logon_session(),
            peer_hold,
        }
    }

    /// Canonical non-PII key for scoping per-principal engine and daemon state.
    #[must_use]
    pub fn scope_key(&self) -> String {
        match (self.uid, self.windows_sid.as_deref()) {
            (Some(uid), Some(sid)) => format!("uid:{uid}|sid:{sid}"),
            (Some(uid), None) => format!("uid:{uid}"),
            (None, Some(sid)) => format!("sid:{sid}"),
            (None, None) => "anon".to_owned(),
        }
    }

    /// Whether the OS named an account for this caller; an unnamed caller owns nothing.
    #[must_use]
    pub fn identified(&self) -> bool {
        self.uid.is_some() || self.windows_sid.is_some()
    }

    /// The same OS account, in any login session and at any integrity level.
    #[must_use]
    pub fn same_account(&self, other: &Self) -> bool {
        self.is_account(other.uid, other.windows_sid.as_deref())
    }

    /// The same OS account at the same containment level.
    #[must_use]
    pub fn same_principal(&self, other: &Self) -> bool {
        self.same_account(other) && self.containment == other.containment
    }

    /// A stable key naming this caller's OS account, under which its records are stored; `None`
    /// for an unidentified caller, who owns nothing.
    #[must_use]
    pub fn account_key(&self) -> Option<String> {
        self.identified().then(|| {
            format!(
                "uid={};sid={}",
                self.uid.map(|u| u.to_string()).unwrap_or_default(),
                self.windows_sid.as_deref().unwrap_or_default()
            )
        })
    }

    #[must_use]
    pub fn is_account(&self, uid: Option<u32>, windows_sid: Option<&str>) -> bool {
        self.identified() && self.uid == uid && self.windows_sid.as_deref() == windows_sid
    }

    /// Whether this caller may spend a Grant held by `owner`: the same account, and a contained
    /// caller only when the owner was contained too.
    #[must_use]
    pub fn may_use_grants_of(&self, owner: &Self) -> bool {
        self.same_account(owner) && self.containment.may_use_grants_of(owner.containment)
    }

    /// [`CallerPrincipal::may_use_grants_of`] for a persisted owner, without copying it.
    #[must_use]
    pub(crate) fn may_use_grants_of_stored(&self, owner: &StoredPrincipal) -> bool {
        self.is_account(owner.uid, owner.windows_sid.as_deref())
            && self
                .containment
                .may_use_grants_of(Containment::from(owner.containment))
    }

    /// The persisted owner itself: the same account at the same containment.
    #[must_use]
    pub(crate) fn is_stored_owner(&self, owner: &StoredPrincipal) -> bool {
        self.is_account(owner.uid, owner.windows_sid.as_deref())
            && self.containment == Containment::from(owner.containment)
    }

    pub(crate) fn to_stored(&self) -> StoredPrincipal {
        StoredPrincipal {
            uid: self.uid,
            windows_sid: self.windows_sid.clone(),
            containment: self.containment.into(),
        }
    }

    pub(crate) fn from_stored(stored: StoredPrincipal) -> Self {
        Self {
            uid: stored.uid,
            windows_sid: stored.windows_sid,
            containment: stored.containment.into(),
            process_key: None,
            logon_session: None,
            peer_hold: None,
        }
    }
}

impl Containment {
    /// Derives caller containment from a Windows mandatory integrity RID (`None` on Unix).
    #[must_use]
    pub fn from_integrity_rid(integrity_rid: Option<u32>) -> Self {
        if integrity_rid.is_some_and(|rid| rid < crate::peer_transport::MIN_STANDARD_INTEGRITY_RID)
        {
            Self::Contained
        } else {
            Self::Standard
        }
    }

    /// A standard caller may spend any Grant of its account; a contained one only contained ones.
    #[must_use]
    pub fn may_use_grants_of(self, owner: Self) -> bool {
        self == Self::Standard || owner == Self::Contained
    }
}

impl From<StoredContainment> for Containment {
    fn from(stored: StoredContainment) -> Self {
        match stored {
            StoredContainment::Standard => Self::Standard,
            StoredContainment::Contained => Self::Contained,
        }
    }
}

impl From<Containment> for StoredContainment {
    fn from(containment: Containment) -> Self {
        match containment {
            Containment::Standard => Self::Standard,
            Containment::Contained => Self::Contained,
        }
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

impl SupervisedProxyIdentity {
    #[must_use]
    pub fn matches(self, pid: Option<u32>, started_at_ticks: Option<u64>) -> bool {
        let (Some(pid), Some(started_at_ticks)) = (pid, started_at_ticks) else {
            return false;
        };
        if pid == 0 || started_at_ticks == 0 {
            return false;
        }
        matches!(
            self,
            Self::Running(ident)
                if ident.pid == pid && ident.started_at_ticks == started_at_ticks
        )
    }
}

impl FastFloorMeta {
    pub(crate) fn new(digest_hex: String, epoch: u64) -> Self {
        Self {
            inner: std::sync::Arc::new(std::sync::RwLock::new((digest_hex, epoch))),
        }
    }

    pub(crate) fn snapshot(&self) -> (String, u64) {
        self.inner
            .read()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone())
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.inner.read().map_or_else(|e| e.into_inner().1, |g| g.1)
    }

    pub(crate) fn sync(&self, digest_hex: &str, epoch: u64) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.0.clear();
        guard.0.push_str(digest_hex);
        guard.1 = epoch;
    }
}

impl Drop for InteractiveDecideGuard {
    fn drop(&mut self) {
        self.counter
            .fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

impl RuleStateBackup {
    pub(crate) fn capture(guard: &DaemonData) -> Self {
        Self {
            packs: guard.packs.clone(),
            grants: guard.grants.clone(),
            revoked_grant_ids: guard.revoked_grant_ids.clone(),
            local_grant_owners: guard.local_grant_owners.clone(),
            approvals: guard.approvals.clone(),
            approval_targets: guard.approval_targets.clone(),
            approval_streaks: guard.approval_streaks.clone(),
            pending_approvals: guard.pending_approvals.clone(),
            kill_switch: guard.kill_switch.clone(),
            trusted_keys: guard.trusted_keys.clone(),
            org_intel_packs: guard.org_intel_packs.clone(),
            org_intel_watermarks: guard.org_intel_watermarks.clone(),
            server_pins_published: guard.server_pins.published.clone(),
            last_checkin_server_s: guard.last_checkin_server_s,
            epoch: guard.epoch,
            prior_floor_rules: guard.prior_floor_rules.clone(),
            floor: guard.floor.clone(),
        }
    }

    pub(crate) fn restore(self, guard: &mut DaemonData) {
        guard.packs = self.packs;
        guard.grants = self.grants;
        guard.revoked_grant_ids = self.revoked_grant_ids;
        guard.local_grant_owners = self.local_grant_owners;
        guard.approvals = self.approvals;
        guard.approval_targets = self.approval_targets;
        guard.approval_streaks = self.approval_streaks;
        guard.pending_approvals = self.pending_approvals;
        guard.kill_switch = self.kill_switch;
        guard.trusted_keys = self.trusted_keys;
        guard.org_intel_packs = self.org_intel_packs;
        guard.org_intel_watermarks = self.org_intel_watermarks;
        guard.server_pins.published = self.server_pins_published;
        guard.last_checkin_server_s = self.last_checkin_server_s;
        guard.epoch = self.epoch;
        guard.prior_floor_rules = self.prior_floor_rules;
        guard.floor = self.floor;
    }
}
