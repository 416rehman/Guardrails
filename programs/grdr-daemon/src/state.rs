// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Privileged daemon state, signing keypair, segmented hash-chained spool, zstd SQLite
//! flight recorder (`recorder.db`), signed `audit.checkpoint`, and floor fallback evaluation.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use grdr_crypto::{KeyFileScope, load_or_create_keypair_with_scope};
use grdr_identity::device_keystore::{
    DeviceKeyReport, DeviceKeyStore, open_device_key_store_with_primary,
    open_platform_device_key_store,
};
use grdr_model::{InstallProfile, PolicyPack};
use grdr_os_clock::{Clock, SystemClock};
use grdr_store_local::checkpoint::load_and_verify_checkpoint_checked;
use grdr_store_local::recorder::FlightRecorderDb;
use grdr_store_local::spool::{SegmentedSpool, SpoolPolicy};
use jiff::Timestamp;

use crate::brand::platform_hostname;
use crate::dir_guard::{
    DirTrust, derive_device_id, ensure_data_dir_for_state, ensure_dir_secure, key_scope_for_profile,
};
use crate::floor_compiler::CompiledFloorCache;
use crate::ladder_codec::{load_ladder_state, load_prior_floor_rules};
use crate::receipt_audit::{now_wall_checked, persist_snapshot};
pub(crate) use crate::rule_state_backup::RuleStateBackup;
use crate::sensor_ingest::SensorIngestLimiter;
use crate::snapshot_custody::{AUDIT_CHECKPOINT_FILE, DAEMON_SIGNING_KEY_FILE, RECORDER_FILE};
pub use crate::types::{
    AuthenticatedClientInfo, CallerPrincipal, ChildSlot, DaemonData, DaemonLifecycle,
    DecisionOrigin, FleetEnrollment, ProcessIdentity, SupervisedProxyIdentity, UplinkState,
};
use crate::types::{FastFloorMeta, InteractiveDecideGuard};

#[derive(Clone)]
pub struct DaemonState {
    pub inner: Arc<Mutex<DaemonData>>,
    pub engine: Arc<Mutex<ChildSlot>>,
    pub uplink_child: Arc<Mutex<ChildSlot>>,
    pub updater_child: Arc<Mutex<ChildSlot>>,
    pub(crate) pending_handover: Arc<Mutex<Option<crate::update_handover::HandoverPlan>>>,
    pub ipc_drops: Arc<AtomicU64>,
    pub(crate) supervised_proxy: Arc<Mutex<SupervisedProxyIdentity>>,
    pub(crate) sensor_ingest_limiter: Arc<Mutex<SensorIngestLimiter>>,
    pub(crate) mcp_obs_limiter: Arc<Mutex<SensorIngestLimiter>>,
    /// Held from advancing the epoch, or reading a bundle, until the engine has it and its
    /// snapshot is saved, so bundles reach the engine in epoch order and a new epoch is never
    /// mistaken for a missed bundle. Supervision never takes it while it holds a slot.
    pub(crate) bundle_push: Arc<Mutex<()>>,
    /// The worker sending the engine a bundle it missed; supervision runs one at a time and
    /// shutdown waits for it.
    pub(crate) bundle_resend: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
    pub(crate) provider_broker: Arc<Mutex<Option<Arc<grdr_broker::HookBrokerEngine>>>>,
    floor_meta: FastFloorMeta,
    interactive_decides_in_flight: Arc<AtomicUsize>,
}

impl DaemonState {
    pub fn initialize(
        data_dir: PathBuf,
        state_dir: PathBuf,
        profile: InstallProfile,
    ) -> Result<Self, String> {
        let (ks, dirs) = (
            key_scope_for_profile(profile),
            DirTrust::for_profile(profile),
        );
        Self::initialize_with_keystore(data_dir, state_dir, profile, ks, dirs, None)
    }

    pub fn initialize_with_keystore(
        data_dir: PathBuf,
        state_dir: PathBuf,
        profile: InstallProfile,
        key_scope: KeyFileScope,
        dir_trust: DirTrust,
        primary_store: Option<Box<dyn DeviceKeyStore>>,
    ) -> Result<Self, String> {
        ensure_data_dir_for_state(&data_dir, &state_dir, dir_trust)?;
        ensure_dir_secure(&state_dir, true, dir_trust)?;
        let engine_state_dir = crate::engine_snapshot::engine_state_dir(&state_dir);
        ensure_dir_secure(&engine_state_dir, false, dir_trust)?;
        if profile == InstallProfile::Protected {
            let dropbox = grdr_wire::hook_spool::offline_spool_root(
                grdr_wire::peer_auth::Profile::Protected,
                &state_dir,
            );
            grdr_peer_os::hook_spool_fs::ensure_protected_spool_dropbox_dir(&dropbox)
                .map_err(|e| format!("prepare protected hook spool dropbox: {e}"))?;
        }

        let signing_key =
            load_or_create_keypair_with_scope(&data_dir.join(DAEMON_SIGNING_KEY_FILE), key_scope)
                .map_err(|e| format!("load daemon keypair: {e}"))?;
        let device_keystore = match primary_store {
            Some(primary) => open_device_key_store_with_primary(
                Some(primary),
                &data_dir,
                "daemon-device",
                key_scope,
            ),
            None => open_platform_device_key_store(&data_dir, "daemon-device", key_scope),
        }
        .map_err(|e| format!("resolve device keystore: {e}"))?;
        crate::state_reset::run_requested_state_reset(
            &data_dir,
            &state_dir,
            &signing_key,
            key_scope,
        );
        let (local_store, snap, recovery) =
            crate::snapshot_custody::load_daemon_snapshot_or_recover(
                &data_dir,
                &state_dir,
                &signing_key,
                key_scope,
            )?;
        let executed_command_ids =
            crate::update_commands::load_executed_command_ids(&state_dir, dir_trust)?;
        let spool =
            SegmentedSpool::open(state_dir.join("spool"), SpoolPolicy::from_embedded_limits())
                .map_err(|e| format!("open spool: {e}"))?;
        let recorder =
            FlightRecorderDb::open(data_dir.join(RECORDER_FILE)).map_err(|e| e.to_string())?;
        let last_recorder_head_seq = recorder
            .head_seq()
            .map_err(|e| format!("query flight recorder head seq: {e}"))?;

        let derived_id = derive_device_id(&signing_key);
        let last_checkin_server_s = snap.as_ref().and_then(|s| s.last_checkin_server_s);
        let last_state_reset_id = snap.as_ref().and_then(|s| s.last_state_reset_id.clone());
        let persisted_pins = snap
            .as_ref()
            .map(|s| s.operator_pins.clone())
            .unwrap_or_default();
        let (session_owners, receipt_owners) =
            crate::session_owners::restore_owners(snap.as_ref())?;
        let (approvals, approval_streaks) = snap
            .as_ref()
            .map(|s| (s.approvals.clone(), s.approval_streaks.clone()))
            .unwrap_or_default();
        let (org_intel_packs, org_intel_watermarks) = snap
            .as_ref()
            .map(|s| (s.org_intel_packs.clone(), s.org_intel_watermarks.clone()))
            .unwrap_or_default();
        let (
            device_id,
            packs,
            grants,
            revoked_grant_ids,
            trusted_keys,
            kill_switch,
            recent_receipts,
        ) = crate::receipt_audit::restore_daemon_snapshot(snap, derived_id);

        let now_ts = now_wall_checked()?;
        let ckpt_opt = match load_and_verify_checkpoint_checked(
            state_dir.join(AUDIT_CHECKPOINT_FILE),
            &signing_key.public_key_b64(),
            &device_id,
            0,
        ) {
            Ok(opt) => opt,
            Err(grdr_store_local::checkpoint::CheckpointError::Malformed { ref detail })
                if recovery.is_some() && detail.contains("device_id mismatch") =>
            {
                tracing::warn!(
                    detail = %detail,
                    "ignoring audit checkpoint device_id mismatch while entering safe recovery"
                );
                None
            }
            Err(err) if recovery.is_some() => {
                tracing::warn!(
                    error = %err,
                    "ignoring audit checkpoint verification error while entering safe recovery"
                );
                None
            }
            Err(err) => return Err(format!("GRDR-DAEM-0001: verify audit checkpoint: {err}")),
        };
        let epoch = local_store
            .advance_epoch()
            .map_err(|e| format!("GRDR-DAEM-0001: advance daemon epoch: {e}"))?;
        if recovery.is_none()
            && let Some(ckpt) = ckpt_opt
            && ckpt.payload.epoch >= epoch
        {
            return Err(format!(
                "GRDR-DAEM-0001: store epoch {epoch} <= checkpoint epoch {}",
                ckpt.payload.epoch
            ));
        }

        let prior_rules = load_prior_floor_rules(
            &state_dir.join("floor.bin"),
            &signing_key,
            now_ts.as_second(),
        )?;
        let (ladder, _) = load_ladder_state(&data_dir.join("engine-ladder.bin"), now_ts);
        let forced_deny_rule_ids = ladder.effective_floor().fail_closed_rule_ids.clone();
        let floor = CompiledFloorCache::compile_and_write(
            &packs,
            &prior_rules,
            &forced_deny_rule_ids,
            crate::child_loop::engine_required(profile),
            epoch,
            now_ts.as_second(),
            &state_dir,
            &signing_key,
        )
        .map_err(|e| e.to_string())?;
        crate::browser_host::write_signed_browser_allowlist(&state_dir, &signing_key)?;

        // Startup integrity check: refuses a rolled-back or tampered snapshot before serving.
        if recovery.is_none() {
            crate::engine_snapshot::load_encrypted_engine_snapshot(
                &data_dir,
                &state_dir,
                &signing_key,
                &device_id,
                dir_trust,
            )?;
        }
        let hostname = platform_hostname();
        let discovery = crate::inventory::initial_report(&hostname, profile, now_ts);
        let operator_pinned_keys = if recovery.is_some() {
            Vec::new()
        } else {
            crate::pinned_keys::restored_pins(&trusted_keys, &persisted_pins)
        };
        let approvers = if recovery.is_some() {
            Vec::new()
        } else {
            crate::approver_roster::load(profile, &device_id)?
        };
        let grant_signer = if approvers.is_empty() {
            crate::grant_signer::LocalGrantSigner::default()
        } else {
            crate::grant_signer::LocalGrantSigner::open()?
        };
        let (lifecycle, degraded_reason) = match recovery {
            Some(info) => (
                DaemonLifecycle::SafeRecovery {
                    code: info.code,
                    snapshot_code: info.snapshot_code,
                    detail: info.detail,
                },
                info.summary,
            ),
            None => (DaemonLifecycle::Healthy, String::new()),
        };
        let require_priv_owner = matches!(dir_trust, crate::dir_guard::DirTrust::PrivilegedOwned);
        let _ = crate::install_mode::write_install_mode_record(
            &state_dir,
            profile,
            &device_id,
            require_priv_owner,
        )
        .map_err(|e| format!("write install-mode record: {e}"))?;
        let update_env = crate::managed_config::resolve_managed_update_environment(
            profile, &data_dir, &state_dir, None,
        )
        .resolved;
        if let Some(ref reason) = update_env.missing_project_root_reason {
            tracing::warn!(%reason, "release TUF project-root.json absent");
        }
        let reconciler = crate::reconcile::SessionReconciler::open(
            &data_dir,
            crate::session_lineage::current_boot_id(),
        );
        let mut data = DaemonData {
            device_id,
            hostname,
            install_profile: profile,
            dir_trust,
            uplink: UplinkState::LocalOnly,
            fleet: FleetEnrollment::Unenrolled,
            enrolled_deployment_id: None,
            enrolled_org_id: None,
            lifecycle,
            degraded_reason,
            sandbox_partial_reason: None,
            org_intel_degraded_reason: String::new(),
            org_intel_packs,
            org_intel_watermarks,
            org_intel_finding_keys: Default::default(),
            org_intel_active_on_engine: false,
            discovery,
            workspace_artifacts: crate::workspace_artifacts::WorkspaceArtifactCache::default(),
            inventory: crate::inventory::InventoryState::new(
                update_env.settings.discovery_scan_interval_s,
            ),
            packs,
            grants,
            approvers,
            grant_signer,
            local_grant_owners: Default::default(),
            approvals,
            approval_targets: Default::default(),
            approval_streaks,
            pending_approvals: Vec::new(),
            revoked_grant_ids,
            forced_deny_rule_ids,
            prior_floor_rules: floor.doc.rules.clone(),
            signing_key,
            device_keystore,
            trusted_keys,
            operator_pinned_keys,
            fleet_pinned_keys: Vec::new(),
            kill_switch,
            last_checkin_server_s,
            last_state_reset_id,
            last_refusal: None,
            server_pins: Default::default(),
            data_dir,
            state_dir,
            local_store,
            spool,
            recorder,
            floor,
            epoch,
            receipts_total: u64::try_from(recent_receipts.len()).unwrap_or(0),
            recent_receipts,
            receipt_owners,
            session_owners,
            last_recorder_head_seq,
            persistence_errors: 0,
            sensors: Vec::new(),
            recorded_sensor_gaps: Vec::new(),
            endpoint_gaps: Vec::new(),
            join: None,
            server_enrolment: crate::types::ServerEnrolment::default(),
            verified_record: crate::enrol_files::VerifiedRecord::default(),
            record_refusal: None,
            enrolment_auth_epoch: 0,
            peer_reader: Arc::new(grdr_peer_os::OsPeerReader),
            process_sessions: crate::session_lineage::ProcessSessionTracker::default(),
            reconciler,
            update_authority: update_env.authority,
            update_status: None,
            update_missing_root_reason: update_env.missing_project_root_reason,
            pending_update_reports: VecDeque::new(),
            executed_command_ids,
            seen_browser_events: crate::browser_host::BrowserEventDedup::default(),
            handover_consumed: false,
        };
        let grants = std::mem::take(&mut data.grants);
        data.grants = grants
            .into_iter()
            .filter(|grant| crate::grant_ops::valid_server_grant(&data, grant))
            .collect();
        let floor_meta = FastFloorMeta::new(data.floor.digest_hex.clone(), data.epoch);
        let initial_broker = load_and_record_provider_broker(&data);
        Ok(Self {
            inner: Arc::new(Mutex::new(data)),
            engine: Arc::new(Mutex::new(ChildSlot::empty())),
            uplink_child: Arc::new(Mutex::new(ChildSlot::empty())),
            updater_child: Arc::new(Mutex::new(ChildSlot::empty())),
            pending_handover: Arc::new(Mutex::new(None)),
            ipc_drops: Arc::new(AtomicU64::new(0)),
            supervised_proxy: Arc::new(Mutex::new(SupervisedProxyIdentity::Inactive)),
            sensor_ingest_limiter: Arc::new(
                Mutex::new(SensorIngestLimiter::from_embedded_limits()),
            ),
            mcp_obs_limiter: Arc::new(Mutex::new(SensorIngestLimiter::from_embedded_limits())),
            bundle_push: Arc::new(Mutex::new(())),
            bundle_resend: Arc::new(Mutex::new(None)),
            provider_broker: Arc::new(Mutex::new(initial_broker)),
            floor_meta,
            interactive_decides_in_flight: Arc::new(AtomicUsize::new(0)),
        })
    }

    #[must_use]
    pub(crate) fn floor_snapshot(&self) -> (String, u64) {
        self.floor_meta.snapshot()
    }

    #[must_use]
    pub(crate) fn current_epoch(&self) -> u64 {
        self.floor_meta.epoch()
    }

    pub(crate) fn enter_interactive_decide(&self) -> InteractiveDecideGuard {
        self.interactive_decides_in_flight
            .fetch_add(1, Ordering::AcqRel);
        InteractiveDecideGuard {
            counter: Arc::clone(&self.interactive_decides_in_flight),
        }
    }

    #[must_use]
    pub(crate) fn has_interactive_decide_in_flight(&self) -> bool {
        self.interactive_decides_in_flight.load(Ordering::Acquire) > 0
    }

    #[must_use]
    pub(crate) fn snapshot_provider_broker(&self) -> Option<Arc<grdr_broker::HookBrokerEngine>> {
        self.provider_broker
            .lock()
            .ok()
            .and_then(|slot| slot.clone())
    }

    pub(crate) fn reload_provider_broker(&self) {
        let broker = {
            let Ok(guard) = self.inner.lock() else {
                tracing::error!("daemon state lock poisoned; provider broker not reloaded");
                return;
            };
            load_and_record_provider_broker(&guard)
        };
        if let Ok(mut slot) = self.provider_broker.lock() {
            *slot = broker;
        }
    }

    pub(crate) fn run_session_reconciliation(&self) {
        let now_mono_ms = SystemClock::new()
            .boot_uptime()
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let now = now_wall();
        let findings = {
            let Ok(mut guard) = self.inner.lock() else {
                tracing::error!("daemon state lock poisoned; session reconciliation skipped");
                return;
            };
            let device_id = guard.device_id.clone();
            let device_name = guard.hostname.clone();
            guard
                .reconciler
                .reconcile(&device_id, &device_name, now_mono_ms, now)
        };
        self.record_sensor_findings(&findings);
    }

    #[must_use]
    pub fn device_key_report(&self) -> Option<DeviceKeyReport> {
        self.inner
            .lock()
            .ok()
            .map(|guard| guard.device_keystore.report())
    }

    pub fn record_ipc_drop(&self) {
        self.ipc_drops.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn is_supervised_proxy_peer(
        &self,
        pid: Option<u32>,
        started_at_ticks: Option<u64>,
    ) -> bool {
        self.supervised_proxy
            .lock()
            .is_ok_and(|slot| slot.matches(pid, started_at_ticks))
    }

    pub fn try_acquire_sensor_ingest_budget(&self, now_mono_ms: u64) -> bool {
        self.sensor_ingest_limiter
            .lock()
            .is_ok_and(|mut limiter| limiter.try_acquire(now_mono_ms))
    }

    #[must_use]
    pub fn device_id(&self) -> String {
        self.inner
            .lock()
            .map_or_else(|_| String::new(), |g| g.device_id.clone())
    }

    #[must_use]
    pub(crate) fn enrolment_auth_epoch(&self) -> u64 {
        self.inner
            .lock()
            .map_or(0, |guard| guard.enrolment_auth_epoch)
    }

    pub fn prepare_engine_bundle_from_data(&self, guard: &mut DaemonData) -> Result<(), String> {
        if let Some(reason) = guard.lifecycle.recovery_reason_string() {
            return Err(reason);
        }
        let now_ts = now_wall_checked()?;
        let next_epoch = guard
            .local_store
            .advance_epoch()
            .map_err(|e| format!("advance daemon epoch: {e}"))?;
        guard.epoch = next_epoch;
        let next_floor = CompiledFloorCache::compile_and_write(
            &guard.packs,
            &guard.prior_floor_rules,
            &guard.forced_deny_rule_ids,
            crate::child_loop::engine_required(guard.install_profile),
            guard.epoch,
            now_ts.as_second(),
            &guard.state_dir,
            &guard.signing_key,
        )
        .map_err(|e| e.to_string())?;
        guard.prior_floor_rules = next_floor.doc.rules.clone();
        guard.floor = next_floor;
        persist_snapshot(guard)?;
        self.floor_meta.sync(&guard.floor.digest_hex, guard.epoch);
        Ok(())
    }

    pub fn recompile_floor(&self, packs: Option<Vec<PolicyPack>>) -> Result<(), String> {
        let order = self.bundle_order();
        let now = now_wall_checked()?;
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let backup = RuleStateBackup::capture(&guard);
            if let Some(next_packs) = packs {
                let previous_packs = std::mem::replace(&mut guard.packs, next_packs);
                crate::approval_mutations::invalidate_approvals_for_rule_changes(
                    &mut guard,
                    &previous_packs,
                    now,
                );
            }
            if let Err(err) = self.prepare_engine_bundle_from_data(&mut guard) {
                backup.restore(&mut guard);
                return Err(err);
            }
        }
        self.push_bundle_in_order(&order)
    }

    /// The mode a rule holds now: the daemon's packs first, the Essentials baseline otherwise.
    #[must_use]
    pub fn rule_mode(&self, rule_id: &str) -> Option<grdr_model::Mode> {
        let guard = self.inner.lock().ok()?;
        guard
            .packs
            .iter()
            .flat_map(|pack| pack.rules.iter())
            .find(|rule| rule.id == rule_id)
            .map(|rule| rule.mode)
            .or_else(|| {
                grdr_model::eval::essentials_pack()
                    .rules
                    .into_iter()
                    .find(|rule| rule.id == rule_id)
                    .map(|rule| rule.mode)
            })
    }

    pub fn set_rule_mode(
        &self,
        rule_id: &str,
        next_mode: grdr_model::Mode,
        caller: Option<&CallerPrincipal>,
    ) -> Result<(), String> {
        let order = self.bundle_order();
        let now = now_wall_checked()?;
        {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let backup = RuleStateBackup::capture(&guard);
            if let Err(err) = crate::rule_ops::apply_rule_mode_mutation(
                &mut guard, rule_id, next_mode, now, caller,
            ) {
                backup.restore(&mut guard);
                return Err(err);
            }
            if let Err(err) = self.prepare_engine_bundle_from_data(&mut guard) {
                backup.restore(&mut guard);
                return Err(err);
            }
        }
        self.push_bundle_in_order(&order)
    }
}

fn load_and_record_provider_broker(
    data: &DaemonData,
) -> Option<Arc<grdr_broker::HookBrokerEngine>> {
    let keys = crate::provider_ipc::provider_trust_keys(data);
    let product_name = grdr_broker::BrokerBrand::workspace_default().product_name;
    let (broker, findings) = crate::provider_ipc::load_hook_broker_from_dir(
        &data.data_dir,
        &keys,
        data.install_profile,
        &product_name,
        &data.device_id,
        &data.hostname,
    );
    for finding in findings {
        if let Err(err) =
            crate::engine_findings::append_daemon_finding(&data.state_dir, data.dir_trust, &finding)
        {
            tracing::warn!(error = %err, "provider finding not recorded");
        }
    }
    broker
}

#[must_use]
pub fn now_wall() -> Timestamp {
    SystemClock::new()
        .now_wall()
        .unwrap_or(Timestamp::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    impl DaemonState {
        pub(crate) fn initialize_unprivileged_for_test(
            data_dir: PathBuf,
            state_dir: PathBuf,
            profile: InstallProfile,
        ) -> Result<Self, String> {
            Self::initialize_with_keystore(
                data_dir,
                state_dir,
                profile,
                KeyFileScope::User,
                DirTrust::UserOwned,
                None,
            )
        }
    }

    fn assert_unsealed_snapshot_refused(data_dir: &std::path::Path, state_dir: &std::path::Path) {
        let state = DaemonState::initialize_unprivileged_for_test(
            data_dir.to_path_buf(),
            state_dir.to_path_buf(),
            InstallProfile::User,
        )
        .unwrap();
        let summary = state.health_summary();
        assert!(summary.degraded_reason.contains("GRDR-DAEM-0012"));
        assert!(summary.degraded_reason.contains("GRDR-LSTORE-0018"));
        assert!(state.inner.lock().unwrap().lifecycle.is_recovery());
        crate::snapshot_custody::tests::assert_planted_trust_absent(&state);
    }

    #[test]
    fn protected_profile_maps_to_protected_key_scope_and_enforces_acl() {
        assert_eq!(
            key_scope_for_profile(InstallProfile::User),
            KeyFileScope::User
        );
        assert_eq!(
            key_scope_for_profile(InstallProfile::Protected),
            KeyFileScope::Protected
        );

        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-state-scope-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&data_dir).unwrap();
        let _ = grdr_crypto::load_or_create_keypair_with_scope(
            &data_dir.join("daemon-signing.key"),
            KeyFileScope::User,
        )
        .unwrap();

        #[cfg(windows)]
        {
            let err = DaemonState::initialize(data_dir, state_dir, InstallProfile::Protected)
                .err()
                .expect("Protected initialize must refuse User-owned directories and keys");
            assert!(
                err.contains("verify private dir") || err.contains("load daemon keypair"),
                "unexpected err: {err}"
            );
        }
        #[cfg(not(windows))]
        {
            let as_root =
                grdr_peer_os::unix_peer::current_effective_ids().is_some_and(|ids| ids.0 == 0);
            let result = DaemonState::initialize(data_dir, state_dir, InstallProfile::Protected);
            if as_root {
                assert!(
                    result
                        .expect("root-owned dirs")
                        .device_key_report()
                        .is_some()
                );
            } else {
                let err = result
                    .err()
                    .expect("Protected refuses user-owned directories");
                assert!(err.contains("verify private dir"), "unexpected err: {err}");
            }
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn daemon_state_safe_recovery_handles_missing_seal_rollback_and_tamper() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-state-recovery-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let data_dir = root.join("data");
        let state_dir = root.join("state");
        let snap_dir = data_dir.join("snapshot-store");
        let snap_path = snap_dir.join("state.json");
        let hwm_path = data_dir.join("daemon-snapshot-hwm.sig");
        std::fs::create_dir_all(&snap_dir).unwrap();

        let custom_pack = PolicyPack {
            id: "pack-custom".to_owned(),
            name: "Custom pack".to_owned(),
            description: String::new(),
            version: "1".to_owned(),
            channel: "local".to_owned(),
            rules: Vec::new(),
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        };

        // 1. A fresh start seals the persisted snapshot with its HWM stored apart.
        let sealed = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::User,
        )
        .unwrap();
        sealed
            .recompile_floor(Some(vec![grdr_model::eval::essentials_pack(), custom_pack]))
            .unwrap();
        assert!(
            hwm_path.is_file(),
            "HWM file created apart from snapshot-store"
        );
        {
            let guard = sealed.inner.lock().unwrap();
            assert_eq!(guard.lifecycle, DaemonLifecycle::Healthy);
            assert!(guard.packs.iter().any(|p| p.id == "pack-custom"));
            assert!(guard.local_store.snapshot_generation() >= 1);
        }
        let gen1_sealed = std::fs::read(&snap_path).unwrap();

        // Advance snapshot to generation 2 with a second pack.
        let second_pack = PolicyPack {
            id: "pack-gen2".to_owned(),
            name: "Generation 2 pack".to_owned(),
            description: String::new(),
            version: "2".to_owned(),
            channel: "local".to_owned(),
            rules: Vec::new(),
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        };
        sealed
            .recompile_floor(Some(vec![grdr_model::eval::essentials_pack(), second_pack]))
            .unwrap();
        let gen2_sealed = std::fs::read(&snap_path).unwrap();
        let gen2_hwm = std::fs::read(&hwm_path).unwrap();
        assert!(
            sealed
                .inner
                .lock()
                .unwrap()
                .local_store
                .snapshot_generation()
                >= 2
        );
        drop(sealed);

        // 2. Older-generation rollback enters safe recovery (GRDR-DAEM-0012 / GRDR-LSTORE-0019) with no stale trust.
        std::fs::write(&snap_path, &gen1_sealed).unwrap();
        let rolled_back = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::User,
        )
        .unwrap();
        let summary = rolled_back.health_summary();
        assert!(summary.degraded_reason.contains("GRDR-DAEM-0012"));
        assert!(summary.degraded_reason.contains("GRDR-LSTORE-0019"));
        {
            let guard = rolled_back.inner.lock().unwrap();
            assert!(guard.lifecycle.is_recovery());
            assert!(
                guard.packs.is_empty(),
                "safe recovery must discard persisted packs"
            );
            assert!(
                !guard.floor.doc.rules.is_empty(),
                "built-in floor rules must remain active"
            );
            assert!(guard.grants.is_empty());
            assert!(guard.trusted_keys.is_empty());
        }
        let err = rolled_back.recompile_floor(None).unwrap_err();
        assert!(err.contains("GRDR-DAEM-0012"), "{err}");
        let mode_req = grdr_wire::messages::LocalRequestFrame {
            request_id: "priv-rule-mode".into(),
            kind: grdr_wire::messages::LocalCommandKind::SetRuleMode as i32,
            argument: String::new(),
            payload: Vec::new(),
            limit: 0,
        };
        let mode_resp = crate::local_dispatch::dispatch_local_command(
            &mode_req,
            &rolled_back,
            true,
            &CallerPrincipal {
                uid: None,
                windows_sid: None,
                containment: crate::types::Containment::Standard,
                process_key: None,
                logon_session: None,
                peer_hold: None,
            },
        );
        assert!(!mode_resp.ok);
        assert_eq!(mode_resp.error_code, "GRDR-DAEM-0012");
        assert_eq!(std::fs::read(&hwm_path).unwrap(), gen2_hwm);
        drop(rolled_back);

        // 3. Missing seal after HWM exists enters safe recovery (GRDR-LSTORE-0018) and never trusts unsealed file.
        let sneaky_unsealed = crate::snapshot_custody::tests::planted_trust_snapshot(2);
        let sneaky_bytes = serde_json::to_vec(&sneaky_unsealed).unwrap();
        std::fs::write(&snap_path, &sneaky_bytes).unwrap();
        assert_unsealed_snapshot_refused(&data_dir, &state_dir);

        // 4. Without an HWM, an unsealed snapshot is still refused and left untouched.
        std::fs::remove_file(&hwm_path).unwrap();
        assert_unsealed_snapshot_refused(&data_dir, &state_dir);
        assert!(
            !hwm_path.exists(),
            "refused plaintext must not create an HWM"
        );
        assert_eq!(std::fs::read(&snap_path).unwrap(), sneaky_bytes);
        std::fs::write(&hwm_path, &gen2_hwm).unwrap();

        // 5. Tampered snapshot ciphertext enters safe recovery (GRDR-LSTORE-0017) and survives engine OK outcome.
        let mut tampered: serde_json::Value = serde_json::from_slice(&gen2_sealed).unwrap();
        tampered["sealed_payload"] = serde_json::Value::String("tampered-ciphertext".to_owned());
        std::fs::write(&snap_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        let tampered_state = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::User,
        )
        .unwrap();
        let summary = tampered_state.health_summary();
        assert!(summary.degraded_reason.contains("GRDR-DAEM-0012"));
        assert!(summary.degraded_reason.contains("GRDR-LSTORE-0017"));
        {
            let mut guard = tampered_state.inner.lock().unwrap();
            let req = grdr_wire::messages::DecideRequestFrame {
                request_id: "r1".into(),
                session_id: "s1".into(),
                agent: "claude-code".into(),
                control_point: grdr_wire::messages::WireControlPoint::Hook as i32,
                action_class: grdr_wire::messages::WireActionClass::FileRead as i32,
                target: "/tmp/safe".into(),
                ..Default::default()
            };
            let ok_engine = grdr_wire::messages::EngineResultFrame {
                request_id: "r1".into(),
                verdict: grdr_wire::messages::WireVerdict::Allow as i32,
                rule_id: "r".into(),
                reason: "ok".into(),
                ..Default::default()
            };
            let allow_out = crate::decision_outcome::resolve_outcome(
                &mut guard,
                &req,
                None,
                Ok(ok_engine),
                now_wall(),
                DecisionOrigin::Interactive,
                None,
            );
            assert_eq!(allow_out.verdict, grdr_wire::messages::WireVerdict::Allow);
            assert!(allow_out.degraded_reason.contains("GRDR-DAEM-0012"));

            let forged_grant_engine = grdr_wire::messages::EngineResultFrame {
                request_id: "r2".into(),
                verdict: grdr_wire::messages::WireVerdict::Allow as i32,
                rule_id: "r".into(),
                reason: "ok".into(),
                consumed_grant_ids: vec!["stale-grant-1".into()],
                ..Default::default()
            };
            let grant_out = crate::decision_outcome::resolve_outcome(
                &mut guard,
                &req,
                None,
                Ok(forged_grant_engine),
                now_wall(),
                DecisionOrigin::Interactive,
                None,
            );
            assert_eq!(grant_out.verdict, grdr_wire::messages::WireVerdict::Block);
            assert_eq!(grant_out.rule_id, "system.invalid-grant-claim");
            let ask_no_approval = crate::decision_outcome::EngineOutcome {
                verdict: grdr_wire::messages::WireVerdict::Ask,
                rule_id: "local.ask".to_owned(),
                reason: "needs review".to_owned(),
                labels: Vec::new(),
                floor_fallback: false,
                degraded_reason: String::new(),
                consumed_grant_ids: Vec::new(),
                authored_records: Vec::new(),
                approval: None,
                approval_denied: false,
            };
            let ask_err = crate::decision::commit_outcome_and_queue(
                &mut guard,
                "att-ask-recovery",
                &req,
                ask_no_approval,
                now_wall(),
                crate::dir_guard::default_principal(),
                DecisionOrigin::Interactive,
                None,
            )
            .expect_err("SafeRecovery must reject interactive Ask even with approval=None");
            assert!(ask_err.contains("GRDR-DAEM-0012"), "{ask_err}");
            guard.degraded_reason = "child-unresponsive".to_owned();
            assert!(guard.lifecycle.is_recovery());
        }
        let summary_after_child = tampered_state.health_summary();
        assert!(
            summary_after_child
                .degraded_reason
                .contains("GRDR-DAEM-0012")
                && summary_after_child
                    .degraded_reason
                    .contains("GRDR-LSTORE-0017"),
            "secondary child fault must never mask recovery reason: {}",
            summary_after_child.degraded_reason
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn current_epoch_tracks_init_advance_and_restore() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-state-epoch-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::User,
        )
        .expect("init state");
        let initial = state.inner.lock().unwrap().epoch;
        assert_eq!(state.current_epoch(), initial);

        state.recompile_floor(None).expect("recompile floor");
        let advanced = state.inner.lock().unwrap().epoch;
        assert!(advanced > initial);
        assert_eq!(state.current_epoch(), advanced);

        let err = state
            .set_rule_mode("nonexistent.rule", grdr_model::Mode::Block, None)
            .expect_err("unknown rule must fail and restore");
        assert!(!err.is_empty());
        assert_eq!(state.inner.lock().unwrap().epoch, advanced);
        assert_eq!(state.current_epoch(), advanced);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fast_floor_meta_and_interactive_guard_never_block_on_inner_lock() {
        let root = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-fast-meta-{}", uuid::Uuid::now_v7().simple()));
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::User,
        )
        .expect("init state");
        let (initial_digest, initial_epoch) = state.floor_snapshot();
        assert_eq!(state.current_epoch(), initial_epoch);

        {
            let _held = state.inner.lock().expect("lock inner");
            assert_eq!(
                state.floor_snapshot(),
                (initial_digest.clone(), initial_epoch)
            );
            assert_eq!(state.current_epoch(), initial_epoch);
            assert!(!state.has_interactive_decide_in_flight());
            let guard = state.enter_interactive_decide();
            assert!(state.has_interactive_decide_in_flight());
            drop(guard);
            assert!(!state.has_interactive_decide_in_flight());
        }

        state
            .recompile_floor(Some(vec![grdr_model::eval::essentials_pack()]))
            .expect("recompile floor");
        let (next_digest, next_epoch) = state.floor_snapshot();
        assert_eq!(next_epoch, initial_epoch.saturating_add(1));
        assert_ne!(next_digest, initial_digest);
        let inner = state.inner.lock().expect("lock inner");
        assert_eq!(next_digest, inner.floor.digest_hex);
        assert_eq!(next_epoch, inner.epoch);
        drop(inner);

        let _ = std::fs::remove_dir_all(&root);
    }
}
