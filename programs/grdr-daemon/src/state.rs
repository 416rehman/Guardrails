// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Privileged daemon state, signing keypair, segmented hash-chained spool, zstd SQLite
//! flight recorder (`recorder.db`), signed `audit.checkpoint`, and floor fallback evaluation.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use grdr_crypto::{KeyFileScope, load_or_create_keypair_with_scope};
use grdr_identity::device_keystore::{
    DeviceKeyReport, DeviceKeyStore, open_device_key_store_with_primary,
    open_platform_device_key_store,
};
use grdr_model::{InstallProfile, PolicyPack};
use grdr_os_clock::{Clock, SystemClock};
use grdr_store_local::LocalStore;
use grdr_store_local::checkpoint::load_and_verify_checkpoint_checked;
use grdr_store_local::recorder::FlightRecorderDb;
use grdr_store_local::spool::{SegmentedSpool, SpoolPolicy};
use grdr_wire::messages::{
    BundleLoadFrame, DecideRequestFrame, DecideVerdictFrame, EngineForwardFrame, EngineResultFrame,
    WireControlPoint,
};
use jiff::Timestamp;

use crate::brand::platform_hostname;
use crate::catalogue_guard::discover_installed_agents;
use crate::decision_outcome::resolve_outcome;
use crate::dir_guard::{
    default_principal, derive_device_id, ensure_dir_secure, key_scope_for_profile,
};
use crate::floor_compiler::CompiledFloorCache;
use crate::grant_ops::{consume_grant, eligible_grant_ids};
use crate::ladder_codec::{load_ladder_state, load_prior_floor_rules};
use crate::receipt_audit::{
    build_bundle_frame, kill_switch_block_reason, now_wall_checked, persist_snapshot,
    record_decision_audit,
};
use crate::sensor_ingest::SensorIngestLimiter;
pub use crate::types::{
    AuthenticatedClientInfo, CallerPrincipal, ChildSlot, DaemonData, DaemonLifecycle,
    DecisionOrigin, FleetEnrollment, UplinkState,
};

#[derive(Clone)]
pub struct DaemonState {
    pub inner: Arc<Mutex<DaemonData>>,
    pub engine: Arc<Mutex<ChildSlot>>,
    pub uplink_child: Arc<Mutex<ChildSlot>>,
    pub updater_child: Arc<Mutex<ChildSlot>>,
    pub ipc_drops: Arc<AtomicU64>,
    pub(crate) sensor_ingest_limiter: Arc<Mutex<SensorIngestLimiter>>,
}

impl DaemonState {
    pub fn initialize(
        data_dir: PathBuf,
        state_dir: PathBuf,
        profile: InstallProfile,
    ) -> Result<Self, String> {
        let ks = key_scope_for_profile(profile);
        Self::initialize_with_keystore(data_dir, state_dir, profile, ks, None)
    }

    pub fn initialize_with_keystore(
        data_dir: PathBuf,
        state_dir: PathBuf,
        profile: InstallProfile,
        key_scope: KeyFileScope,
        primary_store: Option<Box<dyn DeviceKeyStore>>,
    ) -> Result<Self, String> {
        ensure_dir_secure(&data_dir, false)?;
        ensure_dir_secure(&state_dir, true)?;
        let engine_state_dir = crate::engine_snapshot::engine_state_dir(&state_dir);
        ensure_dir_secure(&engine_state_dir, false)?;

        let signing_key =
            load_or_create_keypair_with_scope(&data_dir.join("daemon-signing.key"), key_scope)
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
        let local_store =
            LocalStore::open(data_dir.join("snapshot-store")).map_err(|e| e.to_string())?;
        let spool =
            SegmentedSpool::open(state_dir.join("spool"), SpoolPolicy::from_embedded_limits())
                .map_err(|e| format!("open spool: {e}"))?;
        let recorder =
            FlightRecorderDb::open(data_dir.join("recorder.db")).map_err(|e| e.to_string())?;
        let last_recorder_head_seq = recorder
            .head_seq()
            .map_err(|e| format!("query flight recorder head seq: {e}"))?;

        let derived_id = derive_device_id(&signing_key);
        let snap = local_store.load_snapshot().map_err(|err| {
            format!("GRDR-DAEM-0001: corrupt snapshot store refused fail-closed: {err}")
        })?;
        let last_checkin_server_s = snap.as_ref().and_then(|s| s.last_checkin_server_s);
        let persisted_pins = snap
            .as_ref()
            .map(|s| s.operator_pins.clone())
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
        let ckpt_opt = load_and_verify_checkpoint_checked(
            state_dir.join("audit.checkpoint"),
            &signing_key.public_key_b64(),
            &device_id,
            0,
        )
        .map_err(|e| format!("GRDR-DAEM-0001: verify audit checkpoint: {e}"))?;
        let epoch = local_store
            .advance_epoch()
            .map_err(|e| format!("GRDR-DAEM-0001: advance daemon epoch: {e}"))?;
        if let Some(ckpt) = ckpt_opt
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
            epoch,
            now_ts.as_second(),
            &state_dir,
            &signing_key,
        )
        .map_err(|e| e.to_string())?;

        // Startup integrity check: refuses a rolled-back or tampered snapshot before serving.
        crate::engine_snapshot::load_encrypted_engine_snapshot(
            &data_dir,
            &state_dir,
            &signing_key,
            &device_id,
        )?;
        let hostname = platform_hostname();
        let discovery = discover_installed_agents(&hostname, profile, now_ts);
        let operator_pinned_keys =
            crate::pinned_keys::restored_pins(&trusted_keys, &persisted_pins);
        let approvers = crate::approver_roster::load(profile, &device_id)?;
        let grant_signer = if approvers.is_empty() {
            crate::grant_signer::LocalGrantSigner::default()
        } else {
            crate::grant_signer::LocalGrantSigner::open()?
        };
        let mut data = DaemonData {
            device_id,
            hostname,
            install_profile: profile,
            uplink: UplinkState::LocalOnly,
            fleet: FleetEnrollment::Unenrolled,
            lifecycle: DaemonLifecycle::Healthy,
            degraded_reason: String::new(),
            sandbox_partial_reason: None,
            org_intel_degraded_reason: String::new(),
            discovery,
            packs,
            grants,
            approvers,
            grant_signer,
            local_grant_owners: Default::default(),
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
            last_refusal: None,
            data_dir,
            state_dir,
            local_store,
            spool,
            recorder,
            floor,
            epoch,
            receipts_total: u64::try_from(recent_receipts.len()).unwrap_or(0),
            recent_receipts,
            receipt_owners: Vec::new(),
            last_recorder_head_seq,
            persistence_errors: 0,
            sensors: Vec::new(),
            recorded_sensor_gaps: Vec::new(),
        };
        let grants = std::mem::take(&mut data.grants);
        data.grants = grants
            .into_iter()
            .filter(|grant| crate::grant_ops::valid_server_grant(&data, grant))
            .collect();
        Ok(Self {
            inner: Arc::new(Mutex::new(data)),
            engine: Arc::new(Mutex::new(ChildSlot::empty())),
            uplink_child: Arc::new(Mutex::new(ChildSlot::empty())),
            updater_child: Arc::new(Mutex::new(ChildSlot::empty())),
            ipc_drops: Arc::new(AtomicU64::new(0)),
            sensor_ingest_limiter: Arc::new(
                Mutex::new(SensorIngestLimiter::from_embedded_limits()),
            ),
        })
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

    pub fn push_bundle_to_engine_slot(&self, bundle: BundleLoadFrame) -> Result<(), String> {
        let mut slot = self
            .engine
            .lock()
            .map_err(|_| "engine slot lock poisoned".to_string())?;
        let (data_dir, state_dir, signing_key, device_id, epoch) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            if guard.epoch != bundle.epoch {
                return Ok(());
            }
            (
                guard.data_dir.clone(),
                guard.state_dir.clone(),
                guard.signing_key.clone(),
                guard.device_id.clone(),
                guard.epoch,
            )
        };
        match slot.child.as_mut() {
            Some(child) => {
                child.send_bundle(bundle).map_err(|e| e.to_string())?;
                crate::engine_snapshot::export_and_persist_child_snapshot(
                    child,
                    &data_dir,
                    &state_dir,
                    &signing_key,
                    &device_id,
                    epoch,
                )
            }
            None => Ok(()),
        }
    }

    pub fn decide_request(
        &self,
        req: &DecideRequestFrame,
        caller: Option<&CallerPrincipal>,
    ) -> Result<DecideVerdictFrame, String> {
        self.decide_request_with_origin(req, caller, DecisionOrigin::Interactive)
    }

    pub(crate) fn decide_sensor_request(
        &self,
        req: &DecideRequestFrame,
    ) -> Result<DecideVerdictFrame, String> {
        self.decide_request_with_origin(req, None, DecisionOrigin::BuiltInSensor)
    }

    pub(crate) fn decide_request_with_origin(
        &self,
        req: &DecideRequestFrame,
        caller: Option<&CallerPrincipal>,
        origin: DecisionOrigin,
    ) -> Result<DecideVerdictFrame, String> {
        if origin == DecisionOrigin::Interactive
            && req.control_point == WireControlPoint::Sensor as i32
        {
            return Err(
                "GRDR-DAEM-0004: sensor decisions require the dedicated sensor path".into(),
            );
        }
        let now = now_wall_checked()?;
        let attempt_id = if req.request_id.is_empty() {
            uuid::Uuid::now_v7().to_string()
        } else {
            req.request_id.clone()
        };
        let (epoch, device_id, pre_kill_reason, eligible_grants) = {
            let guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let ks = kill_switch_block_reason(
                &guard.kill_switch,
                &req.session_id,
                &guard.device_id,
                now,
            );
            (
                guard.epoch,
                guard.device_id.clone(),
                ks,
                eligible_grant_ids(&guard, req, origin, caller),
            )
        };

        let engine_outcome = if pre_kill_reason.is_some() {
            Err("kill-switch".to_string())
        } else {
            let internal_req_id = format!("fwd-{}", uuid::Uuid::now_v7().simple());
            let fwd = EngineForwardFrame {
                request_id: internal_req_id.clone(),
                attempt_id: attempt_id.clone(),
                agent: req.agent.clone(),
                control_point: req.control_point,
                action_class: req.action_class,
                session_id: req.session_id.clone(),
                target: req.target.clone(),
                summary: req.summary.clone(),
                command_line: req.command_line.clone(),
                received_mono_ms: req.emitted_mono_ms,
                epoch,
                tool_name: req.tool_name.clone(),
                device_id,
                eligible_grant_ids: eligible_grants,
            };
            forward_to_engine_slot(&self.engine, fwd)
        };

        let mut updated_bundle = None;
        let frame = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            if guard.epoch != epoch
                || engine_outcome
                    .as_ref()
                    .is_ok_and(|result| result.epoch != epoch)
            {
                return Err("GRDR-DAEM-0002: policy changed during evaluation".to_owned());
            }
            let decision_time = now_wall_checked()?;
            let live_ks = kill_switch_block_reason(
                &guard.kill_switch,
                &req.session_id,
                &guard.device_id,
                decision_time,
            )
            .or(pre_kill_reason);
            let out = resolve_outcome(
                &mut guard,
                req,
                live_ks,
                engine_outcome,
                decision_time,
                origin,
                caller,
            );
            let mut consumed = false;
            for gid in &out.consumed_grant_ids {
                let g = &mut *guard;
                if consume_grant(&mut g.grants, &mut g.revoked_grant_ids, gid) {
                    if g.revoked_grant_ids.contains(gid) {
                        g.local_grant_owners.remove(gid);
                    }
                    consumed = true;
                }
            }
            if consumed {
                persist_snapshot(&mut guard)?;
                updated_bundle = Some(build_bundle_frame(&guard)?);
            }
            let principal = caller.cloned().unwrap_or_else(default_principal);
            record_decision_audit(&mut guard, &attempt_id, req, out, decision_time, principal)?
        };
        if let Some(bundle) = updated_bundle {
            self.push_bundle_to_engine_slot(bundle)?;
        }
        Ok(frame)
    }

    pub fn prepare_engine_bundle_from_data(
        &self,
        guard: &mut DaemonData,
    ) -> Result<BundleLoadFrame, String> {
        let now_ts = now_wall_checked()?;
        guard.epoch = guard
            .local_store
            .advance_epoch()
            .map_err(|e| format!("advance daemon epoch: {e}"))?;
        let next_floor = CompiledFloorCache::compile_and_write(
            &guard.packs,
            &guard.prior_floor_rules,
            &guard.forced_deny_rule_ids,
            guard.epoch,
            now_ts.as_second(),
            &guard.state_dir,
            &guard.signing_key,
        )
        .map_err(|e| e.to_string())?;
        guard.prior_floor_rules = next_floor.doc.rules.clone();
        guard.floor = next_floor;
        let bundle = build_bundle_frame(guard)?;
        persist_snapshot(guard)?;
        Ok(bundle)
    }

    pub fn recompile_floor(&self, packs: Option<Vec<PolicyPack>>) -> Result<(), String> {
        let bundle = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            if let Some(next_packs) = packs {
                guard.packs = next_packs;
            }
            self.prepare_engine_bundle_from_data(&mut guard)?
        };
        self.push_bundle_to_engine_slot(bundle)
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
        let now = now_wall_checked()?;
        let bundle = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            crate::rule_ops::apply_rule_mode_mutation(&mut guard, rule_id, next_mode, now, caller)?;
            self.prepare_engine_bundle_from_data(&mut guard)?
        };
        self.push_bundle_to_engine_slot(bundle)
    }
}

fn forward_to_engine_slot(
    slot_mutex: &Arc<Mutex<ChildSlot>>,
    fwd: EngineForwardFrame,
) -> Result<EngineResultFrame, String> {
    let mut slot = slot_mutex
        .lock()
        .map_err(|_| "engine slot lock poisoned".to_string())?;
    let res = match slot.child.as_mut() {
        Some(child) => child.forward_to_engine(fwd).map_err(|e| e.to_string()),
        None => Err("overload".to_string()),
    };
    if res.is_err() && slot.child.as_ref().is_some_and(|c| !c.is_healthy()) {
        slot.child = None;
    }
    res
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
            Self::initialize_with_keystore(data_dir, state_dir, profile, KeyFileScope::User, None)
        }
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
                .expect("Protected initialize must refuse User-owned signing key");
            assert!(err.contains("load daemon keypair"), "unexpected err: {err}");
        }
        #[cfg(not(windows))]
        {
            let state =
                DaemonState::initialize(data_dir, state_dir, InstallProfile::Protected).unwrap();
            assert!(state.device_key_report().is_some());
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
