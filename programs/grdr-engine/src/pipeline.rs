// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Core `StatelessEngine` coordinator integrating `policy::Engine`,
//! `SigmaDetectionEngine`, `IntelIndex`, `compile_down_*`, and snapshots.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use grdr_agents::detect_hostname;
use grdr_core::analyze::{classify_target, normalize_attempt_target};
use grdr_core::policy::{
    ActorKind, CryptoEntropy, Engine, EngineInput, EngineOutput, EngineSnapshot,
    RequestBuildOptions, VerifiedBundle, essentials_pack,
};
use grdr_core::session::SessionRuleState;
use grdr_crypto::fill_random;
use grdr_model::{
    ApprovalGrade, CommandParseStatus, IdentityMode, InstallProfile, KillScope, KillSwitchState,
    Mode, TrustedKeyInfo, Verdict,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{BundleLoadFrame, EngineForwardFrame, EngineResultFrame};
use jiff::Timestamp;

use crate::codec::{
    build_attempt, build_compiled_down_payload, build_verified_bundle, decode_and_verify_grants,
    decode_and_verify_packs, decode_hex_32, encode_core_records, encode_state_and_config_records,
    grants_require_scrub, map_verdict_to_wire, resolve_bundle_detect_mode, scrub_grants_bundle,
    session_labels_from_snapshot,
};
use crate::detections::DetectorBridge;
use crate::types::{
    CompiledDownPayload, EngineError, RESERVED_INTERNAL_REQUEST_PREFIX, SnapshotRestoreEnvelope,
    TrustKeysSyncEnvelope,
};

const MAX_SNAPSHOT_AUTHORED_BYTES: usize = 262_144;
const MAX_CONSUMED_GRANT_TOMBSTONES: usize = 4_096;

pub(crate) struct StatelessEngine {
    default_device_id: String,
    hostname: String,
    install_profile: InstallProfile,
    snapshot_key: [u8; 32],
    max_sessions: usize,
    bundle: VerifiedBundle,
    policy: Engine,
    latest_snapshot: EngineSnapshot,
    pub(crate) detector: DetectorBridge,
    trusted_keys: Vec<TrustedKeyInfo>,
    enforce_signatures: bool,
    eval_counts: BTreeMap<String, u64>,
    consumed_grant_ids: BTreeSet<String>,
    pending_compiled_down: Option<CompiledDownPayload>,
    last_snapshot_seq: u64,
    pub(crate) epoch: u64,
    pub(crate) last_daemon_hb_mono_ms: u64,
}

impl StatelessEngine {
    pub(crate) fn new(
        default_device_id: String,
        max_sessions: usize,
        now_mono_ms: u64,
        now_wall: Timestamp,
        install_profile: InstallProfile,
        default_detect_mode: Mode,
        infer_bin: Option<PathBuf>,
    ) -> Result<Self, EngineError> {
        let mut snapshot_key = [0u8; 32];
        fill_random(&mut snapshot_key)
            .map_err(|err| EngineError::SelfTestFailed(format!("random snapshot key: {err}")))?;
        if snapshot_key == [0u8; 32] {
            snapshot_key[0] = 1;
        }
        let hostname = detect_hostname();
        let initial_packs = vec![essentials_pack()];
        let bundle = build_verified_bundle(
            "initial-essentials".to_owned(),
            "epoch-1".to_owned(),
            initial_packs,
            install_profile,
            ApprovalGrade::G0,
        )?;
        let policy = Engine::load(bundle.clone(), snapshot_key, now_wall)
            .map_err(|err| EngineError::InvalidBundle(format!("initial policy load: {err}")))?;
        let latest_snapshot = policy.snapshot();
        let detector = DetectorBridge::load(
            &default_device_id,
            &hostname,
            install_profile,
            default_detect_mode,
            infer_bin,
        )?;

        let mut engine = Self {
            default_device_id,
            hostname,
            install_profile,
            snapshot_key,
            max_sessions: max_sessions.max(1),
            bundle,
            policy,
            latest_snapshot,
            detector,
            trusted_keys: Vec::new(),
            enforce_signatures: false,
            eval_counts: BTreeMap::new(),
            consumed_grant_ids: BTreeSet::new(),
            pending_compiled_down: None,
            last_snapshot_seq: 0,
            epoch: 1,
            last_daemon_hb_mono_ms: now_mono_ms,
        };
        engine.refresh_compiled_down(now_wall)?;
        Ok(engine)
    }

    pub(crate) fn sync_trust_keys(&mut self, env: TrustKeysSyncEnvelope) -> String {
        self.trusted_keys = env.trusted_keys;
        self.enforce_signatures = env.enforce_signatures || !self.trusted_keys.is_empty();
        format!(
            "Synchronized {} trusted verification key(s).",
            self.trusted_keys.len()
        )
    }

    pub(crate) fn sync_snapshot(
        &mut self,
        env: SnapshotRestoreEnvelope,
        now_wall: Timestamp,
    ) -> Result<&'static str, EngineError> {
        if !env.trusted_keys.is_empty() || env.enforce_pack_signatures {
            self.trusted_keys = env.trusted_keys;
            self.enforce_signatures = env.enforce_pack_signatures || !self.trusted_keys.is_empty();
        }
        let key = decode_hex_32(&env.snapshot_key_hex)?;
        self.snapshot_key = key;

        let limits = embedded_limits().map_err(|err| EngineError::IpcFrame(err.to_string()))?;
        let max_blob_bytes = limits.max_pack_bundle_bytes.min(limits.max_frame_bytes);
        let recorded_grade = env.snapshot.as_ref().map(|snap| snap.device_max_grade);
        let use_initial_bundle = env.pack_blobs.is_empty()
            && env
                .snapshot
                .as_ref()
                .is_none_or(|snap| snap.policy.bundle_hash == self.bundle.bundle_hash());
        let restore_bundle = if use_initial_bundle {
            self.bundle.clone()
        } else {
            let packs = decode_and_verify_packs(
                &env.pack_blobs,
                max_blob_bytes,
                &self.trusted_keys,
                self.enforce_signatures,
            )?;
            build_verified_bundle(
                "daemon-bundle".to_owned(),
                format!("epoch-{}", self.epoch),
                packs,
                self.install_profile,
                recorded_grade.unwrap_or(ApprovalGrade::G0),
            )?
        };
        if let Some(persisted) = env.snapshot {
            let restored =
                Engine::restore(restore_bundle.clone(), persisted.policy, &key, now_wall).map_err(
                    |err| {
                        EngineError::InvalidBundle(format!("engine snapshot restore failed: {err}"))
                    },
                )?;
            self.detector.restore_state(&persisted.detect)?;
            self.bundle = restore_bundle;
            self.policy = restored;
            self.latest_snapshot = self.policy.snapshot();
            self.last_snapshot_seq = self.policy.session_state_seq();
            self.consumed_grant_ids = self
                .latest_snapshot
                .spent_once_grants
                .keys()
                .cloned()
                .collect();
            self.refresh_compiled_down(now_wall)?;
            Ok("Restored verified engine snapshot.")
        } else {
            self.bundle = restore_bundle.clone();
            self.policy = Engine::load(restore_bundle, key, now_wall).map_err(|err| {
                EngineError::InvalidBundle(format!("engine rebind key failed: {err}"))
            })?;
            self.latest_snapshot = self.policy.snapshot();
            self.last_snapshot_seq = 0;
            self.consumed_grant_ids.clear();
            self.refresh_compiled_down(now_wall)?;
            Ok("Bound daemon snapshot integrity key.")
        }
    }

    pub(crate) fn apply_bundle(
        &mut self,
        bundle: &BundleLoadFrame,
        now_wall: Timestamp,
    ) -> Result<(), EngineError> {
        if bundle.epoch < self.epoch {
            return Err(EngineError::InvalidBundle(format!(
                "bundle epoch {} regressed below current epoch {}",
                bundle.epoch, self.epoch
            )));
        }

        let limits = embedded_limits().map_err(|err| EngineError::IpcFrame(err.to_string()))?;
        let max_blob_bytes = limits.max_pack_bundle_bytes.min(limits.max_frame_bytes);
        let next_packs = decode_and_verify_packs(
            &bundle.pack_blobs,
            max_blob_bytes,
            &self.trusted_keys,
            self.enforce_signatures,
        )?;
        let loaded_grants = decode_and_verify_grants(
            &bundle.grant_blobs,
            max_blob_bytes,
            &self.trusted_keys,
            self.enforce_signatures,
        )?;

        let new_bundle = build_verified_bundle(
            "daemon-bundle".to_owned(),
            format!("epoch-{}", bundle.epoch),
            next_packs,
            self.install_profile,
            grdr_model::proto_conv::proto_to_approval_grade(bundle.device_max_grade)
                .unwrap_or(ApprovalGrade::G0),
        )?;
        let mut entropy = CryptoEntropy;

        if grants_require_scrub(&self.policy.snapshot().grants, &loaded_grants) {
            let scrub = scrub_grants_bundle(self.install_profile)?;
            self.policy
                .step(
                    EngineInput::ReloadBundle { bundle: scrub },
                    &mut entropy,
                    now_wall,
                )
                .map_err(|err| EngineError::InvalidBundle(format!("grant scrub failed: {err}")))?;
        }

        self.policy
            .step(
                EngineInput::ReloadBundle {
                    bundle: new_bundle.clone(),
                },
                &mut entropy,
                now_wall,
            )
            .map_err(|err| EngineError::InvalidBundle(format!("policy reload failed: {err}")))?;
        self.bundle = new_bundle;

        let kill_switch = if bundle.kill_switch_active {
            KillSwitchState::Frozen {
                scope: KillScope::Device,
                target_id: "*".to_owned(),
                reason: bundle.kill_switch_reason.clone(),
                issued_at: now_wall,
                expires_at: Timestamp::MAX,
            }
        } else {
            KillSwitchState::Inactive
        };
        self.policy
            .step(
                EngineInput::UpdateKillSwitch { kill_switch },
                &mut entropy,
                now_wall,
            )
            .map_err(|err| {
                EngineError::InvalidBundle(format!("kill switch update failed: {err}"))
            })?;

        let post_reload_snap = self.policy.snapshot();
        let active_grant_ids: BTreeSet<String> = post_reload_snap
            .grants
            .iter()
            .map(|g| g.grant_id.clone())
            .collect();
        for grant in loaded_grants {
            let gid = grant.grant_id.clone();
            if active_grant_ids.contains(&gid)
                || post_reload_snap.spent_once_grants.contains_key(&gid)
                || self.consumed_grant_ids.contains(&gid)
            {
                continue;
            }
            if !grant.is_active(now_wall) {
                continue;
            }
            self.policy
                .step(EngineInput::IssueGrant { grant }, &mut entropy, now_wall)
                .map_err(|err| EngineError::InvalidBundle(format!("issue grant `{gid}`: {err}")))?;
        }

        let detect_mode =
            resolve_bundle_detect_mode(self.detector.default_mode(), self.bundle.packs());
        self.detector.reload_mode(detect_mode)?;

        self.epoch = bundle.epoch;
        self.latest_snapshot = self.policy.snapshot();
        self.last_snapshot_seq = self.latest_snapshot.session_state_seq.wrapping_sub(1);
        self.refresh_compiled_down(now_wall)?;
        Ok(())
    }

    pub(crate) fn export_persisted_snapshot_json(&mut self) -> Result<Vec<u8>, EngineError> {
        let snap = self.policy.snapshot();
        let bytes = crate::codec::encode_persisted_snapshot_bytes(
            &snap,
            self.detector.snapshot_state(),
            self.bundle.device_max_grade(),
            MAX_SNAPSHOT_AUTHORED_BYTES,
        )?;
        self.last_snapshot_seq = snap.session_state_seq;
        self.latest_snapshot = snap;
        Ok(bytes)
    }

    pub(crate) fn evaluate_forward(
        &mut self,
        fwd: &EngineForwardFrame,
        now_wall: Timestamp,
    ) -> Result<EngineResultFrame, EngineError> {
        if fwd.request_id.starts_with(RESERVED_INTERNAL_REQUEST_PREFIX)
            || fwd.attempt_id.starts_with(RESERVED_INTERNAL_REQUEST_PREFIX)
        {
            return Err(EngineError::ProtocolError(
                "reserved internal prefix disallowed on evaluate channel".to_owned(),
            ));
        }

        let attempt = build_attempt(fwd, &self.default_device_id, &self.hostname, now_wall)?;
        let prev_session = session_view_from_snapshot(&self.latest_snapshot, &attempt.session_id);
        let (_, command_status) = normalize_attempt_target(attempt.action_class, &attempt.target);
        let target_analysis = classify_target(attempt.action_class, &attempt.target);
        let mut entropy = CryptoEntropy;
        let _ = self
            .policy
            .step(EngineInput::Tick { now: now_wall }, &mut entropy, now_wall);

        let opts = RequestBuildOptions {
            identity_mode: IdentityMode::Named,
            host_profile: self.install_profile,
            actor_kind: if attempt.agent_name.trim().is_empty() {
                ActorKind::Human
            } else {
                ActorKind::Agent
            },
            agent_tier: if self.detector.is_known_agent(&attempt.agent_name) {
                "A".to_owned()
            } else {
                "B".to_owned()
            },
            os_name: std::env::consts::OS.to_owned(),
            attribution_grade: ApprovalGrade::G2,
            min_attribution_grade: ApprovalGrade::G1,
            eligible_grant_ids: Some(fwd.eligible_grant_ids.iter().cloned().collect()),
            ..RequestBuildOptions::default()
        };

        let output = self
            .policy
            .step(
                EngineInput::Evaluate {
                    attempt: attempt.clone(),
                    options: Box::new(opts),
                    host_deadline_ms: None,
                },
                &mut entropy,
                now_wall,
            )
            .map_err(|err| EngineError::ProtocolError(format!("policy step failed: {err}")))?;

        let (mut unsigned_receipt, obligations, consumed_grant_ids) = match output {
            EngineOutput::Evaluated {
                receipt,
                obligations,
                consumed_grant_ids,
                ..
            } => (*receipt, obligations, consumed_grant_ids),
            other => {
                return Err(EngineError::ProtocolError(format!(
                    "unexpected engine output variant: {other:?}"
                )));
            }
        };

        if unsigned_receipt.verdict == Verdict::Allow {
            if command_status == CommandParseStatus::Malformed {
                unsigned_receipt.verdict = Verdict::Deny;
                unsigned_receipt.rule_id = Some("session.malformed-command".to_owned());
                unsigned_receipt.mode_applied = Some(Mode::Block);
                unsigned_receipt.reason =
                    "Malformed command syntax blocked by command normalizer.".to_owned();
                unsigned_receipt.next_step =
                    "Fix quoting or inspect the command before retrying.".to_owned();
            } else if command_status == CommandParseStatus::Unresolved {
                unsigned_receipt.verdict = Verdict::StepUp;
                unsigned_receipt.rule_id = Some("session.opaque-command".to_owned());
                unsigned_receipt.mode_applied = Some(Mode::Ask);
                unsigned_receipt.reason = "Opaque shell construct requires approval.".to_owned();
                unsigned_receipt.next_step =
                    "Review the expanded command and approve before retrying.".to_owned();
            } else if let Some(escalation) =
                prev_session.pre_evaluate_escalation(&attempt, &target_analysis)
            {
                unsigned_receipt.verdict = escalation.verdict;
                unsigned_receipt.rule_id = Some(escalation.rule_id.to_owned());
                unsigned_receipt.mode_applied = Some(Mode::Ask);
                unsigned_receipt.reason = escalation.reason.to_owned();
                unsigned_receipt.next_step = escalation.next_step.to_owned();
            }
        }

        let det = self
            .detector
            .inspect_attempt(&attempt, fwd, unsigned_receipt.verdict, now_wall);
        if let Some(escalated) = det.escalated_verdict {
            unsigned_receipt.verdict = escalated;
            if let Some(rid) = det.override_rule_id {
                unsigned_receipt.rule_id = Some(rid);
            }
            if let Some(reason) = det.override_reason {
                unsigned_receipt.reason = reason;
            }
        }

        let snap = self.policy.snapshot();
        for spent_gid in snap.spent_once_grants.keys() {
            if self.consumed_grant_ids.len() < MAX_CONSUMED_GRANT_TOMBSTONES {
                self.consumed_grant_ids.insert(spent_gid.clone());
            }
        }
        self.latest_snapshot = snap.clone();
        let labels = session_labels_from_snapshot(&snap, &attempt.session_id);
        let session_step = self.bump_session_step(&attempt.session_id);

        let mut authored_records = encode_core_records(&attempt, &unsigned_receipt, &det.findings)?;
        encode_state_and_config_records(
            &mut self.pending_compiled_down,
            &snap,
            self.detector.snapshot_state(),
            self.bundle.device_max_grade(),
            &mut self.last_snapshot_seq,
            MAX_SNAPSHOT_AUTHORED_BYTES,
            &mut authored_records,
        )?;

        let mut obligation_texts: Vec<String> = if unsigned_receipt.next_step.is_empty() {
            Vec::new()
        } else {
            vec![unsigned_receipt.next_step]
        };
        for ob in obligations {
            if !ob.detail.is_empty() && !obligation_texts.contains(&ob.detail) {
                obligation_texts.push(ob.detail);
            }
        }

        Ok(EngineResultFrame {
            request_id: fwd.request_id.clone(),
            attempt_id: unsigned_receipt.attempt_id,
            verdict: map_verdict_to_wire(unsigned_receipt.verdict) as i32,
            rule_id: unsigned_receipt.rule_id.unwrap_or_default(),
            reason: unsigned_receipt.reason,
            labels,
            obligations: obligation_texts,
            authored_records,
            session_step,
            consumed_grant_ids: if unsigned_receipt.verdict == Verdict::Allow {
                consumed_grant_ids
            } else {
                Vec::new()
            },
            epoch: self.epoch,
        })
    }

    fn refresh_compiled_down(&mut self, now_wall: Timestamp) -> Result<(), EngineError> {
        self.pending_compiled_down = Some(build_compiled_down_payload(
            &self.bundle,
            self.policy.kill_switch(),
            &self.default_device_id,
            now_wall,
        )?);
        Ok(())
    }

    fn bump_session_step(&mut self, session_id: &str) -> u64 {
        let key = if session_id.trim().is_empty() {
            "default".to_owned()
        } else {
            session_id.to_owned()
        };
        if !self.eval_counts.contains_key(&key)
            && self.eval_counts.len() >= self.max_sessions
            && let Some(first_key) = self.eval_counts.keys().next().cloned()
        {
            self.eval_counts.remove(&first_key);
        }
        let next = self
            .eval_counts
            .get(&key)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.eval_counts.insert(key, next);
        next
    }
}

fn session_view_from_snapshot(snap: &EngineSnapshot, session_id: &str) -> SessionRuleState {
    let key = if session_id.trim().is_empty() {
        "default"
    } else {
        session_id
    };
    let mut view = SessionRuleState::new(key);
    if let Some(entry) = snap.sessions.iter().find(|s| s.session_id == key) {
        view.labels = entry.labels.clone();
        view.denial_count = entry.denial_count;
        view.step_up_count = entry.step_up_count;
        view.event_seq = entry.event_seq;
    }
    view
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::build_verified_bundle;
    use grdr_crypto::SigningKeypair;
    use grdr_model::{
        ActionClass, ApprovalGrade, InstallProfile, PolicyPack, PolicyRule, RuleMatch,
        SigningKeypairExt as _,
    };

    #[test]
    fn pack_update_exports_refreshed_snapshot_for_clean_engine_respawn() {
        let now = Timestamp::from_second(1_760_000_000).expect("ts");
        let kp = SigningKeypair::generate().expect("keygen");
        let trusted = vec![kp.public_info()];

        let mut engine = StatelessEngine::new(
            "dev-snap-1".to_owned(),
            32,
            100,
            now,
            InstallProfile::Protected,
            grdr_model::Mode::Block,
            None,
        )
        .expect("init engine");
        engine.sync_trust_keys(crate::types::TrustKeysSyncEnvelope {
            trusted_keys: trusted.clone(),
            enforce_signatures: true,
        });
        let bind_key_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let bind_res = engine.sync_snapshot(
            crate::types::SnapshotRestoreEnvelope {
                snapshot_key_hex: bind_key_hex.to_owned(),
                pack_blobs: Vec::new(),
                trusted_keys: trusted.clone(),
                enforce_pack_signatures: true,
                snapshot: None,
            },
            now,
        );
        assert!(bind_res.is_ok(), "bind key: {bind_res:?}");

        let mut pack_v1 = PolicyPack {
            id: "pack.dynamic".to_owned(),
            name: "Dynamic Pack".to_owned(),
            description: "v1".to_owned(),
            version: "1.0.0".to_owned(),
            channel: "test".to_owned(),
            rules: Vec::new(),
            key_id: None,
            signature: None,
        };
        kp.sign_pack(&mut pack_v1).expect("sign v1");
        let p1_blob = serde_json::to_vec(&pack_v1).expect("encode v1");

        let b1 = BundleLoadFrame {
            epoch: 2,
            pack_blobs: vec![p1_blob.clone()],
            grant_blobs: Vec::new(),
            kill_switch_active: false,
            kill_switch_reason: String::new(),
            device_max_grade: 0,
        };
        engine.apply_bundle(&b1, now).expect("apply v1");
        let snap1_bytes = engine.export_persisted_snapshot_json().expect("export v1");
        let snap1: crate::types::PersistedEngineSnapshot =
            serde_json::from_slice(&snap1_bytes).expect("decode v1");

        // Now apply a new pack_v2 update WITHOUT evaluating any DecideRequest in between.
        let mut pack_v2 = PolicyPack {
            id: "pack.dynamic".to_owned(),
            name: "Dynamic Pack".to_owned(),
            description: "v2".to_owned(),
            version: "2.0.0".to_owned(),
            channel: "test".to_owned(),
            rules: vec![PolicyRule {
                id: "dyn.block-curl".to_owned(),
                title: "Block curl".to_owned(),
                description: "test".to_owned(),
                mode: grdr_model::Mode::Block,
                min_grade: ApprovalGrade::G3,
                enabled: true,
                locked: false,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::Exec],
                    target_prefixes: Vec::new(),
                    target_contains: vec!["curl".to_owned()],
                    agents: Vec::new(),
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: "blocked".to_owned(),
                cedar: None,
            }],
            key_id: None,
            signature: None,
        };
        kp.sign_pack(&mut pack_v2).expect("sign v2");
        let p2_blob = serde_json::to_vec(&pack_v2).expect("encode v2");

        let b2 = BundleLoadFrame {
            epoch: 3,
            pack_blobs: vec![p2_blob.clone()],
            grant_blobs: Vec::new(),
            kill_switch_active: false,
            kill_switch_reason: String::new(),
            device_max_grade: 0,
        };
        engine.apply_bundle(&b2, now).expect("apply v2");
        let snap2_bytes = engine.export_persisted_snapshot_json().expect("export v2");
        let snap2: crate::types::PersistedEngineSnapshot =
            serde_json::from_slice(&snap2_bytes).expect("decode v2");
        assert_ne!(snap1.policy.bundle_hash, snap2.policy.bundle_hash);

        // Respawn a fresh StatelessEngine with pack_v2 + snap2 -> must restore cleanly!
        let _ = build_verified_bundle;
        let mut respawned = StatelessEngine::new(
            "dev-snap-1".to_owned(),
            32,
            200,
            now,
            InstallProfile::Protected,
            grdr_model::Mode::Block,
            None,
        )
        .expect("init respawned");
        let key_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        respawned
            .sync_snapshot(
                crate::types::SnapshotRestoreEnvelope {
                    snapshot_key_hex: key_hex.to_owned(),
                    pack_blobs: vec![p1_blob],
                    trusted_keys: trusted.clone(),
                    enforce_pack_signatures: true,
                    snapshot: Some(snap1),
                },
                now,
            )
            .expect("restore snap1 on matching p1");
        respawned
            .sync_snapshot(
                crate::types::SnapshotRestoreEnvelope {
                    snapshot_key_hex: key_hex.to_owned(),
                    pack_blobs: vec![p2_blob],
                    trusted_keys: trusted,
                    enforce_pack_signatures: true,
                    snapshot: Some(snap2),
                },
                now,
            )
            .expect("restore snap2 on matching p2 without SnapshotCorrupt");
    }
}
