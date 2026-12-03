// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::error::Error;

use grdr_compat::{CompatEntry, CompatMatrix, ProtocolCapability, SemVer, VersionRange};
use grdr_crypto::{SigningKeypair, constant_time_eq, domain_sha256_digest};
use grdr_model::api::TrustedKeyInfo;
use grdr_os_clock::ManualClock;
use grdr_update::{
    CohortTelemetrySnapshot, DualSignedPayload, FipsMode, FipsSelfTestState, HaltReason,
    HandshakeContractOffer, HandshakePolicy, HandshakeResolution, HostOsProfile, LatencyDdSketch,
    ML_DSA_65_PUBKEY_BYTES, ML_DSA_65_SIG_BYTES, PqPolicyActivation, PqPublicKeyRecord,
    PqSignatureEntry, PqVerifierBackend, RollbackTargetKind, RolloutCoordinator, RolloutGatePolicy,
    RootKeyRole, RootMetadata, SignatureAlgorithm, TargetsMetadata, TufRole, TufRootKind,
    UpdateError, canonical_sha256, default_canary_rings, ml_dsa_65_signing_message,
    sign_dsse_envelope, sign_metadata,
};
use grdr_updater::cohort_fips::{
    commit_agent_config_generation, enforce_fips_startup, evaluate_cohort_and_maybe_revert,
    negotiate_offer_with_matrix, verify_dual_root_payload, verify_dual_root_payload_with_backend,
};
use grdr_updater::compat_config::{
    COMPAT_MATRIX_DSSE_PAYLOAD_TYPE, SignedCompatMatrixPayload, load_support_toml_compat_matrix,
    verify_signed_compat_dsse,
};
use grdr_updater::error::UpdaterError;
use grdr_updater::slots::UpdateAuthority;
use grdr_updater::worker::{UpdaterWorkerConfig, UpdaterWorkerState};
use grdr_wire::messages::UpdaterCommandFrame;
use jiff::Timestamp;

struct TestMockPqBackend;

impl PqVerifierBackend for TestMockPqBackend {
    fn verify_ml_dsa_65(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), UpdateError> {
        let expected = domain_sha256_digest("test.pq.mldsa65", &[public_key, message].concat());
        let prefix = signature
            .get(..32)
            .ok_or_else(|| UpdateError::InvalidSignature("missing prefix".into()))?;
        if !constant_time_eq(prefix, &expected) {
            return Err(UpdateError::InvalidSignature("mock PQ mismatch".into()));
        }
        Ok(())
    }
}

fn mk_test_pq_sig(keyid: &str, pk: &[u8], msg: &[u8]) -> PqSignatureEntry {
    let expected = domain_sha256_digest("test.pq.mldsa65", &[pk, msg].concat());
    let mut sig = vec![0x51u8; ML_DSA_65_SIG_BYTES];
    for (d, s) in sig.iter_mut().zip(expected.iter()) {
        *d = *s;
    }
    PqSignatureEntry {
        keyid: keyid.to_owned(),
        algorithm: SignatureAlgorithm::MlDsa65,
        sig_b64: encode_b64(&sig),
        pubkey_sha256: canonical_sha256(pk),
    }
}

fn ts(sec: i64) -> Timestamp {
    Timestamp::from_second(sec).unwrap_or(Timestamp::UNIX_EPOCH)
}

#[test]
fn agent_start_failure_triggers_halt_and_native_agent_config_journal_revert() {
    let res = run_agent_start_revert_test();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn updater_enforces_fips_self_test_pq_dual_root_and_worker_handshake() {
    let res = run_fips_pq_handshake_test();
    assert!(res.is_ok(), "{res:?}");
}

fn check(cond: bool, msg: &str) -> Result<(), Box<dyn Error>> {
    if !cond {
        return Err(msg.into());
    }
    Ok(())
}

fn run_agent_start_revert_test() -> Result<(), Box<dyn Error>> {
    let base = std::env::temp_dir().join(format!("grdr-updater-w53-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&base);
    let signer = SigningKeypair::generate()?;
    let now = ts(1_750_000_000);

    let g1 = commit_agent_config_generation(&base, &signer, 1, b"agent-cfg-v1")?;
    check(g1.active_generation == 1, "gen 1 active")?;
    let g2 = commit_agent_config_generation(&base, &signer, 2, b"agent-cfg-v2")?;
    check(
        g2.active_generation == 2 && g2.previous_generation == Some(1),
        "gen 2 active",
    )?;

    let mut coord = RolloutCoordinator::new(
        "rel-cfg-2",
        2,
        1,
        default_canary_rings(),
        RolloutGatePolicy::default(),
    )?;
    coord.start_ring(0, now)?;

    let snap = CohortTelemetrySnapshot {
        baseline_crash_free_bps: 9_995,
        cohort_crash_free_bps: 9_995,
        checkin_loss_bps: 0,
        baseline_cpu_milli: 100,
        cohort_cpu_milli: 100,
        baseline_mem_mib: 100,
        cohort_mem_mib: 100,
        baseline_deny_bps: 0,
        cohort_deny_bps: 0,
        baseline_events_per_min: 500,
        cohort_events_per_min: 500,
        agent_start_failures: 1,
        hook_latency: LatencyDdSketch::new(),
    };

    let verdict = evaluate_cohort_and_maybe_revert(
        &base,
        &signer,
        &mut coord,
        &snap,
        RollbackTargetKind::AgentConfigJournal,
        now,
    )?;
    check(
        !verdict.admitted && verdict.halt_reason == Some(HaltReason::AgentStartFailure),
        "expected agent start halt",
    )?;

    // Re-applying the exact crashed/reverted payload at generation 2 or 3 must be refused.
    check(
        matches!(
            commit_agent_config_generation(&base, &signer, 2, b"agent-cfg-v2"),
            Err(UpdaterError::StaleOrRollback { .. })
        ),
        "crashed generation 2 must not re-apply",
    )?;
    check(
        matches!(
            commit_agent_config_generation(&base, &signer, 3, b"agent-cfg-v2"),
            Err(UpdaterError::StaleOrRollback { .. })
        ),
        "crashed payload must not re-apply even at bumped generation",
    )?;

    let g_next = commit_agent_config_generation(&base, &signer, 2, b"agent-cfg-v2-fixed")?;
    check(
        g_next.previous_generation == Some(1)
            && g_next.revert_count == 1
            && g_next.failed_configs.len() == 1,
        "journal revert history mismatch",
    )?;
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

fn run_fips_pq_handshake_test() -> Result<(), Box<dyn Error>> {
    let now = ts(1_750_000_000);
    let win_opt = enforce_fips_startup(HostOsProfile::Windows, FipsMode::Disabled, now)?;
    check(
        matches!(win_opt.state, FipsSelfTestState::NotSupportedNoClaim { .. }),
        "non-FIPS build must report NotSupportedNoClaim honestly",
    )?;
    check(
        matches!(
            enforce_fips_startup(HostOsProfile::Windows, FipsMode::Required, now),
            Err(UpdaterError::SecurityFloorViolation { .. })
        ),
        "FIPS required without active CMVP module expected reject",
    )?;
    check(
        matches!(
            enforce_fips_startup(HostOsProfile::MacOs, FipsMode::Required, now),
            Err(UpdaterError::SecurityFloorViolation { .. })
        ),
        "macos fips required expected reject",
    )?;

    let k1 = SigningKeypair::generate()?;
    let pq_pub = vec![0x33u8; ML_DSA_65_PUBKEY_BYTES];
    let pq_id = "pq-root-1".to_owned();
    let pq_rec = PqPublicKeyRecord {
        keyid: pq_id.clone(),
        algorithm: SignatureAlgorithm::MlDsa65,
        public_key_b64: encode_b64(&pq_pub),
        pubkey_sha256: canonical_sha256(&pq_pub),
    };
    let root = RootMetadata {
        root_kind: TufRootKind::Project,
        version: 1,
        expires: ts(1_780_000_000),
        keys: BTreeMap::from([(
            k1.key_id().to_owned(),
            TrustedKeyInfo {
                key_id: k1.key_id().to_owned(),
                public_key_b64: k1.public_key_b64(),
                purposes: Vec::new(),
            },
        )]),
        roles: BTreeMap::from([
            (
                TufRole::Targets,
                RootKeyRole {
                    key_ids: vec![k1.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::PostQuantum,
                RootKeyRole {
                    key_ids: vec![pq_id.clone()],
                    threshold: 1,
                },
            ),
        ]),
    };
    let targets = TargetsMetadata {
        role: TufRole::Targets,
        version: 1,
        expires: ts(1_780_000_000),
        targets: BTreeMap::new(),
    };
    let signed_classical = sign_metadata(targets, &[&k1])?;
    let raw_payload = serde_json::to_vec(&signed_classical.signed)?;
    let pq_msg = ml_dsa_65_signing_message(TufRole::Targets, &raw_payload);
    let pq_sig = mk_test_pq_sig(&pq_id, &pq_pub, &pq_msg);
    let dual = DualSignedPayload {
        classical: signed_classical,
        pq_signatures: vec![pq_sig],
    };

    // Production verify_dual_root_payload must fail closed under HybridDualRequired without active FIPS 204 module.
    check(
        matches!(
            verify_dual_root_payload(
                &root,
                TufRole::Targets,
                PqPolicyActivation::HybridDualRequired,
                std::slice::from_ref(&pq_rec),
                &dual,
            ),
            Err(UpdaterError::TufVerification { .. })
        ),
        "production fail-closed PQ backend must reject HybridDualRequired",
    )?;
    verify_dual_root_payload_with_backend(
        &root,
        TufRole::Targets,
        PqPolicyActivation::HybridDualRequired,
        &[pq_rec],
        &dual,
        &TestMockPqBackend,
    )?;

    let matrix = CompatMatrix::default_v1();
    let policy = HandshakePolicy {
        server_major: 1,
        server_minor: 2,
        server_patch: 0,
        max_minor_behind: 2,
        max_minor_ahead: 1,
        expected_wire_major: 1,
        min_schema_rev: 1,
        required_contracts: vec!["bootstrap.v1".into()],
        retry_base_ms: 4_000,
        retry_jitter_ms: 1_000,
    };
    let offer_ok = HandshakeContractOffer {
        node_id: "node-1".into(),
        component: "grdr-daemon".into(),
        version_major: 1,
        version_minor: 0,
        version_patch: 0,
        sensor_ceiling: Some((1, 2, 0)),
        wire_major: 1,
        schema_rev: 1,
        contracts: vec!["bootstrap.v1".into()],
        capabilities: vec![
            "signed_receipts".into(),
            "session_labels".into(),
            "fastpath_floor".into(),
        ],
    };
    check(
        matches!(
            negotiate_offer_with_matrix(&offer_ok, &policy, &matrix, now)?,
            HandshakeResolution::Admitted { .. }
        ),
        "valid offer should admit",
    )?;
    let mut offer_missing_cap = offer_ok.clone();
    offer_missing_cap.capabilities = vec!["signed_receipts".into()];
    check(
        matches!(
            negotiate_offer_with_matrix(&offer_missing_cap, &policy, &matrix, now)?,
            HandshakeResolution::UpgradeRequired { .. }
        ),
        "offer missing required protocol capabilities must fail closed",
    )?;

    let base = std::env::temp_dir().join(format!("grdr-worker-w53-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&base);
    let clock = ManualClock::new(now, std::time::Duration::from_secs(10));
    let mut state = UpdaterWorkerState::open_with_config(
        base.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            project_root: None,
            deployment_root: None,
        },
        &clock,
    )?;

    let hs_bad = state.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-1".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": {
                    "node_id": "node-bad",
                    "component": "grdr-daemon",
                    "version_major": 1,
                    "version_minor": 0,
                    "version_patch": 0,
                    "sensor_ceiling": [1, 1, 0],
                    "wire_major": 1,
                    "schema_rev": 1,
                    "contracts": ["bootstrap.v1"]
                },
                "policy": policy
            }))?,
        },
        &clock,
    );
    check(
        !hs_bad.ok && hs_bad.error_code == "GRDR-UPDATER-0002",
        "bad handshake error code mismatch",
    )?;

    let fips_cmd = state.handle_command(
        &UpdaterCommandFrame {
            command_id: "fips-1".into(),
            action: "fips_self_test".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({"fips_mode": "disabled"}))?,
        },
        &clock,
    );
    check(
        fips_cmd.ok && fips_cmd.detail.contains("not-claimed"),
        "worker fips disabled should honestly report non-claim",
    )?;
    let fips_req_cmd = state.handle_command(
        &UpdaterCommandFrame {
            command_id: "fips-2".into(),
            action: "fips_self_test".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({"fips_mode": "required"}))?,
        },
        &clock,
    );
    check(!fips_req_cmd.ok, "worker fips required must fail closed")?;
    let fips_bad_json = state.handle_command(
        &UpdaterCommandFrame {
            command_id: "fips-3".into(),
            action: "fips_self_test".into(),
            security_floor: 0,
            payload: b"required-untyped".to_vec(),
        },
        &clock,
    );
    check(
        !fips_bad_json.ok,
        "worker fips untyped raw bytes must fail closed",
    )?;

    let cfg_matrix = load_support_toml_compat_matrix()?;
    check(
        cfg_matrix.protocol_version == SemVer::new(1, 0, 0)
            && cfg_matrix
                .entries
                .iter()
                .any(|e| e.component == "grdr-daemon"),
        "support.toml compatibility matrix did not resolve expected v1 daemon contract",
    )?;

    let custom_matrix = CompatMatrix {
        protocol_version: SemVer::new(1, 0, 0),
        entries: vec![CompatEntry {
            component: "grdr-daemon".into(),
            range: VersionRange {
                min_inclusive: SemVer::new(1, 1, 0),
                max_exclusive: Some(SemVer::new(2, 0, 0)),
            },
            required_capabilities: vec![ProtocolCapability::SignedReceipts],
        }],
        contract_error: None,
    };
    let custom_bytes = serde_json::to_vec(&SignedCompatMatrixPayload {
        version: 2,
        expires: ts(1_780_000_000),
        matrix: custom_matrix.clone(),
    })?;
    let rollback_bytes = serde_json::to_vec(&SignedCompatMatrixPayload {
        version: 1,
        expires: ts(1_780_000_000),
        matrix: cfg_matrix.clone(),
    })?;
    let expired_bytes = serde_json::to_vec(&SignedCompatMatrixPayload {
        version: 3,
        expires: ts(1_740_000_000),
        matrix: cfg_matrix,
    })?;
    let worker_root_meta = RootMetadata {
        root_kind: TufRootKind::Project,
        version: 1,
        expires: ts(1_780_000_000),
        keys: BTreeMap::from([(
            k1.key_id().to_owned(),
            TrustedKeyInfo {
                key_id: k1.key_id().to_owned(),
                public_key_b64: k1.public_key_b64(),
                purposes: Vec::new(),
            },
        )]),
        roles: [
            TufRole::Root,
            TufRole::Timestamp,
            TufRole::Snapshot,
            TufRole::Targets,
        ]
        .into_iter()
        .map(|role| {
            (
                role,
                RootKeyRole {
                    key_ids: vec![k1.key_id().to_owned()],
                    threshold: 1,
                },
            )
        })
        .collect(),
    };
    let signed_worker_root = sign_metadata(worker_root_meta, &[&k1])?;
    let signed_custom = sign_dsse_envelope(COMPAT_MATRIX_DSSE_PAYLOAD_TYPE, &custom_bytes, &[&k1])?;
    let signed_rollback =
        sign_dsse_envelope(COMPAT_MATRIX_DSSE_PAYLOAD_TYPE, &rollback_bytes, &[&k1])?;
    let signed_expired =
        sign_dsse_envelope(COMPAT_MATRIX_DSSE_PAYLOAD_TYPE, &expired_bytes, &[&k1])?;
    let rogue_kp = SigningKeypair::generate()?;
    let rogue_signed =
        sign_dsse_envelope(COMPAT_MATRIX_DSSE_PAYLOAD_TYPE, &custom_bytes, &[&rogue_kp])?;

    let signed_base =
        std::env::temp_dir().join(format!("grdr-worker-compat-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&signed_base);
    let mut signed_worker = UpdaterWorkerState::open_with_config(
        signed_base.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            project_root: Some(signed_worker_root.clone()),
            deployment_root: None,
        },
        &clock,
    )?;
    let rejected_old = signed_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-signed-1".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": offer_ok,
                "policy": policy,
                "compat_matrix_dsse": signed_custom
            }))?,
        },
        &clock,
    );
    check(
        !rejected_old.ok,
        "signed compat matrix raising min_inclusive to 1.1.0 must reject 1.0.0 offer",
    )?;
    let rogue_rejected = signed_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-signed-2".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": offer_ok,
                "policy": policy,
                "compat_matrix_dsse": rogue_signed
            }))?,
        },
        &clock,
    );
    check(
        !rogue_rejected.ok,
        "untrusted compat_matrix_dsse signer must fail closed",
    )?;
    let mut newer_offer = offer_ok.clone();
    newer_offer.version_minor = 1;
    let admitted_signed = signed_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-signed-3".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": newer_offer,
                "policy": policy,
                "compat_matrix_dsse": signed_custom
            }))?,
        },
        &clock,
    );
    check(
        admitted_signed.ok,
        "signed compat matrix should admit 1.1.0 offer after persisting verified envelope",
    )?;
    let persisted_old_rejected = signed_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-signed-4".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": offer_ok,
                "policy": policy
            }))?,
        },
        &clock,
    );
    check(
        !persisted_old_rejected.ok,
        "persisted compat-matrix.dsse.json must continue rejecting 1.0.0 offers",
    )?;
    let rollback_rejected = signed_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-signed-5".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": offer_ok,
                "policy": policy,
                "compat_matrix_dsse": signed_rollback
            }))?,
        },
        &clock,
    );
    check(
        !rollback_rejected.ok,
        "older version compat_matrix_dsse must fail closed as rollback",
    )?;
    let expired_rejected = signed_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-signed-6".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": newer_offer,
                "policy": policy,
                "compat_matrix_dsse": signed_expired
            }))?,
        },
        &clock,
    );
    check(
        !expired_rejected.ok,
        "expired compat_matrix_dsse must fail closed",
    )?;
    let mut missing_cap_newer = newer_offer;
    missing_cap_newer.capabilities = vec!["session_labels".into()];
    let missing_cap_rejected = signed_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-signed-7".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": missing_cap_newer,
                "policy": policy
            }))?,
        },
        &clock,
    );
    check(
        !missing_cap_rejected.ok,
        "worker verify_handshake must reject client lacking required capability",
    )?;
    let _ = std::fs::remove_dir_all(&signed_base);

    // Seed expired persisted compat-matrix.dsse.json (version 2) and recover via newer valid override (version 3).
    let rec_base =
        std::env::temp_dir().join(format!("grdr-worker-compat-rec-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&rec_base);
    let mut rec_worker = UpdaterWorkerState::open_with_config(
        rec_base.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            project_root: Some(signed_worker_root.clone()),
            deployment_root: None,
        },
        &clock,
    )?;
    let expired_v2_bytes = serde_json::to_vec(&SignedCompatMatrixPayload {
        version: 2,
        expires: ts(1_740_000_000),
        matrix: custom_matrix.clone(),
    })?;
    let expired_v2_env =
        sign_dsse_envelope(COMPAT_MATRIX_DSSE_PAYLOAD_TYPE, &expired_v2_bytes, &[&k1])?;
    std::fs::write(
        rec_base.join("compat-matrix.dsse.json"),
        serde_json::to_vec_pretty(&expired_v2_env)?,
    )?;
    let stale_denied = rec_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-rec-1".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": offer_ok,
                "policy": policy
            }))?,
        },
        &clock,
    );
    check(
        !stale_denied.ok,
        "expired persisted compat-matrix.dsse.json must fail closed without override",
    )?;
    let mut rec_offer = offer_ok.clone();
    rec_offer.version_minor = 1;
    let equal_v2_bytes = serde_json::to_vec(&SignedCompatMatrixPayload {
        version: 2,
        expires: ts(1_780_000_000),
        matrix: custom_matrix.clone(),
    })?;
    let equal_v2_env =
        sign_dsse_envelope(COMPAT_MATRIX_DSSE_PAYLOAD_TYPE, &equal_v2_bytes, &[&k1])?;
    let equal_v2_denied = rec_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-rec-eq-v2".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": rec_offer,
                "policy": policy,
                "compat_matrix_dsse": equal_v2_env
            }))?,
        },
        &clock,
    );
    check(
        !equal_v2_denied.ok,
        "re-signed equal version (v2 == v2) override with modified expiry/payload must fail closed",
    )?;
    let recovery_v3_bytes = serde_json::to_vec(&SignedCompatMatrixPayload {
        version: 3,
        expires: ts(1_780_000_000),
        matrix: custom_matrix.clone(),
    })?;
    let recovery_v3_env =
        sign_dsse_envelope(COMPAT_MATRIX_DSSE_PAYLOAD_TYPE, &recovery_v3_bytes, &[&k1])?;
    let recovered_ok = rec_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-rec-2".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": rec_offer,
                "policy": policy,
                "compat_matrix_dsse": recovery_v3_env
            }))?,
        },
        &clock,
    );
    check(
        recovered_ok.ok,
        "newer valid compat_matrix_dsse (v3) must recover cleanly past expired persisted v2",
    )?;
    let mut broken_matrix = custom_matrix;
    broken_matrix.contract_error = Some("contract broken".into());
    let broken_v4_bytes = serde_json::to_vec(&SignedCompatMatrixPayload {
        version: 4,
        expires: ts(1_780_000_000),
        matrix: broken_matrix,
    })?;
    let broken_v4_env =
        sign_dsse_envelope(COMPAT_MATRIX_DSSE_PAYLOAD_TYPE, &broken_v4_bytes, &[&k1])?;
    let direct_broken = verify_signed_compat_dsse(&broken_v4_env, &signed_worker_root, now);
    check(
        matches!(
            direct_broken,
            Err(UpdaterError::CompatibilityRejected {
                ref component,
                ref code,
                ref reason,
            }) if component == "compat-matrix"
                && code == "GRDR-COMPAT-0003"
                && reason == "contract broken"
        ),
        "verify_signed_compat_dsse must reject signed matrix carrying contract_error with GRDR-COMPAT-0003",
    )?;
    let broken_denied = rec_worker.handle_command(
        &UpdaterCommandFrame {
            command_id: "hs-broken-contract".into(),
            action: "verify_handshake".into(),
            security_floor: 0,
            payload: serde_json::to_vec(&serde_json::json!({
                "offer": rec_offer,
                "policy": policy,
                "compat_matrix_dsse": broken_v4_env
            }))?,
        },
        &clock,
    );
    check(
        !broken_denied.ok
            && broken_denied.error_code == "GRDR-UPDATER-0002"
            && broken_denied.detail.contains("GRDR-COMPAT-0003")
            && broken_denied.detail.contains("contract broken"),
        "verify_handshake must reject signed compat_matrix_dsse carrying contract_error",
    )?;
    let _ = std::fs::remove_dir_all(&rec_base);

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

fn encode_b64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or(0));
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(b64_char(TABLE, (n >> 18) & 0x3f));
        out.push(b64_char(TABLE, (n >> 12) & 0x3f));
        out.push(if chunk.len() > 1 {
            b64_char(TABLE, (n >> 6) & 0x3f)
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            b64_char(TABLE, n & 0x3f)
        } else {
            '='
        });
    }
    out
}

fn b64_char(table: &[u8; 64], idx: u32) -> char {
    let i = usize::try_from(idx).unwrap_or(0);
    char::from(table.get(i).copied().unwrap_or(b'A'))
}

#[test]
fn dual_root_verifier_rotate_root_resets_persisted_journal_versions() {
    use grdr_update::{
        DsseTargetStatement, PackKind, SignerClass, SnapshotMetadata, SnapshotTargetRef,
        TargetDescriptor, TimestampMetadata,
    };
    use grdr_updater::verify::{DualRootVerifier, StagedUpdateBundle};

    let base = std::env::temp_dir().join(format!("grdr-rot-persist-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&base);
    let now = ts(1_750_000_000);
    let exp = ts(1_780_000_000);
    let clock = ManualClock::new(now, std::time::Duration::from_secs(10));
    let journal_signer = SigningKeypair::generate().unwrap();
    let root_k = SigningKeypair::generate().unwrap();
    let online_v1 = SigningKeypair::generate().unwrap();
    let online_v2 = SigningKeypair::generate().unwrap();

    let mk_root = |ver: u64, online: &SigningKeypair| RootMetadata {
        root_kind: TufRootKind::Project,
        version: ver,
        expires: exp,
        keys: BTreeMap::from([
            (
                root_k.key_id().to_owned(),
                TrustedKeyInfo {
                    key_id: root_k.key_id().to_owned(),
                    public_key_b64: root_k.public_key_b64(),
                    purposes: Vec::new(),
                },
            ),
            (
                online.key_id().to_owned(),
                TrustedKeyInfo {
                    key_id: online.key_id().to_owned(),
                    public_key_b64: online.public_key_b64(),
                    purposes: Vec::new(),
                },
            ),
        ]),
        roles: BTreeMap::from([
            (
                TufRole::Root,
                RootKeyRole {
                    key_ids: vec![root_k.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Timestamp,
                RootKeyRole {
                    key_ids: vec![online.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Snapshot,
                RootKeyRole {
                    key_ids: vec![online.key_id().to_owned()],
                    threshold: 1,
                },
            ),
            (
                TufRole::Targets,
                RootKeyRole {
                    key_ids: vec![online.key_id().to_owned()],
                    threshold: 1,
                },
            ),
        ]),
    };

    let payload = br#"{"schemaVersion":1,"components":[]}"#;
    let target_path = "packs/a.json";
    let matrix = CompatMatrix::default_v1();

    let mk_chain = |ver: u64, online: &SigningKeypair| {
        let targets = sign_metadata(
            TargetsMetadata {
                role: TufRole::Targets,
                version: ver,
                expires: exp,
                targets: BTreeMap::from([(
                    target_path.to_owned(),
                    TargetDescriptor {
                        role: TufRole::Targets,
                        pack_kind: PackKind::SchemaPolicy,
                        signer_class: SignerClass::ProjectContent,
                        version: "1.0.0".into(),
                        generation: ver,
                        sha256: canonical_sha256(payload),
                        length: u64::try_from(payload.len()).unwrap(),
                    },
                )]),
            },
            &[online],
        )
        .unwrap();
        let t_canon = grdr_update::tuf_types::canonical_json(&targets.signed).unwrap();
        let snapshot = sign_metadata(
            SnapshotMetadata {
                version: ver,
                expires: exp,
                meta: BTreeMap::from([(
                    TufRole::Targets,
                    SnapshotTargetRef {
                        version: ver,
                        sha256: canonical_sha256(&t_canon),
                        length: u64::try_from(t_canon.len()).unwrap(),
                    },
                )]),
            },
            &[online],
        )
        .unwrap();
        let s_canon = grdr_update::tuf_types::canonical_json(&snapshot.signed).unwrap();
        let timestamp = sign_metadata(
            TimestampMetadata {
                version: ver,
                expires: exp,
                snapshot: SnapshotTargetRef {
                    version: ver,
                    sha256: canonical_sha256(&s_canon),
                    length: u64::try_from(s_canon.len()).unwrap(),
                },
            },
            &[online],
        )
        .unwrap();
        let stmt = DsseTargetStatement {
            target_path: target_path.to_owned(),
            sha256: canonical_sha256(payload),
            length: u64::try_from(payload.len()).unwrap(),
        };
        let dsse = sign_dsse_envelope(
            "application/vnd.guardrails.tuf-target+json",
            &serde_json::to_vec(&stmt).unwrap(),
            &[online],
        )
        .unwrap();
        (timestamp, snapshot, targets, dsse)
    };

    let root_v1 = sign_metadata(mk_root(1, &online_v1), &[&root_k]).unwrap();
    let mut verifier =
        DualRootVerifier::open_or_init(&base, &journal_signer, root_v1.clone(), None, &clock)
            .unwrap();
    let (ts9, snap9, tgt9, dsse9) = mk_chain(9, &online_v1);
    verifier
        .verify_bundle(
            &StagedUpdateBundle {
                root_kind: TufRootKind::Project,
                pack_kind: PackKind::SchemaPolicy,
                channel: "schema-policy",
                target_path,
                component_name: "grdr-daemon",
                snapshot_published_unix_s: now.as_second(),
                artifact_bytes: payload,
                timestamp: &ts9,
                snapshot: &snap9,
                targets: &tgt9,
                binaries_targets: None,
                freshness: None,
                dsse_envelope: &dsse9,
                compat_matrix: &matrix,
            },
            now,
        )
        .unwrap();

    // Rotate root v1 -> v2 with new online key; persisted role counters must reset so v1 succeeds.
    let compat_dsse_v5 = sign_dsse_envelope(
        COMPAT_MATRIX_DSSE_PAYLOAD_TYPE,
        &serde_json::to_vec(&SignedCompatMatrixPayload {
            version: 5,
            expires: exp,
            matrix: matrix.clone(),
        })
        .unwrap(),
        &[&online_v1],
    )
    .unwrap();
    let _ = grdr_updater::compat_config::resolve_worker_compat_matrix(
        Some(&base),
        Some(&root_v1),
        Some(&compat_dsse_v5),
        now,
    )
    .unwrap();
    assert!(base.join("compat-matrix.dsse.json").exists());

    let root_v2 = sign_metadata(mk_root(2, &online_v2), &[&root_k]).unwrap();
    verifier
        .rotate_root(TufRootKind::Project, root_v2.clone(), now)
        .unwrap();
    assert!(
        !base.join("compat-matrix.dsse.json").exists(),
        "rotating TufRole::Targets keys must clear stale pre-rotation compat-matrix.dsse.json"
    );
    let _ = grdr_updater::compat_config::resolve_worker_compat_matrix(
        Some(&base),
        Some(&root_v2),
        None,
        now,
    )
    .unwrap();
    let compat_dsse_v1_k2 = sign_dsse_envelope(
        COMPAT_MATRIX_DSSE_PAYLOAD_TYPE,
        &serde_json::to_vec(&SignedCompatMatrixPayload {
            version: 1,
            expires: exp,
            matrix: matrix.clone(),
        })
        .unwrap(),
        &[&online_v2],
    )
    .unwrap();
    let _ = grdr_updater::compat_config::resolve_worker_compat_matrix(
        Some(&base),
        Some(&root_v2),
        Some(&compat_dsse_v1_k2),
        now,
    )
    .unwrap();

    assert!(
        DualRootVerifier::open_or_init(&base, &journal_signer, root_v1, None, &clock).is_err(),
        "reopening with pre-rotation root v1 must refuse root version downgrade"
    );
    let mut reloaded =
        DualRootVerifier::open_or_init(&base, &journal_signer, root_v2.clone(), None, &clock)
            .unwrap();
    let (ts1, snap1, tgt1, dsse1) = mk_chain(1, &online_v2);
    reloaded
        .verify_bundle(
            &StagedUpdateBundle {
                root_kind: TufRootKind::Project,
                pack_kind: PackKind::SchemaPolicy,
                channel: "schema-policy",
                target_path,
                component_name: "grdr-daemon",
                snapshot_published_unix_s: now.as_second(),
                artifact_bytes: payload,
                timestamp: &ts1,
                snapshot: &snap1,
                targets: &tgt1,
                binaries_targets: None,
                freshness: None,
                dsse_envelope: &dsse1,
                compat_matrix: &matrix,
            },
            now,
        )
        .expect(
            "TUF 5.3.11 recovery bundle at version 1 must succeed after persisted root rotation",
        );

    // Timestamp-only rotation retains compat-matrix.dsse.json on disk.
    let mut ts_only_meta = mk_root(3, &online_v2);
    ts_only_meta.keys.insert(
        online_v1.key_id().to_owned(),
        TrustedKeyInfo {
            key_id: online_v1.key_id().to_owned(),
            public_key_b64: online_v1.public_key_b64(),
            purposes: Vec::new(),
        },
    );
    ts_only_meta.roles.insert(
        TufRole::Timestamp,
        RootKeyRole {
            key_ids: vec![online_v1.key_id().to_owned()],
            threshold: 1,
        },
    );
    let root_v3 = sign_metadata(ts_only_meta, &[&root_k]).unwrap();
    reloaded
        .rotate_root(TufRootKind::Project, root_v3, now)
        .unwrap();
    assert!(base.join("compat-matrix.dsse.json").exists());

    let bad_dir = std::env::temp_dir().join(format!(
        "grdr-updater-bad-init-{}",
        uuid::Uuid::now_v7().simple()
    ));
    std::fs::create_dir_all(&bad_dir).unwrap();
    let mut forged_root = sign_metadata(mk_root(1, &online_v1), &[&online_v1]).unwrap();
    forged_root.signatures[0].keyid = root_k.key_id().to_owned();
    assert!(
        DualRootVerifier::open_or_init(&bad_dir, &journal_signer, forged_root, None, &clock)
            .is_err()
    );
    assert!(
        !bad_dir.join("tuf-state.journal.json").exists(),
        "invalid initial root must fail before persisting tuf-state.journal.json"
    );
    let valid_init = sign_metadata(mk_root(1, &online_v1), &[&root_k]).unwrap();
    assert!(
        DualRootVerifier::open_or_init(&bad_dir, &journal_signer, valid_init, None, &clock).is_ok()
    );
    let _ = std::fs::remove_dir_all(&bad_dir);
    let _ = std::fs::remove_dir_all(&base);
}
