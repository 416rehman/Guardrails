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
use grdr_updater::journal_key::JournalKeyStoreProbe;
use grdr_updater::journal_signer::JournalSigner;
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

fn private_test_base_dir() -> std::path::PathBuf {
    #[cfg(unix)]
    let keys = ["XDG_RUNTIME_DIR", "HOME"];
    #[cfg(windows)]
    let keys = ["LOCALAPPDATA", "USERPROFILE"];
    #[cfg(any(unix, windows))]
    for key in keys {
        if let Some(val) = std::env::var_os(key) {
            let candidate = std::path::PathBuf::from(val);
            if candidate.is_absolute()
                && grdr_peer_os::fs_open::check_no_ancestor_symlinks(&candidate).is_ok()
                && grdr_peer_os::fs_open::open_nofollow_dir(&candidate)
                    .and_then(|dir| {
                        grdr_peer_os::fs_open::verify_open_dir_trust(&dir, &candidate, false)
                    })
                    .is_ok()
            {
                return candidate;
            }
        }
    }
    std::env::temp_dir()
}

fn run_agent_start_revert_test() -> Result<(), Box<dyn Error>> {
    let base = private_test_base_dir().join(format!("grdr-updater-w53-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&base);
    let signer = JournalSigner::from(SigningKeypair::generate()?);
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
        consistent_snapshot: None,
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

    let base = private_test_base_dir().join(format!("grdr-worker-w53-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&base);
    let clock = ManualClock::new(now, std::time::Duration::from_secs(10));
    let mut state = UpdaterWorkerState::open_with_config(
        base.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: None,
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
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
        consistent_snapshot: None,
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
        private_test_base_dir().join(format!("grdr-worker-compat-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&signed_base);
    let mut signed_worker = UpdaterWorkerState::open_with_config(
        signed_base.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: Some(signed_worker_root.clone()),
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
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
        private_test_base_dir().join(format!("grdr-worker-compat-rec-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&rec_base);
    let mut rec_worker = UpdaterWorkerState::open_with_config(
        rec_base.clone(),
        UpdaterWorkerConfig {
            authority: UpdateAuthority::SelfManaged,
            install_profile: grdr_model::InstallProfile::User,
            project_root: Some(signed_worker_root.clone()),
            deployment_root: None,
            deployment_id: None,
            journal_key_store: JournalKeyStoreProbe::NotOnThisHost,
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

    let base = private_test_base_dir().join(format!("grdr-rot-persist-{}", uuid::Uuid::now_v7()));
    let _ = std::fs::remove_dir_all(&base);
    let now = ts(1_750_000_000);
    let exp = ts(1_780_000_000);
    let clock = ManualClock::new(now, std::time::Duration::from_secs(10));
    let journal_signer = JournalSigner::from(SigningKeypair::generate().unwrap());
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
        consistent_snapshot: None,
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
                published_unix_s: Some(now.as_second()),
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

    // Restarting with the original v1 bootstrap seed after v1 -> v2 succeeds and keeps v2.
    let reloaded =
        DualRootVerifier::open_or_init(&base, &journal_signer, root_v1.clone(), None, &clock)
            .expect("restart with original v1 bootstrap seed must succeed after v1 -> v2 rotation");
    assert_eq!(
        reloaded
            .project_root_signed()
            .expect("persisted root")
            .signed
            .version,
        2
    );
    // Restarting with an expired v1 bootstrap seed must still succeed using persisted valid v2.
    let expired_v1 = sign_metadata(
        RootMetadata {
            expires: Timestamp::from_second(now.as_second().saturating_sub(60)).unwrap(),
            ..root_v1.signed.clone()
        },
        &[&root_k],
    )
    .unwrap();
    let reloaded = DualRootVerifier::open_or_init(&base, &journal_signer, expired_v1, None, &clock)
        .expect("expired v1 seed must be ignored once v2 is persisted");
    assert_eq!(
        reloaded
            .project_root_signed()
            .expect("persisted root")
            .signed
            .version,
        2
    );
    drop(reloaded);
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

    let expired_exp = Timestamp::from_second(now.as_second().saturating_sub(60)).unwrap();
    let mut expired_v3_meta = mk_root(3, &online_v2);
    expired_v3_meta.expires = expired_exp;
    let expired_v3 = sign_metadata(expired_v3_meta, &[&root_k]).unwrap();
    let mut compat_reloaded =
        DualRootVerifier::open_or_init(&base, &journal_signer, root_v1.clone(), None, &clock)
            .unwrap();
    assert!(
        compat_reloaded
            .rotate_root(TufRootKind::Project, expired_v3.clone(), now)
            .is_err(),
        "single-step rotate_root must refuse expired final root before mutating journal"
    );
    assert_eq!(
        compat_reloaded
            .project_root_signed()
            .expect("persisted root")
            .signed
            .version,
        2
    );
    assert!(base.join("compat-matrix.dsse.json").exists());

    // Multi-hop rotate_root_chain steps through expired v3 to valid v4 with Targets reset.
    let mut valid_v4_meta = mk_root(4, &online_v2);
    valid_v4_meta.expires = exp;
    let valid_v4 = sign_metadata(valid_v4_meta, &[&root_k]).unwrap();
    compat_reloaded
        .rotate_root_chain(TufRootKind::Project, &[expired_v3, valid_v4], now)
        .expect("multi-hop rotate_root_chain across expired intermediate must succeed");
    assert_eq!(
        compat_reloaded
            .project_root_signed()
            .expect("persisted root")
            .signed
            .version,
        4
    );

    // Raise persisted project::targets watermark to version 4 (>= 2) before v5 -> v6 -> v7 revert.
    let (ts4, snap4, tgt4, dsse4) = mk_chain(4, &online_v2);
    compat_reloaded
        .verify_bundle(
            &StagedUpdateBundle {
                root_kind: TufRootKind::Project,
                pack_kind: PackKind::SchemaPolicy,
                channel: "schema-policy",
                target_path,
                component_name: "grdr-daemon",
                artifact_bytes: payload,
                timestamp: &ts4,
                snapshot: &snap4,
                targets: &tgt4,
                binaries_targets: None,
                freshness: None,
                dsse_envelope: &dsse4,
                compat_matrix: &matrix,
            },
            now,
        )
        .expect("v4 bundle at targets watermark 4 must verify before v5->v6->v7 revert");

    // Timestamp-only rotation retains compat-matrix.dsse.json on disk.
    let mut ts_only_meta = mk_root(5, &online_v2);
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
    let root_v5 = sign_metadata(ts_only_meta, &[&root_k]).unwrap();
    compat_reloaded
        .rotate_root(TufRootKind::Project, root_v5, now)
        .unwrap();
    assert!(base.join("compat-matrix.dsse.json").exists());

    // Multi-hop reset-and-revert: v5 (online_v2 Targets) -> v6 (online_v1 Targets) -> v7 (online_v2 Targets).
    // Even though start and end roots have identical Targets keys, intermediate hop rotation must reset watermarks and clear compat-matrix.
    let root_v6 = sign_metadata(mk_root(6, &online_v1), &[&root_k]).unwrap();
    let root_v7 = sign_metadata(mk_root(7, &online_v2), &[&root_k]).unwrap();
    compat_reloaded
        .rotate_root_chain(TufRootKind::Project, &[root_v6, root_v7], now)
        .expect("multi-hop reset-and-revert chain must succeed");
    assert!(
        !base.join("compat-matrix.dsse.json").exists(),
        "intermediate Targets rotation in multi-hop chain must clear compat-matrix.dsse.json"
    );
    let _ = grdr_updater::compat_config::resolve_worker_compat_matrix(
        Some(&base),
        Some(&root_v2),
        Some(&compat_dsse_v1_k2),
        now,
    )
    .unwrap();
    let (ts1_post_revert, snap1_post_revert, tgt1_post_revert, dsse1_post_revert) =
        mk_chain(1, &online_v2);
    compat_reloaded
        .verify_bundle(
            &StagedUpdateBundle {
                root_kind: TufRootKind::Project,
                pack_kind: PackKind::SchemaPolicy,
                channel: "schema-policy",
                target_path,
                component_name: "grdr-daemon",
                artifact_bytes: payload,
                timestamp: &ts1_post_revert,
                snapshot: &snap1_post_revert,
                targets: &tgt1_post_revert,
                binaries_targets: None,
                freshness: None,
                dsse_envelope: &dsse1_post_revert,
                compat_matrix: &matrix,
            },
            now,
        )
        .expect("post-rotation version 1 must succeed when intermediate hop rotated and reverted Targets key");

    // Offline expiry recovery: expired persisted project root fails open_or_init and recovers only via signed chain.
    let exp_dir = private_test_base_dir().join(format!(
        "grdr-updater-exp-rec-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&exp_dir);
    std::fs::create_dir_all(&exp_dir).unwrap();
    let short_exp = Timestamp::from_second(now.as_second().saturating_add(60)).unwrap();
    let mut short_v1_meta = mk_root(1, &online_v1);
    short_v1_meta.expires = short_exp;
    let short_v1 = sign_metadata(short_v1_meta, &[&root_k]).unwrap();
    let _ =
        DualRootVerifier::open_or_init(&exp_dir, &journal_signer, short_v1.clone(), None, &clock)
            .unwrap();
    let later = Timestamp::from_second(now.as_second().saturating_add(120)).unwrap();
    let later_clock = ManualClock::new(later, std::time::Duration::from_secs(1));
    assert!(
        DualRootVerifier::open_or_init(&exp_dir, &journal_signer, short_v1, None, &later_clock)
            .is_err(),
        "open_or_init must fail closed when persisted project root expired"
    );
    let journal_path = exp_dir.join("tuf-state.journal.json");
    let saved_journal = std::fs::read(&journal_path).unwrap();
    std::fs::write(&journal_path, b"{corrupt-tuf-journal").unwrap();
    assert!(
        DualRootVerifier::open_or_await_recovery(
            &exp_dir,
            &journal_signer,
            None,
            None,
            None,
            &later_clock
        )
        .is_err(),
        "corrupt tuf-state.journal.json must fail closed rather than entering recovery"
    );
    std::fs::write(&journal_path, saved_journal).unwrap();

    // Expired deployment_root must fail closed rather than entering ExpiredProjectRoot recovery.
    let dep_exp_dir = private_test_base_dir().join(format!(
        "grdr-updater-dep-exp-rec-{}",
        uuid::Uuid::now_v7().simple()
    ));
    let _ = std::fs::remove_dir_all(&dep_exp_dir);
    std::fs::create_dir_all(&dep_exp_dir).unwrap();
    let short_dep_root = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Deployment,
            version: 1,
            expires: short_exp,
            keys: BTreeMap::from([(
                online_v1.key_id().to_owned(),
                TrustedKeyInfo {
                    key_id: online_v1.key_id().to_owned(),
                    public_key_b64: online_v1.public_key_b64(),
                    purposes: Vec::new(),
                },
            )]),
            roles: BTreeMap::from([
                (
                    TufRole::Root,
                    RootKeyRole {
                        key_ids: vec![online_v1.key_id().to_owned()],
                        threshold: 1,
                    },
                ),
                (
                    TufRole::Fleet,
                    RootKeyRole {
                        key_ids: vec![online_v1.key_id().to_owned()],
                        threshold: 1,
                    },
                ),
            ]),
            consistent_snapshot: None,
        },
        &[&online_v1],
    )
    .unwrap();
    let _ = DualRootVerifier::open_or_init_bound(
        &dep_exp_dir,
        &journal_signer,
        Some(
            sign_metadata(
                RootMetadata {
                    expires: short_exp,
                    ..mk_root(1, &online_v1)
                },
                &[&root_k],
            )
            .unwrap(),
        ),
        Some(short_dep_root),
        Some("dep-exp-test"),
        &clock,
    )
    .unwrap();
    assert!(
        DualRootVerifier::open_or_await_recovery(
            &dep_exp_dir,
            &journal_signer,
            None,
            None,
            Some("dep-exp-test"),
            &later_clock,
        )
        .is_err(),
        "expired persisted deployment_root must fail closed rather than entering recovery"
    );
    let _ = std::fs::remove_dir_all(&dep_exp_dir);
    let mut exp_v2_meta = mk_root(2, &online_v2);
    exp_v2_meta.expires = short_exp;
    let forged_exp_v2 = sign_metadata(exp_v2_meta.clone(), &[&online_v1]).unwrap();
    assert!(
        DualRootVerifier::recover_expired_project_root(
            &exp_dir,
            &journal_signer,
            std::slice::from_ref(&forged_exp_v2),
            None,
            None,
            &later_clock,
        )
        .is_err()
    );
    let valid_exp_v2 = sign_metadata(exp_v2_meta, &[&root_k]).unwrap();
    let mut fresh_v3_meta = mk_root(3, &online_v2);
    fresh_v3_meta.expires =
        Timestamp::from_second(later.as_second().saturating_add(86_400)).unwrap();
    let fresh_v3 = sign_metadata(fresh_v3_meta, &[&root_k]).unwrap();
    let recovered = DualRootVerifier::recover_expired_project_root(
        &exp_dir,
        &journal_signer,
        &[valid_exp_v2, fresh_v3.clone()],
        None,
        None,
        &later_clock,
    )
    .expect("recover_expired_project_root must advance across expired intermediate v2 to v3");
    assert_eq!(
        recovered
            .project_root_signed()
            .expect("recovered persisted root")
            .signed
            .version,
        3
    );
    drop(recovered);
    assert!(
        DualRootVerifier::open_or_init(&exp_dir, &journal_signer, fresh_v3, None, &later_clock)
            .is_ok()
    );
    let _ = std::fs::remove_dir_all(&exp_dir);

    let bad_dir = private_test_base_dir().join(format!(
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

#[test]
fn offline_freshness_extends_expired_24h_timestamp_but_enforces_targets_root_and_deployment_id() {
    use grdr_model::SigningKeypairExt;
    use grdr_update::{
        DsseEnvelope, FreshnessStatement, PackKind, SignerClass, SnapshotMetadata,
        SnapshotTargetRef, TargetDescriptor, TimestampMetadata, canonical_sha256,
        sign_dsse_envelope,
    };
    use grdr_updater::verify::{DualRootVerifier, StagedUpdateBundle};

    let now = Timestamp::from_second(1_760_100_000).unwrap();
    let ts_24h_expired = Timestamp::from_second(now.as_second().saturating_sub(600)).unwrap();
    let published_24h_ago = now.as_second().saturating_sub(86_400 + 600);
    let targets_valid =
        Timestamp::from_second(now.as_second().saturating_add(90 * 86_400)).unwrap();
    let root_valid = Timestamp::from_second(now.as_second().saturating_add(365 * 86_400)).unwrap();

    let proj_root_k = SigningKeypair::generate().unwrap();
    let proj_online_k = SigningKeypair::generate().unwrap();
    let dep_k = SigningKeypair::generate().unwrap();
    let role = |k: &SigningKeypair| RootKeyRole {
        key_ids: vec![k.key_id().to_owned()],
        threshold: 1,
    };

    let proj_root = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Project,
            version: 1,
            expires: root_valid,
            keys: BTreeMap::from([
                (proj_root_k.key_id().to_owned(), proj_root_k.public_info()),
                (
                    proj_online_k.key_id().to_owned(),
                    proj_online_k.public_info(),
                ),
            ]),
            roles: BTreeMap::from([
                (TufRole::Root, role(&proj_root_k)),
                (TufRole::Timestamp, role(&proj_online_k)),
                (TufRole::Snapshot, role(&proj_online_k)),
                (TufRole::Targets, role(&proj_online_k)),
            ]),
            consistent_snapshot: None,
        },
        &[&proj_root_k],
    )
    .unwrap();
    let dep_root = sign_metadata(
        RootMetadata {
            root_kind: TufRootKind::Deployment,
            version: 1,
            expires: root_valid,
            keys: BTreeMap::from([(dep_k.key_id().to_owned(), dep_k.public_info())]),
            roles: BTreeMap::from([
                (TufRole::Root, role(&dep_k)),
                (TufRole::Fleet, role(&dep_k)),
            ]),
            consistent_snapshot: None,
        },
        &[&dep_k],
    )
    .unwrap();

    let payload = br#"{"schema_version":1,"min_engine_version":"0.1.0","components":[],"required_capabilities":[],"rules":[]}"#;
    let dsse: DsseEnvelope = sign_dsse_envelope(
        "application/vnd.grdr.pack-manifest+json",
        payload,
        &[&proj_online_k],
    )
    .unwrap();
    let target_path = "content/schema-policy/offline.json";
    let targets = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 1,
            expires: targets_valid,
            targets: BTreeMap::from([(
                target_path.to_owned(),
                TargetDescriptor {
                    role: TufRole::Targets,
                    pack_kind: PackKind::SchemaPolicy,
                    signer_class: SignerClass::ProjectContent,
                    version: "0.2.0".to_owned(),
                    generation: 2,
                    sha256: canonical_sha256(payload),
                    length: u64::try_from(payload.len()).unwrap(),
                },
            )]),
        },
        &[&proj_online_k],
    )
    .unwrap();
    let tgt_raw = serde_json::to_vec(&targets.signed).unwrap();
    let snapshot = sign_metadata(
        SnapshotMetadata {
            version: 1,
            expires: ts_24h_expired,
            meta: BTreeMap::from([(
                TufRole::Targets,
                SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&tgt_raw),
                    length: u64::try_from(tgt_raw.len()).unwrap(),
                },
            )]),
            published_unix_s: None,
        },
        &[&proj_online_k],
    )
    .unwrap();
    let snap_raw = serde_json::to_vec(&snapshot.signed).unwrap();
    let snap_sha = canonical_sha256(&snap_raw);
    let timestamp = sign_metadata(
        TimestampMetadata {
            version: 1,
            expires: ts_24h_expired,
            snapshot: SnapshotTargetRef {
                version: 1,
                sha256: snap_sha.clone(),
                length: u64::try_from(snap_raw.len()).unwrap(),
            },
        },
        &[&proj_online_k],
    )
    .unwrap();

    let vouch_ok = sign_metadata(
        FreshnessStatement {
            deployment_id: "dep-airgap-site".to_owned(),
            project_root_version: 1,
            project_snapshot_version: 1,
            project_snapshot_sha256: snap_sha.clone(),
            imported_at: Timestamp::from_second(published_24h_ago).unwrap(),
            issued_at: now,
            expires: Timestamp::from_second(now.as_second().saturating_add(86_400)).unwrap(),
        },
        &[&dep_k],
    )
    .unwrap();
    let vouch_wrong_dep = sign_metadata(
        FreshnessStatement {
            deployment_id: "dep-other-site".to_owned(),
            project_root_version: 1,
            project_snapshot_version: 1,
            project_snapshot_sha256: snap_sha,
            imported_at: Timestamp::from_second(published_24h_ago).unwrap(),
            issued_at: now,
            expires: Timestamp::from_second(now.as_second().saturating_add(86_400)).unwrap(),
        },
        &[&dep_k],
    )
    .unwrap();

    let matrix =
        grdr_updater::compat_config::resolve_worker_compat_matrix(None, None, None, now).unwrap();
    let mut verifier = DualRootVerifier::with_timestamp(proj_root.clone(), Some(dep_root), now)
        .unwrap()
        .with_deployment_id("dep-airgap-site")
        .unwrap();

    let mut bundle = StagedUpdateBundle {
        root_kind: TufRootKind::Project,
        pack_kind: PackKind::SchemaPolicy,
        channel: "schema-policy",
        target_path,
        component_name: "grdr-daemon",
        artifact_bytes: payload,
        timestamp: &timestamp,
        snapshot: &snapshot,
        targets: &targets,
        binaries_targets: None,
        freshness: Some(&vouch_wrong_dep),
        dsse_envelope: &dsse,
        compat_matrix: &matrix,
    };
    assert!(
        verifier.verify_bundle(&bundle, now).is_err(),
        "FreshnessStatement for another deployment_id must fail"
    );

    bundle.freshness = Some(&vouch_ok);
    assert!(
        verifier.verify_bundle(&bundle, now).is_ok(),
        "expired 24h timestamp/snapshot must pass with valid deployment-ID-bound FreshnessStatement"
    );

    // Expired targets must still fail even with a valid FreshnessStatement.
    let expired_targets = sign_metadata(
        TargetsMetadata {
            expires: ts_24h_expired,
            ..targets.signed.clone()
        },
        &[&proj_online_k],
    )
    .unwrap();
    let expired_tgt_raw = serde_json::to_vec(&expired_targets.signed).unwrap();
    let snap_v2 = sign_metadata(
        SnapshotMetadata {
            version: 2,
            expires: ts_24h_expired,
            meta: BTreeMap::from([(
                TufRole::Targets,
                SnapshotTargetRef {
                    version: 1,
                    sha256: canonical_sha256(&expired_tgt_raw),
                    length: u64::try_from(expired_tgt_raw.len()).unwrap(),
                },
            )]),
            published_unix_s: None,
        },
        &[&proj_online_k],
    )
    .unwrap();
    let snap2_raw = serde_json::to_vec(&snap_v2.signed).unwrap();
    let snap2_sha = canonical_sha256(&snap2_raw);
    let ts_v2 = sign_metadata(
        TimestampMetadata {
            version: 2,
            expires: ts_24h_expired,
            snapshot: SnapshotTargetRef {
                version: 2,
                sha256: snap2_sha.clone(),
                length: u64::try_from(snap2_raw.len()).unwrap(),
            },
        },
        &[&proj_online_k],
    )
    .unwrap();
    let vouch_v2 = sign_metadata(
        FreshnessStatement {
            deployment_id: "dep-airgap-site".to_owned(),
            project_root_version: 1,
            project_snapshot_version: 2,
            project_snapshot_sha256: snap2_sha,
            imported_at: Timestamp::from_second(published_24h_ago).unwrap(),
            issued_at: now,
            expires: Timestamp::from_second(now.as_second().saturating_add(86_400)).unwrap(),
        },
        &[&dep_k],
    )
    .unwrap();
    let expired_tgt_bundle = StagedUpdateBundle {
        targets: &expired_targets,
        snapshot: &snap_v2,
        timestamp: &ts_v2,
        freshness: Some(&vouch_v2),
        ..bundle
    };
    assert!(
        verifier.verify_bundle(&expired_tgt_bundle, now).is_err(),
        "expired targets metadata must fail even with valid FreshnessStatement"
    );

    // Expired project root must fail even with valid FreshnessStatement.
    let future_beyond_root =
        Timestamp::from_second(root_valid.as_second().saturating_add(60)).unwrap();
    assert!(verifier.verify_bundle(&bundle, future_beyond_root).is_err());
}
