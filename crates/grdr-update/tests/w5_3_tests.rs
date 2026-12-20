// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_crypto::{SigningKeypair, constant_time_eq, domain_sha256_digest};
use grdr_model::TrustedKeyInfo;
use grdr_update::{
    AdmissionDecision, CeremonyContribution, CohortTelemetrySnapshot, DraftSignature,
    DualSignedPayload, FailClosedPqBackend, FipsMode, FipsSelfTestState, FreshnessVouchRequest,
    HaltReason, HandshakeContractOffer, HandshakePolicy, HandshakeResolution, HostOsProfile,
    KatOutcome, KeyCustody, LatencyDdSketch, ML_DSA_65_PUBKEY_BYTES, ML_DSA_65_SIG_BYTES,
    MirrorExportKind, OperatorResumeStatement, PROJECT_ROOT_KEYS, PackKind, PqPolicyActivation,
    PqPublicKeyRecord, PqSignatureEntry, PqVerifierBackend, ProjectCustodian, ReleasePublishStatus,
    ResumeAuthorization, RollbackTargetKind, RolloutCoordinator, RolloutGatePolicy, RolloutPhase,
    RolloutScope, RootCeremonyBundle, RootDraft, RootKeyRole, RootMetadata, SignDraftRequest,
    SignatureAlgorithm, SignerClass, SnapshotMetadata, SnapshotTargetRef, TargetDescriptor,
    TargetsMetadata, TufRole, TufRootKind, UpdateError, YankReason, admit_device_at,
    canonical_sha256, check_project_root_separation, combine_draft, contribute,
    default_canary_rings, draft_deployment_root, draft_project_root, evaluate_mirror_convergence,
    evaluate_mirror_convergence_scoped, evaluate_offer_handshake, issue_freshness_vouch,
    ml_dsa_65_signing_message, plan_mirror_export, run_fips_startup_self_test, sign_draft,
    sign_metadata, verify_dual_signed_payload,
};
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
            return Err(UpdateError::InvalidSignature("pq mock mismatch".into()));
        }
        Ok(())
    }
}

fn mock_pq_sig(keyid: &str, pk: &[u8], msg: &[u8]) -> PqSignatureEntry {
    let tag = domain_sha256_digest("test.pq.mldsa65", &[pk, msg].concat());
    let mut sig = vec![0x41u8; ML_DSA_65_SIG_BYTES];
    for (d, s) in sig.iter_mut().zip(tag.iter()) {
        *d = *s;
    }
    PqSignatureEntry {
        keyid: keyid.to_owned(),
        algorithm: SignatureAlgorithm::MlDsa65,
        sig_b64: B64.encode(sig),
        pubkey_sha256: canonical_sha256(pk),
    }
}

fn ts(sec: i64) -> Timestamp {
    Timestamp::from_second(sec).unwrap_or(Timestamp::UNIX_EPOCH)
}

fn check(cond: bool, msg: &str) -> Result<(), Box<dyn Error>> {
    if !cond {
        return Err(msg.into());
    }
    Ok(())
}

#[test]
fn rollout_ddsketch_gates_halt_rollback_manual_resume_and_admission_ramp() {
    let res = run_rollout_test();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn ceremony_freshness_vouch_and_mirror_export_enforce_constraints() {
    let res = run_ceremony_mirror_test();
    assert!(res.is_ok(), "{res:?}");
}

#[test]
fn fips_self_test_pq_dual_root_and_handshake_p99_checks() {
    let res = run_fips_pq_test();
    assert!(res.is_ok(), "{res:?}");
}

fn run_rollout_test() -> Result<(), Box<dyn Error>> {
    let now = ts(1_750_000_000);
    let expires = ts(now.as_second().saturating_add(86_400 * 30));

    let bogus_sketch = LatencyDdSketch {
        total_count: 1,
        min_us: 10,
        max_us: 100,
        buckets: BTreeMap::from([(i32::MAX, 1)]),
    };
    check(
        matches!(
            bogus_sketch.validate(),
            Err(UpdateError::MalformedMetadata(_))
        ),
        "unbounded deserialized ddsketch bucket must fail validation",
    )?;
    let _ = bogus_sketch.quantile_us(9_900);

    let mut coord = RolloutCoordinator::new_for_scope(
        RolloutScope::Deployment {
            deployment_id: "dep-42".into(),
        },
        "rel-2.1.0",
        5,
        4,
        default_canary_rings(),
        RolloutGatePolicy::default(),
    )?;
    coord.start_ring(0, now)?;

    let mut shard_a = LatencyDdSketch::new();
    let mut shard_b = LatencyDdSketch::new();
    for _ in 0..90 {
        shard_a.record_us(800)?;
        shard_b.record_us(1_100)?;
    }
    shard_a.record_us(12_000)?;
    let mut merged = shard_a.clone();
    merged.merge(&shard_b)?;
    check(merged.total_count == 181, "merged total count")?;
    check(merged.quantile_us(9_900) <= 5_000, "p99 bound")?;

    let healthy = CohortTelemetrySnapshot {
        baseline_crash_free_bps: 9_995,
        cohort_crash_free_bps: 9_993,
        checkin_loss_bps: 20,
        baseline_cpu_milli: 200,
        cohort_cpu_milli: 220,
        baseline_mem_mib: 100,
        cohort_mem_mib: 110,
        baseline_deny_bps: 10,
        cohort_deny_bps: 20,
        baseline_events_per_min: 1_000,
        cohort_events_per_min: 1_100,
        agent_start_failures: 0,
        hook_latency: merged,
    };
    let ok_verdict =
        coord.evaluate_cohort(&healthy, RollbackTargetKind::AgentConfigJournal, now)?;
    check(ok_verdict.admitted, "healthy cohort should admit")?;

    check(
        !coord.advance_ring_if_baked(ts(1_750_000_000 + 3600))?,
        "should not advance before bake window",
    )?;
    check(
        coord.advance_ring_if_baked(ts(1_750_000_000 + 12 * 3600))?,
        "should advance after bake window",
    )?;
    check(
        matches!(coord.phase, RolloutPhase::RingBaking { ring_index: 1, .. }),
        "ring 1 baking expected",
    )?;

    let mut bad_crash = healthy;
    bad_crash.agent_start_failures = 1;
    let halt_verdict =
        coord.evaluate_cohort(&bad_crash, RollbackTargetKind::AgentConfigJournal, now)?;
    check(
        !halt_verdict.admitted && halt_verdict.halt_reason == Some(HaltReason::AgentStartFailure),
        "expected agent-start halt",
    )?;
    let directive = halt_verdict.rollback.as_ref().ok_or("missing rollback")?;
    check(directive.revert_to_generation == 4, "revert target")?;
    check(matches!(coord.phase, RolloutPhase::Halted { .. }), "halted")?;

    check(
        matches!(
            coord.start_ring(1, ts(1_750_100_000)),
            Err(UpdateError::HaltedRelease(_))
        ),
        "auto restart blocked",
    )?;

    let fleet = SigningKeypair::generate()?;
    let dep = deployment_root("c-op", &[&fleet], 1, expires, now)?;
    let (halted_at, halt_nonce) = match &coord.phase {
        RolloutPhase::Halted {
            halted_at,
            halt_nonce,
            ..
        } => (*halted_at, halt_nonce.clone()),
        _ => return Err("expected halted phase".into()),
    };
    let resume_stmt = OperatorResumeStatement {
        deployment_id: "dep-42".into(),
        release_id: "rel-2.1.0".into(),
        ring_index: 1,
        halted_at,
        halt_nonce,
        operator_id: "sre-1".into(),
        note: "root cause reverted".into(),
        issued_at: now,
        expires,
    };
    let signed_resume = sign_metadata(resume_stmt, &[&fleet])?;

    check(
        matches!(
            coord.resume_after_halt(
                ResumeAuthorization::OperatorApproval {
                    approval: signed_resume.clone(),
                },
                Some(&dep.signed_root.signed),
                now,
            ),
            Err(UpdateError::HaltedRelease(_))
        ),
        "cannot resume rollback_required halt before rollback applied",
    )?;
    coord.confirm_rollback_applied()?;

    let mut proj_coord = RolloutCoordinator::new(
        "rel-2.1.0",
        5,
        4,
        default_canary_rings(),
        RolloutGatePolicy::default(),
    )?;
    proj_coord.start_ring(1, now)?;
    let _ = proj_coord.evaluate_cohort(&bad_crash, RollbackTargetKind::BinarySlot, now)?;
    proj_coord.confirm_rollback_applied()?;
    check(
        matches!(
            proj_coord.resume_after_halt(
                ResumeAuthorization::OperatorApproval {
                    approval: signed_resume.clone(),
                },
                Some(&dep.signed_root.signed),
                now,
            ),
            Err(UpdateError::UnauthorizedRoot(_))
        ),
        "project-scoped halt must forbid OperatorApproval bypass",
    )?;

    coord.resume_after_halt(
        ResumeAuthorization::OperatorApproval {
            approval: signed_resume,
        },
        Some(&dep.signed_root.signed),
        now,
    )?;
    let active_plan = coord.to_signed_plan(now, 7_200, 10_000)?;
    let d1 = admit_device_at("device-alpha", &active_plan, true, "dep-42", now);
    check(
        matches!(d1, AdmissionDecision::Deferred { .. }),
        "self-hosted deferred",
    )?;
    let later = ts(now.as_second().saturating_add(75 * 3600));
    check(
        matches!(
            admit_device_at("device-alpha", &active_plan, true, "dep-42", later),
            AdmissionDecision::Admitted { .. }
        ),
        "admitted after 48h+24h+ramp",
    )?;

    let yank = coord.yank_release(
        "grdr.essentials",
        "2.1.0",
        "sha_bad",
        YankReason::Compromised,
        None,
        later,
    );
    check(yank.reason == YankReason::Compromised, "yank reason")?;
    let withdrawn_plan = coord.to_signed_plan(now, 7_200, 10_000)?;
    check(
        withdrawn_plan.publish_status == ReleasePublishStatus::Withdrawn,
        "withdrawn status",
    )?;
    Ok(())
}

fn deployment_root(
    ceremony_id: &str,
    custodians: &[&SigningKeypair],
    threshold: u32,
    expires: Timestamp,
    now: Timestamp,
) -> Result<RootCeremonyBundle, Box<dyn Error>> {
    let contributions = custodians
        .iter()
        .enumerate()
        .map(|(idx, kp)| {
            contribute(
                ceremony_id,
                TufRootKind::Deployment,
                &format!("custodian-{idx}"),
                &format!("site-{idx}"),
                kp,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let draft = draft_deployment_root(ceremony_id, &contributions, &[], threshold, expires, now)?;
    let expires_days =
        u32::try_from((expires.as_second() - now.as_second()).max(1) / 86_400).unwrap_or(1);
    let signatures = custodians
        .iter()
        .enumerate()
        .map(|(idx, kp)| {
            let role = format!("custodian-{idx}");
            let env = format!("site-{idx}");
            let digest = contributions
                .get(idx)
                .ok_or_else(|| format!("missing contribution {idx}"))?
                .sha256()?;
            let digests = BTreeMap::from([(role.clone(), digest)]);
            Ok::<_, Box<dyn Error>>(sign_draft(&SignDraftRequest {
                custody: KeyCustody::File,
                draft: &draft,
                expected: &draft,
                role: &role,
                environment: &env,
                keypair: kp,
                now,
                expires_days,
                env_contribution_digests: &digests,
            })?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(combine_draft(&draft, &signatures, now)?)
}

type ProjectKeys = BTreeMap<&'static str, SigningKeypair>;

fn project_keys() -> Result<ProjectKeys, Box<dyn Error>> {
    PROJECT_ROOT_KEYS
        .iter()
        .map(|k| Ok((k.role, SigningKeypair::generate()?)))
        .collect()
}

fn project_key<'a>(
    keys: &'a ProjectKeys,
    role: &str,
) -> Result<&'a SigningKeypair, Box<dyn Error>> {
    keys.get(role)
        .ok_or_else(|| format!("no test key for `{role}`").into())
}

fn custodian_env<'a>(
    custodian: ProjectCustodian,
    signer_env: &'a str,
    rebuilder_env: &'a str,
) -> &'a str {
    match custodian {
        ProjectCustodian::ReleaseSigner => signer_env,
        ProjectCustodian::Rebuilder => rebuilder_env,
    }
}

/// One contribution per project root key, the release signer's from `signer_env` and the
/// rebuilder's from `rebuilder_env`.
fn project_contributions(
    ceremony_id: &str,
    signer_env: &str,
    rebuilder_env: &str,
    keys: &ProjectKeys,
) -> Result<Vec<CeremonyContribution>, Box<dyn Error>> {
    PROJECT_ROOT_KEYS
        .iter()
        .map(|k| {
            let env = custodian_env(k.custodian, signer_env, rebuilder_env);
            Ok(contribute(
                ceremony_id,
                TufRootKind::Project,
                k.role,
                env,
                project_key(keys, k.role)?,
            )?)
        })
        .collect()
}

fn env_digests(
    draft: &RootDraft,
    env: &str,
    keys: &ProjectKeys,
) -> Result<BTreeMap<String, String>, Box<dyn Error>> {
    let mut out = BTreeMap::new();
    let target = env.trim().to_ascii_lowercase();
    for c in &draft.contributions {
        if c.environment.trim().to_ascii_lowercase() != target {
            continue;
        }
        let kp = project_key(keys, c.role.as_str())?;
        let d = contribute(&draft.ceremony_id, draft.root.root_kind, &c.role, env, kp)?.sha256()?;
        out.insert(c.role.clone(), d);
    }
    Ok(out)
}

fn sign_as(
    draft: &RootDraft,
    role: &str,
    env: &str,
    keys: &ProjectKeys,
) -> Result<DraftSignature, Box<dyn Error>> {
    let digests = env_digests(draft, env, keys)?;
    Ok(sign_draft(&SignDraftRequest {
        custody: KeyCustody::File,
        draft,
        expected: draft,
        role,
        environment: env,
        keypair: project_key(keys, role)?,
        now: draft.created_at,
        expires_days: 365,
        env_contribution_digests: &digests,
    })?)
}

fn check_sign_time_and_keys(
    contributions: &[CeremonyContribution],
    draft: &RootDraft,
    keys: &ProjectKeys,
    now: Timestamp,
) -> Result<(), Box<dyn Error>> {
    let signer_digests = env_digests(draft, "release-signer", keys)?;
    let root_kp = project_key(keys, "release-signer-root")?;

    let too_long_expires = ts(now.as_second() + 731 * 86_400);
    check(
        draft_project_root("ceremony-2026", contributions, too_long_expires, now).is_err(),
        "draft_project_root must reject lifetime > max_root_expires_days",
    )?;

    let future_created = ts(now.as_second() + 301);
    let future_expires = ts(future_created.as_second() + 365 * 86_400);
    let future_draft = draft_project_root(
        "ceremony-2026",
        contributions,
        future_expires,
        future_created,
    )?;
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &future_draft,
            expected: &future_draft,
            role: "release-signer-root",
            environment: "release-signer",
            keypair: root_kp,
            now,
            expires_days: 365,
            env_contribution_digests: &signer_digests,
        })
        .is_err(),
        "sign_draft must refuse a draft with future created_at beyond skew",
    )?;

    let stale_created = ts(now.as_second() - 301);
    let stale_expires = ts(stale_created.as_second() + 365 * 86_400);
    let stale_draft =
        draft_project_root("ceremony-2026", contributions, stale_expires, stale_created)?;
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &stale_draft,
            expected: &stale_draft,
            role: "release-signer-root",
            environment: "release-signer",
            keypair: root_kp,
            now,
            expires_days: 365,
            env_contribution_digests: &signer_digests,
        })
        .is_err(),
        "sign_draft must refuse a draft with stale created_at beyond skew",
    )?;

    let over_request = ts(now.as_second() + 365 * 86_400 + 1);
    let over_draft = draft_project_root("ceremony-2026", contributions, over_request, now)?;
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &over_draft,
            expected: &over_draft,
            role: "release-signer-root",
            environment: "release-signer",
            keypair: root_kp,
            now,
            expires_days: 365,
            env_contribution_digests: &signer_digests,
        })
        .is_err(),
        "sign_draft must refuse a draft expiring beyond now + expires_days",
    )?;

    let within_skew_future = ts(now.as_second() + 60);
    let within_skew_expires = ts(within_skew_future.as_second() + 365 * 86_400);
    let within_skew_draft = draft_project_root(
        "ceremony-2026",
        contributions,
        within_skew_expires,
        within_skew_future,
    )?;
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &within_skew_draft,
            expected: &within_skew_draft,
            role: "release-signer-root",
            environment: "release-signer",
            keypair: root_kp,
            now,
            expires_days: 365,
            env_contribution_digests: &signer_digests,
        })
        .is_err(),
        "sign_draft must refuse even small forward skew if expiry exceeds now + expires_days",
    )?;

    let lagged_created = ts(now.as_second() - 60);
    let lagged_expires = ts(lagged_created.as_second() + 365 * 86_400);
    let lagged_draft = draft_project_root(
        "ceremony-2026",
        contributions,
        lagged_expires,
        lagged_created,
    )?;
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &lagged_draft,
            expected: &lagged_draft,
            role: "release-signer-root",
            environment: "release-signer",
            keypair: root_kp,
            now,
            expires_days: 365,
            env_contribution_digests: &signer_digests,
        })
        .is_ok(),
        "sign_draft must accept a draft generated within allowed negative skew",
    )?;

    let max_days_draft = draft_project_root(
        "ceremony-2026",
        contributions,
        ts(now.as_second() + 730 * 86_400),
        now,
    )?;
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &max_days_draft,
            expected: &max_days_draft,
            role: "release-signer-root",
            environment: "release-signer",
            keypair: root_kp,
            now,
            expires_days: 731,
            env_contribution_digests: &signer_digests,
        })
        .is_err(),
        "sign_draft must refuse expires_days above max_root_expires_days",
    )?;

    let mut sub_contributions = contributions.to_vec();
    let rogue = SigningKeypair::generate()?;
    if let Some(c) = sub_contributions
        .iter_mut()
        .find(|c| c.role == "release-signer-content")
    {
        *c = contribute(
            "ceremony-2026",
            TufRootKind::Project,
            "release-signer-content",
            "release-signer",
            &rogue,
        )?;
    }
    let sub_draft =
        draft_project_root("ceremony-2026", &sub_contributions, draft.root.expires, now)?;
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &sub_draft,
            expected: &sub_draft,
            role: "release-signer-root",
            environment: "release-signer",
            keypair: root_kp,
            now,
            expires_days: 365,
            env_contribution_digests: &signer_digests,
        })
        .is_err(),
        "sign_draft must refuse substituted non-root contribution in its environment",
    )?;

    let mut partial_digests = signer_digests;
    partial_digests.remove("release-signer-content");
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft,
            expected: draft,
            role: "release-signer-root",
            environment: "release-signer",
            keypair: root_kp,
            now,
            expires_days: 365,
            env_contribution_digests: &partial_digests,
        })
        .is_err(),
        "sign_draft must refuse signing when an environment contribution lacks a verified digest",
    )?;
    Ok(())
}

fn run_ceremony_mirror_test() -> Result<(), Box<dyn Error>> {
    let now = ts(1_750_000_000);
    let expires = ts(1_781_536_000);
    let keys = project_keys()?;

    check(
        matches!(
            draft_project_root(
                "ceremony-2026",
                &project_contributions("ceremony-2026", "ci", "ci", &keys)?,
                expires,
                now
            ),
            Err(UpdateError::UnauthorizedRoot(_))
        ),
        "custodians sharing one environment rejected",
    )?;
    let mut split_custodian = project_contributions("ceremony-2026", "env-a", "env-b", &keys)?;
    if let Some(binaries) = split_custodian
        .iter_mut()
        .find(|c| c.role == "release-signer-binaries")
    {
        binaries.environment = "env-b".into();
    }
    check(
        matches!(
            draft_project_root("ceremony-2026", &split_custodian, expires, now),
            Err(UpdateError::UnauthorizedRoot(_))
        ),
        "one custodian's keys spread over two environments rejected",
    )?;
    let mut duplicate_key = project_contributions("ceremony-2026", "env-a", "env-b", &keys)?;
    let reused = contribute(
        "ceremony-2026",
        TufRootKind::Project,
        "rebuilder-root",
        "env-b",
        project_key(&keys, "release-signer-root")?,
    )?;
    if let Some(slot) = duplicate_key
        .iter_mut()
        .find(|c| c.role == "rebuilder-root")
    {
        *slot = reused;
    }
    check(
        matches!(
            draft_project_root("ceremony-2026", &duplicate_key, expires, now),
            Err(UpdateError::UnauthorizedRoot(_))
        ),
        "duplicate root ceremony key rejected",
    )?;

    let contributions =
        project_contributions("ceremony-2026", "release-signer", "rebuilder", &keys)?;
    let draft = draft_project_root("ceremony-2026", &contributions, expires, now)?;
    check_project_root_separation(&draft.root)?;
    for role in [TufRole::Root, TufRole::Targets, TufRole::Binaries] {
        check(
            draft
                .root
                .roles
                .get(&role)
                .map(|r| (r.key_ids.len(), r.threshold))
                == Some((2, 2)),
            &format!("{role:?} is 2 of 2 across both environments"),
        )?;
    }
    let signer_sig = sign_as(&draft, "release-signer-root", "release-signer", &keys)?;
    let rebuilder_sig = sign_as(&draft, "rebuilder-root", "rebuilder", &keys)?;
    let signer_digests = env_digests(&draft, "release-signer", &keys)?;
    let rebuilder_digests = env_digests(&draft, "rebuilder", &keys)?;
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &draft,
            expected: &draft,
            role: "release-signer-root",
            environment: "release-signer",
            keypair: &SigningKeypair::generate()?,
            now,
            expires_days: 365,
            env_contribution_digests: &signer_digests,
        })
        .is_err(),
        "non-contributor cannot sign the draft",
    )?;
    check(
        sign_as(&draft, "release-signer-binaries", "release-signer", &keys).is_err(),
        "a key outside the root role does not sign the root",
    )?;
    check(
        sign_as(&draft, "release-signer-root", "rebuilder", &keys).is_err(),
        "a custodian signs only as the environment it contributed from",
    )?;
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &draft,
            expected: &draft,
            role: "rebuilder-root",
            environment: "rebuilder",
            keypair: project_key(&keys, "release-signer-root")?,
            now,
            expires_days: 365,
            env_contribution_digests: &rebuilder_digests,
        })
        .is_err(),
        "a substituted key does not sign as another custodian",
    )?;
    let mut weakened = draft.clone();
    if let Some(root_role) = weakened.root.roles.get_mut(&TufRole::Root) {
        root_role.threshold = 1;
    }
    check(
        matches!(
            sign_draft(&SignDraftRequest {
                custody: KeyCustody::File,
                draft: &weakened,
                expected: &draft,
                role: "release-signer-root",
                environment: "release-signer",
                keypair: project_key(&keys, "release-signer-root")?,
                now,
                expires_days: 365,
                env_contribution_digests: &signer_digests,
            }),
            Err(UpdateError::MixAndMatchDetected(_))
        ),
        "a tampered draft is never signed",
    )?;
    let longer = draft_project_root("ceremony-2026", &contributions, ts(1_790_000_000), now)?;
    check(
        sign_draft(&SignDraftRequest {
            custody: KeyCustody::File,
            draft: &longer,
            expected: &draft,
            role: "release-signer-root",
            environment: "release-signer",
            keypair: project_key(&keys, "release-signer-root")?,
            now,
            expires_days: 365,
            env_contribution_digests: &signer_digests,
        })
        .is_err(),
        "a draft with another expiry is never signed",
    )?;
    check_sign_time_and_keys(&contributions, &draft, &keys, now)?;
    check(
        combine_draft(&draft, std::slice::from_ref(&signer_sig), now).is_err(),
        "one environment alone cannot complete the 2-of-2 root",
    )?;
    let proj = combine_draft(&draft, &[signer_sig, rebuilder_sig], now)?;
    check(proj.transcript.redaction_verified, "transcript redacted")?;
    check(
        proj.transcript
            .participants
            .iter()
            .filter(|p| p.signed_root)
            .count()
            == 2,
        "transcript records both signers",
    )?;
    let transcript_json = serde_json::to_string(&proj.transcript)?;
    check(
        keys.values()
            .all(|k| !transcript_json.contains(&k.seed_b64()))
            && !transcript_json.contains("PRIVATE KEY"),
        "no private keys in transcript",
    )?;

    let dep_k1 = SigningKeypair::generate()?;
    let dep_k2 = SigningKeypair::generate()?;
    let same_dep_env = [
        contribute(
            "dep-same",
            TufRootKind::Deployment,
            "custodian-1",
            "shared-host",
            &dep_k1,
        )?,
        contribute(
            "dep-same",
            TufRootKind::Deployment,
            "custodian-2",
            "shared-host",
            &dep_k2,
        )?,
    ];
    check(
        matches!(
            draft_deployment_root("dep-same", &same_dep_env, &[], 2, expires, now),
            Err(UpdateError::UnauthorizedRoot(_))
        ),
        "deployment custodians sharing one environment must be rejected for threshold >= 2",
    )?;
    let excessive_expires = ts(now.as_second() + 731 * 86_400);
    let sample_dep = same_dep_env.get(..1).ok_or("missing deployment sample")?;
    check(
        draft_deployment_root("dep-too-long", sample_dep, &[], 1, excessive_expires, now).is_err(),
        "deployment draft exceeding max_root_expires_days must be rejected",
    )?;
    let dep = deployment_root("dep-cer", &[&dep_k1, &dep_k2], 2, expires, now)?;

    let mut targets_map = BTreeMap::new();
    targets_map.insert(
        "packs/essentials.json".into(),
        TargetDescriptor {
            role: TufRole::ContentPolicy,
            pack_kind: PackKind::SchemaPolicy,
            signer_class: SignerClass::ProjectContent,
            version: "1.0.0".into(),
            generation: 1,
            sha256: "unchanged-sha".into(),
            length: 42,
        },
    );
    targets_map.insert(
        "binaries/linux-amd64/grdr".into(),
        TargetDescriptor {
            role: TufRole::Binaries,
            pack_kind: PackKind::Binary,
            signer_class: SignerClass::ProjectBinaries,
            version: "1.0.1".into(),
            generation: 2,
            sha256: "new-bin-sha".into(),
            length: 100,
        },
    );
    targets_map.insert(
        "binaries/windows-amd64/grdr.exe".into(),
        TargetDescriptor {
            role: TufRole::Binaries,
            pack_kind: PackKind::Binary,
            signer_class: SignerClass::ProjectBinaries,
            version: "1.0.1".into(),
            generation: 2,
            sha256: "win-bin-sha".into(),
            length: 100,
        },
    );
    let targets = TargetsMetadata {
        role: TufRole::Targets,
        version: 2,
        expires,
        targets: targets_map,
    };
    let targets_bytes = serde_json::to_vec(&targets)?;
    let snap = SnapshotMetadata {
        version: 3,
        expires,
        meta: BTreeMap::from([(
            TufRole::Targets,
            SnapshotTargetRef {
                version: 2,
                sha256: canonical_sha256(&targets_bytes),
                length: u64::try_from(targets_bytes.len())?,
            },
        )]),
        published_unix_s: None,
    };

    check(
        matches!(
            issue_freshness_vouch(&FreshnessVouchRequest {
                deployment_root: &dep.signed_root.signed,
                fleet_signers: &[&dep_k1],
                deployment_id: "org-airgap",
                project_root_version: 1,
                project_snapshot: &snap,
                imported_at: now,
                issued_at: now,
                expires: ts(now.as_second().saturating_add(86_400)),
            }),
            Err(UpdateError::InvalidSignature(_))
        ),
        "threshold 2 enforced on vouch",
    )?;
    let vouch = issue_freshness_vouch(&FreshnessVouchRequest {
        deployment_root: &dep.signed_root.signed,
        fleet_signers: &[&dep_k1, &dep_k2],
        deployment_id: "org-airgap",
        project_root_version: 1,
        project_snapshot: &snap,
        imported_at: now,
        issued_at: now,
        expires: ts(now.as_second().saturating_add(86_400)),
    })?;
    check(vouch.signed.project_snapshot_version == 3, "vouch version")?;

    let bases = BTreeSet::from(["known-base".to_owned()]);
    let base_digests = BTreeMap::from([
        ("packs/essentials.json".into(), "unchanged-sha".into()),
        (
            "binaries/windows-amd64/grdr.exe".into(),
            "win-bin-sha".into(),
        ),
    ]);
    check(
        matches!(
            plan_mirror_export(
                MirrorExportKind::Delta,
                Some("unknown-base"),
                &bases,
                Some(&base_digests),
                &snap,
                &targets,
                &[],
            ),
            Err(UpdateError::ArtifactIntegrity { .. })
        ),
        "unknown delta base refused",
    )?;
    let plan = plan_mirror_export(
        MirrorExportKind::Delta,
        Some("known-base"),
        &bases,
        Some(&base_digests),
        &snap,
        &targets,
        &[("tuf/root.json", 50)],
    )?;
    check(
        plan.included_paths == vec!["binaries/linux-amd64/grdr".to_owned()]
            && plan.skipped_unchanged_count == 2
            && plan.included_metadata_paths == vec!["tuf/root.json".to_owned()],
        "delta export must exclude unchanged targets and include metadata",
    )?;

    let incomplete = evaluate_mirror_convergence(&targets, &BTreeMap::new());
    check(!incomplete.fully_converged, "incomplete should be false")?;
    let linux_scoped = evaluate_mirror_convergence_scoped(
        &targets,
        &BTreeMap::from([
            ("packs/essentials.json".into(), "unchanged-sha".into()),
            ("binaries/linux-amd64/grdr".into(), "new-bin-sha".into()),
        ]),
        &["linux-amd64".to_owned()],
    );
    check(
        linux_scoped.fully_converged && linux_scoped.expected_count == 2,
        "scoped convergence must ignore unrequested platforms",
    )?;
    Ok(())
}

fn run_fips_pq_test() -> Result<(), Box<dyn Error>> {
    let now = ts(1_750_000_000);
    let linux_opt = run_fips_startup_self_test(HostOsProfile::Linux, FipsMode::Disabled, now)?;
    check(
        matches!(
            linux_opt.state,
            FipsSelfTestState::NotSupportedNoClaim { .. }
        ) && linux_opt
            .kat_checks
            .iter()
            .all(|c| c.outcome == KatOutcome::Passed)
            && linux_opt
                .sbom_properties
                .iter()
                .any(|p| p.value == "not-claimed-non-fips-build"),
        "non-FIPS pure-Rust build must not claim FIPS passed",
    )?;

    check(
        matches!(
            run_fips_startup_self_test(HostOsProfile::Linux, FipsMode::Required, now),
            Err(UpdateError::SecurityFloorViolation { .. })
        ),
        "FIPS required without active CMVP provider must fail closed",
    )?;
    check(
        matches!(
            run_fips_startup_self_test(HostOsProfile::MacOs, FipsMode::Required, now),
            Err(UpdateError::SecurityFloorViolation { .. })
        ),
        "macos required rejected",
    )?;

    let k1 = SigningKeypair::generate()?;
    let pq_pub = vec![0x7au8; ML_DSA_65_PUBKEY_BYTES];
    let pq_id = "pq-mldsa65-1".to_owned();
    let pq_rec = PqPublicKeyRecord {
        keyid: pq_id.clone(),
        algorithm: SignatureAlgorithm::MlDsa65,
        public_key_b64: B64.encode(&pq_pub),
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
    let pq_sig = mock_pq_sig(&pq_id, &pq_pub, &pq_msg);
    let both = DualSignedPayload {
        classical: signed_classical,
        pq_signatures: vec![pq_sig],
    };
    check(
        matches!(
            verify_dual_signed_payload(
                &root,
                TufRole::Targets,
                PqPolicyActivation::HybridDualRequired,
                std::slice::from_ref(&pq_rec),
                &both,
                &FailClosedPqBackend,
            ),
            Err(UpdateError::InvalidSignature(_))
        ),
        "FailClosedPqBackend must fail closed under HybridDualRequired",
    )?;
    verify_dual_signed_payload(
        &root,
        TufRole::Targets,
        PqPolicyActivation::HybridDualRequired,
        &[pq_rec],
        &both,
        &TestMockPqBackend,
    )?;

    let policy = HandshakePolicy {
        server_major: 1,
        server_minor: 5,
        server_patch: 0,
        max_minor_behind: 2,
        max_minor_ahead: 1,
        expected_wire_major: 1,
        min_schema_rev: 2,
        required_contracts: vec!["bootstrap.v1".into()],
        retry_base_ms: 5_000,
        retry_jitter_ms: 2_000,
    };
    let ceiling_fail = HandshakeContractOffer {
        node_id: "node-9".into(),
        component: "grdr-daemon".into(),
        version_major: 1,
        version_minor: 4,
        version_patch: 0,
        sensor_ceiling: Some((1, 4, 9)),
        wire_major: 1,
        schema_rev: 2,
        contracts: vec!["bootstrap.v1".into()],
        capabilities: vec![
            "signed_receipts".into(),
            "session_labels".into(),
            "fastpath_floor".into(),
        ],
    };
    check(
        matches!(
            evaluate_offer_handshake(&ceiling_fail, &policy, now),
            HandshakeResolution::UpgradeRequired { .. }
        ),
        "sensor_ceiling below target requires upgrade",
    )?;

    let valid_offer = HandshakeContractOffer {
        sensor_ceiling: Some((1, 6, 0)),
        ..ceiling_fail
    };
    check(
        matches!(
            evaluate_offer_handshake(&valid_offer, &policy, now),
            HandshakeResolution::Admitted { .. }
        ),
        "valid offer admits",
    )?;
    Ok(())
}

#[test]
fn judge_regression_hardening_guards_hold() {
    let res = run_judge_regression_guards();
    assert!(res.is_ok(), "{res:?}");
}

fn run_judge_regression_guards() -> Result<(), Box<dyn Error>> {
    use grdr_update::mirror::is_safe_relative_path;
    use grdr_update::{
        AirgapArtifact, AirgapBundleEntry, AirgapBundleManifest, AirgapBundlePayload,
        AirgapStateJournal, AirgapTufChain, BundleApprovalState, PackKind, RolloutHaltEntry,
        SignedRolloutPlan, SignerClass, SnapshotMetadata, SnapshotTargetRef, TargetDescriptor,
        TargetsMetadata, TimestampMetadata, UpdateTrust, airgap_manifest_payload_type,
        sign_dsse_envelope, verify_airgap_bundle,
    };

    let now = ts(1_750_000_000);
    let expires = ts(1_781_536_000);

    let k1 = SigningKeypair::generate()?;
    let k2 = SigningKeypair::generate()?;
    let k3 = SigningKeypair::generate()?;
    let skewed = [
        contribute("dep-2of3", TufRootKind::Deployment, "c1", " Env-A ", &k1)?,
        contribute("dep-2of3", TufRootKind::Deployment, "c2", "env-a", &k2)?,
        contribute("dep-2of3", TufRootKind::Deployment, "c3", "env-b", &k3)?,
    ];
    check(
        matches!(
            draft_deployment_root("dep-2of3", &skewed, &[], 2, expires, now),
            Err(UpdateError::UnauthorizedRoot(_))
        ),
        "2-of-3 with single normalized environment holding >= threshold must be rejected",
    )?;

    let pk = project_keys()?;
    let mut p_extra = project_contributions("p-ex", "e1", "e2", &pk)?;
    p_extra.push(contribute(
        "p-ex",
        TufRootKind::Project,
        "extra-role",
        "e1",
        &SigningKeypair::generate()?,
    )?);
    check(
        matches!(
            draft_project_root("p-ex", &p_extra, expires, now),
            Err(UpdateError::UnauthorizedRoot(_))
        ),
        "project root draft must reject extraneous contributions",
    )?;

    let valid_proj_c = project_contributions("p-ok", "e1", "e2", &pk)?;
    let proj_draft = draft_project_root("p-ok", &valid_proj_c, expires, now)?;
    let s1 = sign_as(&proj_draft, "release-signer-root", "e1", &pk)?;
    let s2 = sign_as(&proj_draft, "rebuilder-root", "e2", &pk)?;
    check(
        matches!(
            combine_draft(&proj_draft, &[s1.clone(), s2.clone()], expires),
            Err(UpdateError::MetadataExpired { .. })
        ),
        "combine_draft must reject expired draft",
    )?;
    check(
        matches!(
            combine_draft(&proj_draft, &[s1.clone(), s1.clone()], now),
            Err(UpdateError::InvalidSignature(_))
        ),
        "combine_draft must reject duplicate signature keyids",
    )?;
    let mut forged = sign_as(&proj_draft, "rebuilder-root", "e2", &pk)?;
    forged.signature.sig = B64.encode([0u8; 64]);
    check(
        matches!(
            combine_draft(&proj_draft, &[s1.clone(), forged], now),
            Err(UpdateError::InvalidSignature(_))
        ),
        "combine_draft must reject forged signature",
    )?;
    let root_keys = [
        project_key(&pk, "release-signer-root")?,
        project_key(&pk, "rebuilder-root")?,
    ];
    let targets_keys = [
        project_key(&pk, "release-signer-targets")?,
        project_key(&pk, "rebuilder-targets")?,
    ];
    let binaries_keys = [
        project_key(&pk, "release-signer-binaries")?,
        project_key(&pk, "rebuilder-binaries")?,
    ];
    let rollout_key = project_key(&pk, "release-signer-rollout")?;
    let snapshot_key = project_key(&pk, "release-signer-snapshot")?;
    let timestamp_key = project_key(&pk, "release-signer-timestamp")?;

    let mut bad_sketch = LatencyDdSketch::new();
    for _ in 0..10 {
        bad_sketch.record_us(50_000)?;
    }
    bad_sketch.max_us = 1;
    check(
        bad_sketch.validate().is_err(),
        "sketch with max_us below populated bucket lower bound must fail validate",
    )?;

    let proj_bundle = combine_draft(&proj_draft, &[s1, s2], now)?;
    let dep_k = SigningKeypair::generate()?;
    let dep_bundle = deployment_root("dep-roll", &[&dep_k], 1, expires, now)?;
    let mut coord = RolloutCoordinator::new_for_scope(
        RolloutScope::Deployment {
            deployment_id: "dep-99".into(),
        },
        "rel-sec",
        1,
        1,
        default_canary_rings(),
        RolloutGatePolicy::default(),
    )?;
    coord.start_ring(0, now)?;
    let breach = CohortTelemetrySnapshot {
        baseline_crash_free_bps: 9_995,
        cohort_crash_free_bps: 9_995,
        checkin_loss_bps: 0,
        baseline_cpu_milli: 100,
        cohort_cpu_milli: 100,
        baseline_mem_mib: 100,
        cohort_mem_mib: 100,
        baseline_deny_bps: 0,
        cohort_deny_bps: 0,
        baseline_events_per_min: 100,
        cohort_events_per_min: 100,
        agent_start_failures: 1,
        hook_latency: LatencyDdSketch::new(),
    };
    coord.evaluate_cohort(&breach, RollbackTargetKind::BinarySlot, now)?;
    coord.confirm_rollback_applied()?;
    let (halted_at, halt_nonce) = match &coord.phase {
        RolloutPhase::Halted {
            halted_at,
            halt_nonce,
            ..
        } => (*halted_at, halt_nonce.clone()),
        _ => return Err("expected Halted".into()),
    };
    let stmt = OperatorResumeStatement {
        deployment_id: "dep-99".into(),
        release_id: "rel-sec".into(),
        ring_index: 0,
        halted_at,
        halt_nonce,
        operator_id: "op-1".into(),
        note: "fixed".into(),
        issued_at: now,
        expires: ts(now.as_second() + 3600),
    };
    let proj_signed = sign_metadata(stmt.clone(), &[rollout_key])?;
    check(
        coord
            .resume_after_halt(
                ResumeAuthorization::OperatorApproval {
                    approval: proj_signed,
                },
                Some(&proj_bundle.signed_root.signed),
                now,
            )
            .is_err(),
        "Deployment halt must reject Project root resume approval",
    )?;
    let dep_signed = sign_metadata(stmt, &[&dep_k])?;
    coord.resume_after_halt(
        ResumeAuthorization::OperatorApproval {
            approval: dep_signed.clone(),
        },
        Some(&dep_bundle.signed_root.signed),
        now,
    )?;
    coord.evaluate_cohort(&breach, RollbackTargetKind::BinarySlot, now)?;
    coord.confirm_rollback_applied()?;
    check(
        coord
            .resume_after_halt(
                ResumeAuthorization::OperatorApproval {
                    approval: dep_signed,
                },
                Some(&dep_bundle.signed_root.signed),
                now,
            )
            .is_err(),
        "replayed resume approval must fail on second halt",
    )?;

    let max_plan = SignedRolloutPlan {
        release_id: "rel-ovf".into(),
        generation: 1,
        open_at: Timestamp::MAX,
        ramp_window_secs: 3600,
        rate_scale_bps: 10_000,
        self_hosted_min_delay_hours: 48,
        self_hosted_jitter_hours: 24,
        active_ring_index: 0,
        rings: Vec::new(),
        publish_status: ReleasePublishStatus::Active,
        halted_reason: None,
        yanked: None,
    };
    check(
        matches!(
            admit_device_at("dev-1", &max_plan, true, "dep-1", now),
            AdmissionDecision::Held { .. }
        ),
        "timestamp overflow in rollout admission must fail closed to Held",
    )?;

    let mut trust = UpdateTrust::new(proj_bundle.signed_root.clone(), now)?;
    let mut root_v3 = proj_bundle.signed_root.signed.clone();
    root_v3.version = 3;
    let signed_v3 = sign_metadata(root_v3, &root_keys)?;
    check(
        trust
            .rotate_root(TufRootKind::Project, signed_v3, now)
            .is_err(),
        "rotate_root must reject non-sequential version jump v1 -> v3",
    )?;

    let plan = SignedRolloutPlan {
        release_id: "rel@1.0.0".into(),
        generation: 2,
        open_at: now,
        ramp_window_secs: 60,
        rate_scale_bps: 10_000,
        self_hosted_min_delay_hours: 0,
        self_hosted_jitter_hours: 0,
        active_ring_index: 0,
        rings: Vec::new(),
        publish_status: ReleasePublishStatus::Active,
        halted_reason: None,
        yanked: None,
    };
    let (plan_sha, plan_len) = plan.snapshot_reference()?;
    let signed_plan = sign_metadata(plan, &[rollout_key])?;
    let snap_wrong_ver = sign_metadata(
        SnapshotMetadata {
            version: 5,
            expires,
            meta: BTreeMap::from([(
                TufRole::Rollout,
                SnapshotTargetRef {
                    version: 99,
                    sha256: plan_sha.clone(),
                    length: plan_len,
                },
            )]),
            published_unix_s: None,
        },
        &[snapshot_key],
    )?;
    check(
        trust
            .verify_rollout_plan(&signed_plan, &snap_wrong_ver, now)
            .is_err(),
        "verify_rollout_plan must enforce listed.version == plan.generation",
    )?;
    let snap_v5 = sign_metadata(
        SnapshotMetadata {
            version: 5,
            expires,
            meta: BTreeMap::from([(
                TufRole::Rollout,
                SnapshotTargetRef {
                    version: 2,
                    sha256: plan_sha,
                    length: plan_len,
                },
            )]),
            published_unix_s: None,
        },
        &[snapshot_key],
    )?;
    let snap_v5_canon = grdr_update::tuf_types::canonical_json(&snap_v5.signed)?;
    let ts_v5 = sign_metadata(
        TimestampMetadata {
            version: 5,
            expires,
            snapshot: SnapshotTargetRef {
                version: 5,
                sha256: canonical_sha256(&snap_v5_canon),
                length: u64::try_from(snap_v5_canon.len())?,
            },
        },
        &[timestamp_key],
    )?;
    trust.verify_project_timestamp_snapshot(&ts_v5, &snap_v5, None, now)?;
    let snap_v4 = sign_metadata(
        SnapshotMetadata {
            version: 4,
            expires,
            meta: BTreeMap::new(),
            published_unix_s: None,
        },
        &[snapshot_key],
    )?;
    let snap_v4_canon = grdr_update::tuf_types::canonical_json(&snap_v4.signed)?;
    let ts_v6 = sign_metadata(
        TimestampMetadata {
            version: 6,
            expires,
            snapshot: SnapshotTargetRef {
                version: 4,
                sha256: canonical_sha256(&snap_v4_canon),
                length: u64::try_from(snap_v4_canon.len())?,
            },
        },
        &[timestamp_key],
    )?;
    check(
        matches!(
            trust.verify_project_timestamp_snapshot(&ts_v6, &snap_v4, None, now),
            Err(UpdateError::RollbackDetected { .. })
        ),
        "verify_project_timestamp_snapshot must advance trusted_snapshots watermark",
    )?;

    let manifest = AirgapBundleManifest {
        bundle_id: "bundle-alpha".into(),
        bundle_version: "1.0.0".into(),
        created_at: now,
        entries: vec![AirgapBundleEntry {
            path: "packs/a.toml".into(),
            pack_id: "grdr.essentials".into(),
            version: "1.0.0".into(),
            sha256: canonical_sha256(b"x"),
            length: 1,
        }],
        halted_releases: Vec::new(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let tgt_airgap = sign_metadata(
        TargetsMetadata {
            role: TufRole::Targets,
            version: 5,
            expires,
            targets: BTreeMap::from([(
                "meta/airgap-manifest.json".into(),
                TargetDescriptor {
                    role: TufRole::Targets,
                    pack_kind: PackKind::SchemaPolicy,
                    signer_class: SignerClass::ProjectContent,
                    version: "1.0.0".into(),
                    generation: 5,
                    sha256: canonical_sha256(&manifest_bytes),
                    length: u64::try_from(manifest_bytes.len())?,
                },
            )]),
        },
        &targets_keys,
    )?;
    let tgt_airgap_raw = grdr_update::tuf_types::canonical_json(&tgt_airgap.signed)?;
    let snap_v6 = sign_metadata(
        SnapshotMetadata {
            version: 6,
            expires,
            meta: BTreeMap::from([(
                TufRole::Targets,
                SnapshotTargetRef {
                    version: 5,
                    sha256: canonical_sha256(&tgt_airgap_raw),
                    length: u64::try_from(tgt_airgap_raw.len())?,
                },
            )]),
            published_unix_s: None,
        },
        &[snapshot_key],
    )?;
    let snap_v6_raw = grdr_update::tuf_types::canonical_json(&snap_v6.signed)?;
    let ts_v7 = sign_metadata(
        TimestampMetadata {
            version: 7,
            expires,
            snapshot: SnapshotTargetRef {
                version: 6,
                sha256: canonical_sha256(&snap_v6_raw),
                length: u64::try_from(snap_v6_raw.len())?,
            },
        },
        &[timestamp_key],
    )?;
    let airgap_chain = AirgapTufChain {
        timestamp: &ts_v7,
        snapshot: &snap_v6,
        targets: &tgt_airgap,
        binaries: None,
        freshness: None,
    };
    let mut journal = AirgapStateJournal::default();
    let wrong_type_env = sign_dsse_envelope(
        "application/vnd.wrong+json",
        &manifest_bytes,
        &binaries_keys,
    )?;
    let approval = BundleApprovalState::TermsAccepted {
        operator_id: "op".into(),
        accepted_at: now,
    };
    let artifacts = vec![AirgapArtifact {
        path: "packs/a.toml".into(),
        bytes: b"x".to_vec(),
    }];
    check(
        verify_airgap_bundle(
            &mut trust,
            &airgap_chain,
            &AirgapBundlePayload {
                envelope: &wrong_type_env,
                artifacts: &artifacts,
            },
            &approval,
            &[],
            &mut journal,
            now,
        )
        .is_err(),
        "wrong DSSE payload_type must be rejected",
    )?;
    let payload_type = airgap_manifest_payload_type()?;
    let ok_env = sign_dsse_envelope(&payload_type, &manifest_bytes, &binaries_keys)?;
    let halt_bundle = [RolloutHaltEntry {
        pack_id: "bundle-alpha".into(),
        version: "1.0.0".into(),
        reason: "halted".into(),
    }];
    check(
        matches!(
            verify_airgap_bundle(
                &mut trust,
                &airgap_chain,
                &AirgapBundlePayload {
                    envelope: &ok_env,
                    artifacts: &artifacts,
                },
                &approval,
                &halt_bundle,
                &mut journal,
                now,
            ),
            Err(UpdateError::HaltedRelease(_))
        ),
        "bundle-level halt entry must refuse bundle verification",
    )?;
    verify_airgap_bundle(
        &mut trust,
        &airgap_chain,
        &AirgapBundlePayload {
            envelope: &ok_env,
            artifacts: &artifacts,
        },
        &approval,
        &[],
        &mut journal,
        now,
    )?;
    check(
        journal.role_versions.get(&TufRole::Timestamp) == Some(&7)
            && journal.role_versions.get(&TufRole::Snapshot) == Some(&6)
            && journal.role_versions.get(&TufRole::Targets) == Some(&5)
            && journal.bundle_epochs.contains_key("bundle-alpha"),
        "signed state journal must record per-role and per-bundle-epoch watermarks",
    )?;

    for bad in [
        "CON",
        "packs/nul.txt",
        "a/COM1/b",
        "LPT9.json",
        "foo.",
        "bar ",
    ] {
        check(
            !is_safe_relative_path(bad),
            &format!("path `{bad}` must be rejected"),
        )?;
    }
    Ok(())
}
