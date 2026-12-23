// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[cfg(test)]
mod suite {
    use std::time::{Duration, Instant};

    use grdr_core::policy::{
        CompileOptions, CryptoEntropy, Engine, EngineInput, EngineOutput, RequestBuildOptions,
        VerifiedBundle, build_cedar_request_with_options, canonical_essentials_pack,
        compile_packs_with_options, control_point_caps_without_hold,
    };
    use grdr_model::{
        ActionAttempt, ActionClass, ApprovalGrade, BoundaryObserver, ControlPoint, IdentityMode,
        InstallProfile, KillSwitchState,
    };
    use grdr_schema::limits::load_embedded_limits;
    use jiff::Timestamp;

    const WARMUP_RUNS: usize = 10;
    const SAMPLE_COUNT: usize = 100;
    // The median: a shared CI runner preempts a few samples in a hundred, and a change
    // that slows every evaluation past the budget still moves it.
    const PERCENTILE: usize = 50;

    fn host_hook_p99_budget() -> (&'static str, Duration) {
        let latency = load_embedded_limits()
            .expect("embedded limits")
            .endpoint
            .latency_ms;
        let (name, millis) = if cfg!(target_os = "macos") {
            ("hook_macos_p99", latency.hook_macos_p99)
        } else if cfg!(target_os = "windows") {
            ("hook_windows_p99", latency.hook_windows_p99)
        } else {
            ("hook_linux_p99", latency.hook_linux_p99)
        };
        (name, Duration::from_millis(u64::from(millis)))
    }

    fn nearest_rank_percentile(samples: &mut [Duration], percentile: usize) -> Duration {
        samples.sort_unstable();
        let rank = samples
            .len()
            .saturating_mul(percentile)
            .div_ceil(100)
            .max(1);
        *samples
            .get(rank.saturating_sub(1))
            .expect("rank lies within a non-empty sample set")
    }

    fn sampled_median(mut run: impl FnMut(usize)) -> Duration {
        for index in 0..WARMUP_RUNS {
            run(index);
        }
        let mut samples = Vec::with_capacity(SAMPLE_COUNT);
        for index in WARMUP_RUNS..WARMUP_RUNS.saturating_add(SAMPLE_COUNT) {
            let start = Instant::now();
            run(index);
            samples.push(start.elapsed());
        }
        nearest_rank_percentile(&mut samples, PERCENTILE)
    }

    fn sample_bundle() -> VerifiedBundle {
        let packs = vec![canonical_essentials_pack().expect("canonical essentials")];
        let hash = VerifiedBundle::compute_bundle_hash(
            &packs,
            &[],
            IdentityMode::Named,
            InstallProfile::User,
            false,
            ApprovalGrade::G2,
        );
        VerifiedBundle::new_verified(
            "latency-bundle".into(),
            hash,
            "1".into(),
            packs,
            Vec::new(),
            IdentityMode::Named,
            InstallProfile::User,
            false,
            ApprovalGrade::G2,
            Vec::new(),
        )
        .expect("verified bundle")
    }

    fn grep_attempt(id: &str) -> ActionAttempt {
        ActionAttempt {
            id: id.into(),
            session_id: "sess-lat".into(),
            device_id: "dev-lat".into(),
            device_name: "host".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::Hook,
            target: "grep -r token /work/project".into(),
            summary: "Bash".into(),
            timestamp: Timestamp::UNIX_EPOCH,
            ..ActionAttempt::default()
        }
    }

    #[test]
    fn recursive_project_search_stays_within_hook_latency_budget() {
        let (budget_name, budget) = host_hook_p99_budget();
        let now = Timestamp::UNIX_EPOCH;
        let packs = vec![canonical_essentials_pack().expect("canonical essentials")];

        let mut engine = Engine::load(sample_bundle(), [7u8; 32], now).expect("engine load");
        let mut entropy = CryptoEntropy;
        let opts = RequestBuildOptions {
            cwd: Some("/work/project".into()),
            ..RequestBuildOptions::default()
        };

        let engine_median = sampled_median(|index| {
            let output = engine
                .step(
                    EngineInput::Evaluate {
                        attempt: grep_attempt(&format!("att-engine-{index}")),
                        options: Box::new(opts.clone()),
                        host_deadline_ms: None,
                    },
                    &mut entropy,
                    now,
                )
                .expect("engine eval");
            assert!(matches!(output, EngineOutput::Evaluated { .. }));
        });
        assert!(
            engine_median < budget,
            "engine path median was {engine_median:?}, exceeding {budget_name} budget {budget:?}"
        );

        let compiled = compile_packs_with_options(
            &packs,
            &KillSwitchState::Inactive,
            "sess-lat",
            "dev-lat",
            &CompileOptions::default(),
            now,
        )
        .expect("compile once");
        let stateless_median = sampled_median(|index| {
            let attempt = grep_attempt(&format!("att-stateless-{index}"));
            let built = build_cedar_request_with_options(
                &attempt,
                &packs,
                &compiled.active_rules,
                &[],
                None,
                &opts,
                now,
            )
            .expect("build cedar request");
            let verdict = grdr_core::policy::resolve_verdict(
                &attempt,
                &compiled,
                &built,
                &grdr_core::policy::VerdictEvalConfig {
                    host_profile: InstallProfile::User,
                    device_max_grade: ApprovalGrade::G2,
                    timelock_enabled: false,
                    observer: BoundaryObserver::None,
                    caps: control_point_caps_without_hold(ControlPoint::Hook),
                    modify_attempts: 0,
                },
                &mut entropy,
            )
            .expect("resolve verdict");
            assert!(built.effect_requests.len() <= 8);
            assert_eq!(verdict.verdict, grdr_model::Verdict::StepUp);
        });
        assert!(
            stateless_median < budget,
            "stateless path median was {stateless_median:?}, exceeding {budget_name} budget {budget:?}"
        );
    }

    #[test]
    fn a_few_slow_samples_do_not_move_the_median() {
        let mut samples = vec![Duration::from_millis(1); SAMPLE_COUNT];
        for sample in samples.iter_mut().take(10) {
            *sample = Duration::from_secs(1);
        }
        assert_eq!(
            nearest_rank_percentile(&mut samples, PERCENTILE),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn uniformly_slow_samples_exceed_the_budget() {
        let (_, budget) = host_hook_p99_budget();
        let mut samples = vec![budget.saturating_add(Duration::from_millis(1)); SAMPLE_COUNT];
        assert!(nearest_rank_percentile(&mut samples, PERCENTILE) > budget);
    }

    #[test]
    fn half_the_samples_slow_move_the_median() {
        let mut samples = vec![Duration::from_millis(1); SAMPLE_COUNT];
        for sample in samples
            .iter_mut()
            .take(SAMPLE_COUNT.div_ceil(2).saturating_add(1))
        {
            *sample = Duration::from_secs(1);
        }
        assert_eq!(
            nearest_rank_percentile(&mut samples, PERCENTILE),
            Duration::from_secs(1)
        );
    }
}
