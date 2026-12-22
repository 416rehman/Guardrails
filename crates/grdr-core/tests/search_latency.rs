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
        let limits = load_embedded_limits().expect("embedded limits");
        let budget = Duration::from_millis(u64::from(limits.endpoint.latency_ms.hook_linux_p99));
        let now = Timestamp::UNIX_EPOCH;
        let packs = vec![canonical_essentials_pack().expect("canonical essentials")];

        let mut engine = Engine::load(sample_bundle(), [7u8; 32], now).expect("engine load");
        let mut entropy = CryptoEntropy;
        let opts = RequestBuildOptions {
            cwd: Some("/work/project".into()),
            ..RequestBuildOptions::default()
        };

        let warmup = engine
            .step(
                EngineInput::Evaluate {
                    attempt: grep_attempt("att-warm"),
                    options: Box::new(opts.clone()),
                    host_deadline_ms: None,
                },
                &mut entropy,
                now,
            )
            .expect("warmup");
        assert!(matches!(warmup, EngineOutput::Evaluated { .. }));

        let engine_start = Instant::now();
        let engine_out = engine
            .step(
                EngineInput::Evaluate {
                    attempt: grep_attempt("att-engine"),
                    options: Box::new(opts.clone()),
                    host_deadline_ms: None,
                },
                &mut entropy,
                now,
            )
            .expect("engine eval");
        let engine_elapsed = engine_start.elapsed();
        assert!(matches!(engine_out, EngineOutput::Evaluated { .. }));
        assert!(
            engine_elapsed < budget,
            "engine path took {engine_elapsed:?}, exceeding hook_linux_p99 budget {budget:?}"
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
        let stateless_start = Instant::now();
        let built = build_cedar_request_with_options(
            &grep_attempt("att-stateless"),
            &packs,
            &compiled.active_rules,
            &[],
            None,
            &opts,
            now,
        )
        .expect("build cedar request");
        let verdict = grdr_core::policy::resolve_verdict(
            &grep_attempt("att-stateless"),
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
        let stateless_elapsed = stateless_start.elapsed();
        assert!(built.effect_requests.len() <= 8);
        assert_eq!(verdict.verdict, grdr_model::Verdict::StepUp);
        assert!(
            stateless_elapsed < budget,
            "stateless path took {stateless_elapsed:?}, exceeding hook_linux_p99 budget {budget:?}"
        );
    }
}
