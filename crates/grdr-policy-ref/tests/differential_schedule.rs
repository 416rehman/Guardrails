// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Differential property tests: the integer-arithmetic reference and `grdr-core` derive the same
//! `ScheduleContext` and the same schedule-aware verdicts from a timestamp (issue #647, `D-05`).

#[cfg(test)]
mod suite {
    use std::collections::BTreeSet;

    use grdr_core::policy::{
        DeterministicEntropy, Engine, EngineInput, EngineOutput, PolicyLayerSpec,
        RequestBuildOptions, ScheduleWindowCatalog, VerifiedBundle, essentials_pack,
    };
    use grdr_model::{
        ActionAttempt, ActionClass, ApprovalGrade, ControlPoint, IdentityMode, InstallProfile,
        LayerKind, Mode, PolicyPack, PolicyRule, RuleMatch, Verdict,
    };
    use grdr_policy_ref::{RefWindow, RefWindowSpec, ref_schedule_context};
    use jiff::Timestamp;

    const DAY_NAMES: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
    const INSTANTS_PER_CASE: usize = 96;
    const CASES: usize = 40;
    const SPAN_SECONDS: u64 = 4 * 365 * 86_400;
    const BASE_SECONDS: i64 = 1_600_000_000;
    const ENGINE_CASES: usize = 12;
    const ENGINE_INSTANTS: usize = 8;

    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 24
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    struct Case {
        yaml: String,
        reference: Vec<RefWindow>,
    }

    fn clock(minute: i64) -> String {
        format!("{:02}:{:02}", minute / 60, minute % 60)
    }

    fn offset_text(offset_seconds: i64) -> String {
        let sign = if offset_seconds < 0 { '-' } else { '+' };
        let minutes = offset_seconds.abs() / 60;
        format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60)
    }

    fn random_case(rng: &mut Lcg, window_name: &str) -> Case {
        let offset_minutes = i64::try_from(rng.below(188)).unwrap() * 15 - 23 * 60;
        let offset_seconds = offset_minutes * 60;
        let mut days = BTreeSet::new();
        while days.is_empty() {
            for day in 1..=7u8 {
                if rng.below(2) == 0 {
                    days.insert(day);
                }
            }
        }
        let start = i64::try_from(rng.below(24 * 60)).unwrap();
        let mut end = i64::try_from(rng.below(24 * 60 + 1)).unwrap();
        if end == start {
            end = (start + 30) % (24 * 60);
        }
        let day_list: Vec<&str> = days
            .iter()
            .map(|day| DAY_NAMES[usize::from(*day) - 1])
            .collect();
        let from = BASE_SECONDS + i64::try_from(rng.below(SPAN_SECONDS)).unwrap();
        let to = from + 3_600 * (1 + i64::try_from(rng.below(72)).unwrap());
        let instant = |secs: i64| Timestamp::from_second(secs).unwrap().to_string();
        let yaml = format!(
            "format: grdr.schedule-windows.v1\nwindows:\n  - name: {window_name}\n    timezone: \"{}\"\n    days: [{}]\n    start: \"{}\"\n    end: \"{}\"\n  - name: change-freeze\n    kind: maintenance\n    ranges:\n      - from: \"{}\"\n        to: \"{}\"\n",
            offset_text(offset_seconds),
            day_list.join(", "),
            clock(start),
            clock(end),
            instant(from),
            instant(to),
        );
        let reference = vec![
            RefWindow {
                name: window_name.into(),
                spec: RefWindowSpec::Weekly {
                    offset_seconds,
                    days,
                    start_minute: start,
                    end_minute: end,
                },
            },
            RefWindow {
                name: "change-freeze".into(),
                spec: RefWindowSpec::Maintenance {
                    ranges: vec![(from, to)],
                },
            },
        ];
        Case { yaml, reference }
    }

    fn random_instant(rng: &mut Lcg, case: &Case) -> i64 {
        if rng.below(4) == 0
            && let Some(RefWindow {
                spec: RefWindowSpec::Maintenance { ranges },
                ..
            }) = case.reference.get(1)
            && let Some((from, to)) = ranges.first()
        {
            return from - 120
                + i64::try_from(rng.below(u64::try_from(to - from + 240).unwrap())).unwrap();
        }
        BASE_SECONDS + i64::try_from(rng.below(SPAN_SECONDS)).unwrap()
    }

    #[test]
    fn core_and_reference_agree_on_the_schedule_context_for_random_windows() {
        let mut rng = Lcg(0x5EED_0647);
        for case_index in 0..CASES {
            let case = random_case(&mut rng, "business-hours");
            let catalog =
                ScheduleWindowCatalog::from_yaml(&case.yaml).expect("generated catalogue");
            for _ in 0..INSTANTS_PER_CASE {
                let seconds = random_instant(&mut rng, &case);
                let core = catalog.context_at(Timestamp::from_second(seconds).unwrap());
                let reference = ref_schedule_context(&case.reference, seconds);
                assert_eq!(
                    core.window_tags, reference.window_tags,
                    "tags, case {case_index} at {seconds}\n{}",
                    case.yaml
                );
                assert_eq!(core.utc_hour, reference.utc_hour, "hour, case {case_index}");
                assert_eq!(
                    core.utc_weekday, reference.utc_weekday,
                    "weekday, case {case_index}"
                );
                assert_eq!(
                    core.in_maintenance, reference.in_maintenance,
                    "maintenance, case {case_index} at {seconds}"
                );
            }
        }
    }

    fn gate_pack() -> PolicyPack {
        PolicyPack {
        id: "custom.schedule".into(),
        name: "Schedule gate".into(),
        description: String::new(),
        version: "1.0.0".into(),
        channel: "custom".into(),
        rules: vec![PolicyRule {
            id: "sched.gate".into(),
            title: "Schedule gate".into(),
            description: String::new(),
            mode: Mode::Ask,
            min_grade: ApprovalGrade::G1,
            enabled: true,
            locked: false,
            matcher: RuleMatch {
                action_classes: Vec::new(),
                target_prefixes: Vec::new(),
                target_contains: Vec::new(),
                agents: Vec::new(),
            },
            hits: 0,
            would_ask_hits: 0,
            would_block_hits: 0,
            reason_template: "Outside the allowed schedule.".into(),
            cedar: Some("@id(\"sched.gate\")\n@max_mode(\"Ask\")\n@min_grade(\"G1\")\n@approver(\"self\")\nforbid (principal is Grdr::Session, action == Grdr::Action::\"exec\", resource) when { !context.schedule.window_tags.contains(\"business-hours\") || context.schedule.window_tags.contains(\"change-freeze\") };".into()),
        }],
        key_id: None,
        signature: None,
        declared_reads: std::collections::BTreeSet::from(["context.schedule".into()]),
    }
    }

    fn engine_for(case: &Case) -> Engine {
        let layer = PolicyLayerSpec {
            layer: LayerKind::Org,
            entries: Vec::new(),
            schedule_windows: ScheduleWindowCatalog::from_yaml(&case.yaml)
                .expect("generated catalogue")
                .into_windows(),
        };
        let packs = vec![essentials_pack(), gate_pack()];
        let layers = vec![layer];
        let hash = VerifiedBundle::compute_bundle_hash(
            &packs,
            &layers,
            IdentityMode::Named,
            InstallProfile::Protected,
            false,
            ApprovalGrade::G2,
        );
        let bundle = VerifiedBundle::new_verified(
            "bundle-diff-647".into(),
            hash,
            "1.0.0".into(),
            packs,
            layers,
            IdentityMode::Named,
            InstallProfile::Protected,
            false,
            ApprovalGrade::G2,
            Vec::new(),
        )
        .expect("verified bundle");
        Engine::load(
            bundle,
            [0x31; 32],
            Timestamp::from_second(BASE_SECONDS).unwrap(),
        )
        .expect("engine loads")
    }

    #[test]
    fn engine_verdicts_follow_the_reference_schedule_for_random_windows() {
        let mut rng = Lcg(0xD1FF_0647);
        for case_index in 0..ENGINE_CASES {
            let case = random_case(&mut rng, "business-hours");
            let mut engine = engine_for(&case);
            for instant_index in 0..ENGINE_INSTANTS {
                let seconds = random_instant(&mut rng, &case);
                let now = Timestamp::from_second(seconds).unwrap();
                let reference = ref_schedule_context(&case.reference, seconds);
                let expected = if reference.window_tags.contains("business-hours")
                    && !reference.window_tags.contains("change-freeze")
                {
                    Verdict::Allow
                } else {
                    Verdict::StepUp
                };
                let mut entropy = DeterministicEntropy::from_seed_bytes(b"seed-diff-647");
                let output = engine
                    .step(
                        EngineInput::Evaluate {
                            attempt: ActionAttempt {
                                id: format!("diff-{case_index}-{instant_index}"),
                                session_id: "sess-diff".into(),
                                device_id: "dev-diff".into(),
                                device_name: "host-diff".into(),
                                agent_name: "claude-code".into(),
                                action_class: ActionClass::Exec,
                                control_point: ControlPoint::McpBroker,
                                target: "git status".into(),
                                summary: "git status".into(),
                                timestamp: now,
                                ..Default::default()
                            },
                            options: Box::new(RequestBuildOptions::default()),
                            host_deadline_ms: Some(15_000),
                        },
                        &mut entropy,
                        now,
                    )
                    .expect("evaluation succeeds");
                let EngineOutput::Evaluated { receipt, .. } = output else {
                    panic!("expected an evaluated output");
                };
                assert_eq!(
                    receipt.verdict, expected,
                    "case {case_index} at {seconds}\n{}",
                    case.yaml
                );
            }
        }
    }
}
