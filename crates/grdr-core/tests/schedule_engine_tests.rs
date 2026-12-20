// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Schedule-aware policy through the sans-IO engine: window verdicts, data-only edits, cache
//! expiry at window edges and replay from recorded timestamps (`D-05`, issue #647).

#[cfg(test)]
mod suite {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use grdr_core::policy::{
        DeterministicEntropy, Engine, EngineInput, EngineOutput, LayerRuleEntry, PolicyError,
        PolicyLayerSpec, ReplayAttemptRecord, RequestBuildOptions, ScheduleWindowCatalog,
        VerifiedBundle, essentials_pack, replay_pack_4bucket, replay_pack_4bucket_with_windows,
        replay_rule_with_windows,
    };
    use grdr_model::eval::ReplayBucket;
    use grdr_model::{
        ActionAttempt, ActionClass, ApprovalGrade, ControlPoint, IdentityMode, InstallProfile,
        LayerKind, Mode, PolicyPack, PolicyRule, RuleMatch, Verdict,
    };
    use jiff::Timestamp;

    const SNAP_KEY: [u8; 32] = [0x47; 32];
    const OUTSIDE_HOURS_OR_FROZEN: &str = "!context.schedule.window_tags.contains(\"business-hours\") || context.schedule.window_tags.contains(\"change-freeze\")";
    const MONDAY_10: &str = "2023-11-13T10:00:00Z";
    const MONDAY_20: &str = "2023-11-13T20:00:00Z";
    const SATURDAY_NOON: &str = "2023-11-18T12:00:00Z";
    const FROZEN_MONDAY_10: &str = "2023-11-20T10:00:00Z";
    const FREEZE_YAML: &str = "format: grdr.schedule-windows.v1\nwindows:\n  - name: change-freeze\n    kind: maintenance\n    ranges:\n      - from: \"2023-11-20T00:00:00Z\"\n        to: \"2023-11-21T00:00:00Z\"\n";

    fn at(rfc3339: &str) -> Timestamp {
        rfc3339.parse().expect("test timestamp")
    }

    fn yaml_layer(kind: LayerKind, yaml: &str) -> PolicyLayerSpec {
        PolicyLayerSpec {
            layer: kind,
            entries: Vec::<LayerRuleEntry>::new(),
            schedule_windows: ScheduleWindowCatalog::from_yaml(yaml)
                .expect("test catalogue")
                .into_windows(),
        }
    }

    fn hours_yaml(start: &str, end: &str) -> String {
        format!(
            "format: grdr.schedule-windows.v1\nwindows:\n  - name: business-hours\n    days: [mon, tue, wed, thu, fri]\n    start: \"{start}\"\n    end: \"{end}\"\n"
        )
    }

    fn schedule_rule(rule_id: &str, condition: &str) -> PolicyRule {
        PolicyRule {
            id: rule_id.into(),
            title: rule_id.into(),
            description: "Schedule gate".into(),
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
            cedar: Some(format!(
                "@id(\"{rule_id}\")\n@max_mode(\"Ask\")\n@min_grade(\"G1\")\n@approver(\"self\")\nforbid (principal is Grdr::Session, action == Grdr::Action::\"exec\", resource) when {{ {condition} }};"
            )),
        }
    }

    fn schedule_pack(rule_id: &str, condition: &str) -> PolicyPack {
        PolicyPack {
            id: "custom.schedule".into(),
            name: "Schedule gate".into(),
            description: String::new(),
            version: "1.0.0".into(),
            channel: "custom".into(),
            rules: vec![schedule_rule(rule_id, condition)],
            declared_reads: std::collections::BTreeSet::from(["context.schedule".into()]),
            key_id: None,
            signature: None,
        }
    }

    fn bundle(
        extra: Vec<PolicyPack>,
        layers: Vec<PolicyLayerSpec>,
    ) -> Result<VerifiedBundle, PolicyError> {
        let mut packs = vec![essentials_pack()];
        packs.extend(extra);
        let hash = VerifiedBundle::compute_bundle_hash(
            &packs,
            &layers,
            IdentityMode::Named,
            InstallProfile::Protected,
            false,
            ApprovalGrade::G2,
        );
        VerifiedBundle::new_verified(
            "bundle-647".into(),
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
    }

    fn engine(extra: Vec<PolicyPack>, layers: Vec<PolicyLayerSpec>) -> Engine {
        let loaded = bundle(extra, layers).expect("verified test bundle");
        Engine::load(loaded, SNAP_KEY, at(MONDAY_10)).expect("engine loads")
    }

    fn exec_attempt(id: &str, instant: Timestamp) -> ActionAttempt {
        ActionAttempt {
            id: id.into(),
            session_id: "sess-647".into(),
            device_id: "dev-647".into(),
            device_name: "host-647".into(),
            agent_name: "claude-code".into(),
            action_class: ActionClass::Exec,
            control_point: ControlPoint::McpBroker,
            target: "git status".into(),
            summary: "git status".into(),
            timestamp: instant,
            ..Default::default()
        }
    }

    fn step(engine: &mut Engine, id: &str, instant: &str) -> (Verdict, bool) {
        let now = at(instant);
        let mut entropy = DeterministicEntropy::from_seed_bytes(b"seed-647");
        let output = engine
            .step(
                EngineInput::Evaluate {
                    attempt: exec_attempt(id, now),
                    options: Box::new(RequestBuildOptions::default()),
                    host_deadline_ms: Some(15_000),
                },
                &mut entropy,
                now,
            )
            .expect("evaluation succeeds");
        let EngineOutput::Evaluated {
            receipt, cache_hit, ..
        } = output
        else {
            panic!("expected an evaluated output");
        };
        (receipt.verdict, cache_hit)
    }

    fn verdict_at(engine: &mut Engine, id: &str, instant: &str) -> Verdict {
        step(engine, id, instant).0
    }

    #[test]
    fn a_rule_gates_on_business_hours_and_change_freeze() {
        let mut gate = engine(
            vec![schedule_pack("sched.after-hours", OUTSIDE_HOURS_OR_FROZEN)],
            vec![yaml_layer(LayerKind::Org, FREEZE_YAML)],
        );
        let cases = [
            (MONDAY_10, Verdict::Allow),
            (MONDAY_20, Verdict::StepUp),
            (SATURDAY_NOON, Verdict::StepUp),
            (FROZEN_MONDAY_10, Verdict::StepUp),
        ];
        for (n, (instant, expected)) in cases.into_iter().enumerate() {
            assert_eq!(
                verdict_at(&mut gate, &format!("gate-{n}"), instant),
                expected,
                "{instant}"
            );
        }
    }

    #[test]
    fn editing_the_hours_in_data_flips_the_verdicts_without_a_code_change() {
        let rule = schedule_pack("sched.after-hours", OUTSIDE_HOURS_OR_FROZEN);
        let mut shipped = engine(vec![rule.clone()], Vec::new());
        assert_eq!(verdict_at(&mut shipped, "s-10", MONDAY_10), Verdict::Allow);
        assert_eq!(verdict_at(&mut shipped, "s-20", MONDAY_20), Verdict::StepUp);

        let evening = hours_yaml("19:00", "23:00");
        let mut edited = engine(vec![rule], vec![yaml_layer(LayerKind::Org, &evening)]);
        assert_eq!(verdict_at(&mut edited, "e-10", MONDAY_10), Verdict::StepUp);
        assert_eq!(verdict_at(&mut edited, "e-20", MONDAY_20), Verdict::Allow);
    }

    #[test]
    fn weekday_hour_and_maintenance_fields_are_readable_by_rules() {
        let conditions = [
            (
                "sched.weekend",
                "context.schedule.utc_weekday >= 6",
                SATURDAY_NOON,
                MONDAY_10,
            ),
            (
                "sched.night",
                "context.schedule.utc_hour >= 19",
                MONDAY_20,
                MONDAY_10,
            ),
            (
                "sched.freeze",
                "context.schedule.in_maintenance",
                FROZEN_MONDAY_10,
                MONDAY_10,
            ),
        ];
        for (rule_id, condition, hit, miss) in conditions {
            let mut gate = engine(
                vec![schedule_pack(rule_id, condition)],
                vec![yaml_layer(LayerKind::Org, FREEZE_YAML)],
            );
            assert_eq!(
                verdict_at(&mut gate, "hit", hit),
                Verdict::StepUp,
                "{rule_id}"
            );
            assert_eq!(
                verdict_at(&mut gate, "miss", miss),
                Verdict::Allow,
                "{rule_id}"
            );
        }
    }

    #[test]
    fn a_verdict_is_cached_only_until_the_next_window_edge() {
        let mut gate = engine(
            vec![schedule_pack("sched.after-hours", OUTSIDE_HOURS_OR_FROZEN)],
            Vec::new(),
        );
        assert_eq!(
            step(&mut gate, "edge", "2023-11-13T16:59:30Z"),
            (Verdict::Allow, false)
        );
        assert_eq!(
            step(&mut gate, "edge", "2023-11-13T16:59:45Z"),
            (Verdict::Allow, true)
        );
        assert_eq!(
            step(&mut gate, "edge", "2023-11-13T17:00:00Z"),
            (Verdict::StepUp, false)
        );
    }

    #[test]
    fn stepping_now_backwards_across_a_window_boundary_never_reuses_cached_allow() {
        let mut gate = engine(
            vec![schedule_pack("sched.after-hours", OUTSIDE_HOURS_OR_FROZEN)],
            Vec::new(),
        );
        assert_eq!(
            step(&mut gate, "back", "2023-11-13T09:00:10Z"),
            (Verdict::Allow, false)
        );
        assert_eq!(
            step(&mut gate, "back", "2023-11-13T08:59:50Z"),
            (Verdict::StepUp, false)
        );
    }

    #[test]
    fn a_verdict_that_ignores_the_schedule_keeps_its_full_cache_time() {
        let mut plain = engine(Vec::new(), Vec::new());
        assert_eq!(
            step(&mut plain, "plain", "2023-11-13T16:59:30Z"),
            (Verdict::Allow, false)
        );
        assert_eq!(
            step(&mut plain, "plain", "2023-11-13T17:00:10Z"),
            (Verdict::Allow, true)
        );
    }

    #[test]
    fn the_schedule_cannot_be_overridden_from_request_options() {
        let rule = schedule_pack("sched.after-hours", OUTSIDE_HOURS_OR_FROZEN);
        let mut gate = engine(vec![rule], Vec::new());
        let always_open = ScheduleWindowCatalog::from_yaml(&hours_yaml("00:00", "24:00"))
            .expect("test catalogue");
        let now = at(MONDAY_20);
        let mut entropy = DeterministicEntropy::from_seed_bytes(b"seed-647");
        let output = gate
            .step(
                EngineInput::Evaluate {
                    attempt: exec_attempt("spoof", now),
                    options: Box::new(RequestBuildOptions {
                        schedule_windows: Some(Arc::new(always_open)),
                        ..Default::default()
                    }),
                    host_deadline_ms: Some(15_000),
                },
                &mut entropy,
                now,
            )
            .expect("evaluation succeeds");
        let EngineOutput::Evaluated { receipt, .. } = output else {
            panic!("expected an evaluated output");
        };
        assert_eq!(receipt.verdict, Verdict::StepUp);
    }

    #[test]
    fn schedule_windows_are_part_of_the_signed_bundle_hash() {
        let layers = vec![yaml_layer(LayerKind::Org, FREEZE_YAML)];
        let packs = vec![essentials_pack()];
        let hash_with = |layers: &[PolicyLayerSpec]| {
            VerifiedBundle::compute_bundle_hash(
                &packs,
                layers,
                IdentityMode::Named,
                InstallProfile::Protected,
                false,
                ApprovalGrade::G2,
            )
        };
        assert_ne!(hash_with(&layers), hash_with(&[]));

        let stale_hash = hash_with(&[]);
        let tampered = VerifiedBundle::new_verified(
            "bundle-647".into(),
            stale_hash,
            "1.0.0".into(),
            packs,
            layers,
            IdentityMode::Named,
            InstallProfile::Protected,
            false,
            ApprovalGrade::G2,
            Vec::new(),
        );
        assert!(matches!(
            tampered,
            Err(PolicyError::ValidationFailed { .. })
        ));
    }

    #[test]
    fn a_user_layer_cannot_redefine_the_shipped_working_hours() {
        let hostile = yaml_layer(LayerKind::User, &hours_yaml("00:00", "24:00"));
        let loaded = bundle(Vec::new(), vec![hostile]).expect("hash covers the layer");
        assert!(matches!(
            Engine::load(loaded, SNAP_KEY, at(MONDAY_10)),
            Err(PolicyError::LayerViolation { .. })
        ));
    }

    fn replay_record(seq: u64, instant: &str) -> ReplayAttemptRecord {
        ReplayAttemptRecord {
            seq,
            attempt: exec_attempt(&format!("replay-{seq}"), at(instant)),
            absent_fields: BTreeSet::new(),
            pending_fields: BTreeSet::new(),
        }
    }

    #[test]
    fn replay_rebuilds_the_schedule_from_each_recorded_timestamp() {
        let rule = schedule_rule("sched.after-hours", OUTSIDE_HOURS_OR_FROZEN);
        let records = [
            replay_record(1, MONDAY_10),
            replay_record(2, MONDAY_20),
            replay_record(3, SATURDAY_NOON),
        ];
        let first = replay_pack_4bucket(&records, &rule, Mode::Ask, 7, 1).expect("replay");
        let again = replay_pack_4bucket(&records, &rule, Mode::Ask, 7, 1).expect("replay again");
        assert_eq!(first, again);
        assert_eq!(
            first.bucket_by_attempt_id["replay-1"],
            ReplayBucket::NotMatched
        );
        assert_eq!(
            first.bucket_by_attempt_id["replay-2"],
            ReplayBucket::Matched
        );
        assert_eq!(
            first.bucket_by_attempt_id["replay-3"],
            ReplayBucket::Matched
        );

        let evening = ScheduleWindowCatalog::from_yaml(&hours_yaml("19:00", "23:00"))
            .expect("test catalogue");
        let mut windows = grdr_core::policy::default_schedule_window_catalog()
            .expect("shipped catalogue")
            .clone()
            .into_windows();
        windows.retain(|w| w.name() != "business-hours");
        windows.extend(evening.into_windows());
        let edited = ScheduleWindowCatalog::from_windows(windows).expect("merged catalogue");
        let shifted = replay_pack_4bucket_with_windows(
            &records,
            &rule,
            Mode::Ask,
            7,
            1,
            Some(Arc::new(edited)),
        )
        .expect("replay with edited hours");
        assert_eq!(
            shifted.bucket_by_attempt_id["replay-1"],
            ReplayBucket::Matched
        );
        assert_eq!(
            shifted.bucket_by_attempt_id["replay-2"],
            ReplayBucket::NotMatched
        );

        let attempts = vec![
            exec_attempt("r-1", at(MONDAY_10)),
            exec_attempt("r-2", at(MONDAY_20)),
        ];
        let shifted_rule = replay_rule_with_windows(
            &attempts,
            &rule,
            Mode::Ask,
            Some(Arc::new(
                ScheduleWindowCatalog::from_yaml(&hours_yaml("19:00", "23:00"))
                    .expect("test catalogue"),
            )),
        );
        assert_eq!(shifted_rule.total_scanned, 2);
        assert_eq!(shifted_rule.matched, 1);
        assert_eq!(shifted_rule.would_ask, 1);
        assert_eq!(shifted_rule.not_matched, 1);
    }

    #[test]
    fn bundle_verification_rejects_excess_schedule_windows() {
        let limits = grdr_schema::limits::load_embedded_limits().expect("limits");
        let per_layer = limits.packs.schedule_windows_per_layer_max;
        let per_bundle = limits.packs.schedule_windows_per_bundle_max;
        let make_window = |name: String| {
            ScheduleWindowCatalog::from_yaml(&format!(
                "format: grdr.schedule-windows.v1\nwindows:\n  - name: {name}\n    days: [mon]\n    start: \"09:00\"\n    end: \"17:00\"\n"
            ))
            .expect("single window")
            .into_windows()
            .into_iter()
            .next()
            .expect("one window")
        };

        let too_many_in_layer = PolicyLayerSpec {
            layer: LayerKind::Org,
            entries: Vec::new(),
            schedule_windows: (0..=per_layer)
                .map(|i| make_window(format!("l-{i}")))
                .collect(),
        };
        assert!(matches!(
            bundle(Vec::new(), vec![too_many_in_layer]),
            Err(PolicyError::ValidationFailed { .. })
        ));

        let mut layers = Vec::new();
        let mut remaining = per_bundle.saturating_add(1);
        let mut layer_idx: usize = 0;
        while remaining > 0 {
            let take = remaining.min(per_layer);
            layers.push(PolicyLayerSpec {
                layer: LayerKind::Org,
                entries: Vec::new(),
                schedule_windows: (0..take)
                    .map(|i| make_window(format!("b-{layer_idx}-{i}")))
                    .collect(),
            });
            remaining = remaining.saturating_sub(take);
            layer_idx = layer_idx.saturating_add(1);
        }
        assert!(matches!(
            bundle(Vec::new(), layers),
            Err(PolicyError::ValidationFailed { .. })
        ));
    }
}
