// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_bench::profile::{Plan, ProfileName};
use grdr_bench::report::{Metric, REPORT_SCHEMA, Report, Samples, Suite, Unit};
use grdr_bench::workload::{Rng, batch_sizes};
use grdr_bench::{bus, lake};

macro_rules! smoke_plan {
    () => {
        Plan::load(ProfileName::Smoke).expect("the shipped smoke profile loads")
    };
}

fn counts(report: &Report) -> Vec<(&'static str, f64)> {
    report
        .metrics
        .iter()
        .filter(|metric| metric.budget.is_none())
        .map(|metric| (metric.name, metric.value))
        .collect()
}

fn within_budget(report: &Report) {
    assert_nothing_over(report, |_| true);
}

/// The lake budgets of the design describe an optimised build; `cargo test` runs an unoptimised
/// one several times slower, so latency budgets are enforced by `grdr-bench s02 --check` and
/// only the counted budgets are enforced here.
fn within_counted_budgets(report: &Report) {
    assert_nothing_over(report, |metric| {
        !matches!(metric.unit, Unit::Milliseconds | Unit::Seconds)
    });
}

fn assert_nothing_over(report: &Report, enforced: impl Fn(&Metric) -> bool) {
    let over: Vec<_> = report
        .metrics
        .iter()
        .filter(|metric| enforced(metric) && !metric.within_budget)
        .map(|metric| (metric.name, metric.value, metric.budget))
        .collect();
    assert!(over.is_empty(), "over budget: {over:?}");
}

#[test]
fn bench_profiles_come_from_the_limits_and_full_is_larger() {
    let smoke = smoke_plan!();
    let full = Plan::load(ProfileName::Full).expect("full profile");
    assert!(smoke.events_total() > 0);
    assert!(full.events_total() > smoke.events_total());
    assert_eq!(smoke.scale.seed, full.scale.seed);
}

#[test]
fn bench_workload_is_the_same_for_the_same_seed() {
    let draw = |seed| {
        let mut rng = Rng::new(seed);
        (0..8).map(|_| rng.below(1_000)).collect::<Vec<_>>()
    };
    assert_eq!(draw(640), draw(640));
    assert_ne!(draw(640), draw(641));
    assert_eq!(
        batch_sizes(110, 25).collect::<Vec<_>>(),
        [25, 25, 25, 25, 10]
    );
    assert_eq!(batch_sizes(0, 25).count(), 0);
}

#[test]
fn bench_percentiles_use_the_nearest_rank() {
    let mut samples = Samples::default();
    for millis in 1..=100_u64 {
        samples.push(std::time::Duration::from_millis(millis));
    }
    assert!((samples.percentile_ms(95) - 95.0).abs() < 0.5);
    assert!((samples.percentile_ms(99) - 99.0).abs() < 0.5);
    assert_eq!(Samples::default().percentile_ms(99), 0.0);
}

#[test]
fn bench_s02_lake_smoke_reports_every_measure_within_counted_budgets() {
    let plan = smoke_plan!();
    let report = lake::run(&plan).expect("the lake benchmark runs");
    assert_eq!(report.schema, REPORT_SCHEMA);
    assert_eq!(report.suite, Suite::S02);
    for name in [
        "events_written",
        "commit_p99_ms",
        "freshness_p99_ms",
        "timeline_p95_ms",
        "aggregation_ms",
        "objects_per_organisation_day",
        "puts_per_organisation_day",
    ] {
        assert!(report.metric(name).is_some(), "{name} is missing");
    }
    let written = report.metric("events_written").map(|m| m.value);
    assert_eq!(
        written,
        Some(f64::from(
            u32::try_from(plan.events_total()).expect("small")
        ))
    );
    within_counted_budgets(&report);
}

#[test]
fn bench_s02_lake_smoke_is_deterministic() {
    let plan = smoke_plan!();
    let first = lake::run(&plan).expect("first run");
    let second = lake::run(&plan).expect("second run");
    assert_eq!(counts(&first), counts(&second));
}

#[test]
fn bench_s03_bus_smoke_loses_nothing_across_the_failover() {
    let plan = smoke_plan!();
    let report = bus::run(&plan).expect("the bus benchmark runs");
    assert_eq!(report.suite, Suite::S03);
    for name in [
        "events_sent",
        "ack_p99_ms",
        "detection_lag_p99_ms",
        "log_bytes_per_event",
        "acknowledged_loss",
        "unseen_by_consumer",
    ] {
        assert!(report.metric(name).is_some(), "{name} is missing");
    }
    assert_eq!(
        report.metric("acknowledged_loss").map(|m| m.value),
        Some(0.0)
    );
    assert_eq!(
        report.metric("unseen_by_consumer").map(|m| m.value),
        Some(0.0)
    );
    within_budget(&report);
}

#[test]
fn bench_s03_bus_smoke_is_deterministic() {
    let plan = smoke_plan!();
    let first = bus::run(&plan).expect("first run");
    let second = bus::run(&plan).expect("second run");
    assert_eq!(counts(&first), counts(&second));
}

#[test]
fn bench_report_serialises_to_the_documented_json() {
    let plan = smoke_plan!();
    let report = bus::run(&plan).expect("the bus benchmark runs");
    let json: serde_json::Value = serde_json::to_value(&report).expect("json");
    assert_eq!(json["schema"], REPORT_SCHEMA);
    assert_eq!(json["suite"], "S-03");
    assert_eq!(json["profile"], "smoke");
    assert!(
        json["metrics"]
            .as_array()
            .is_some_and(|metrics| !metrics.is_empty())
    );
    assert!(json["within_budget"].is_boolean());
}
