// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::path::Path;

use grdr_bench::cell;
use grdr_bench::profile::{Plan, ProfileName};
use grdr_bench::report::Suite;

/// S-24 against the server this package builds: it starts it on loopback, offers decisions,
/// opens connections and holds Tier 2 busy, then reports what one cell sustained.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bench_s24_cell_smoke_reports_every_measure() {
    let plan = Plan::load(ProfileName::Smoke).expect("the shipped smoke profile loads");
    let report = cell::run(&plan, Path::new(env!("CARGO_BIN_EXE_grdr-server")))
        .await
        .expect("the cell benchmark runs");
    assert_eq!(report.suite, Suite::S24);
    for name in [
        "decisions_per_second_sustained",
        "decisions_per_second_burst",
        "connections_per_second",
        "tier0_idle_p99_ms",
        "tier0_p99_ms_while_tier2_saturated",
    ] {
        assert!(report.metric(name).is_some(), "{name} is missing");
    }
    let sustained = report
        .metric("decisions_per_second_sustained")
        .map(|m| m.value);
    assert!(
        sustained.is_some_and(|rate| rate > 0.0),
        "no decision was answered: {sustained:?}"
    );
    let saturated = report
        .metric("tier0_p99_ms_while_tier2_saturated")
        .expect("metric");
    assert_eq!(
        saturated.budget,
        Some(f64::from(plan.limits.server.tiers.tier0.p99_ms))
    );
    // The decision handler still reads the shared store (#1225), so this run reports the budget
    // without enforcing it; `tier_isolation_tests` enforces it for a handler that holds no port.
}
