// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Duration;

use serde::Serialize;

pub const REPORT_SCHEMA: &str = "grdr.bench.report.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Suite {
    #[serde(rename = "S-02")]
    S02,
    #[serde(rename = "S-03")]
    S03,
    #[serde(rename = "S-24")]
    S24,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Milliseconds,
    Seconds,
    Count,
    Bytes,
    PerSecond,
}

/// One measured number and, where the design sets one, the budget it must stay within.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Metric {
    pub name: &'static str,
    pub unit: Unit,
    pub value: f64,
    pub budget: Option<f64>,
    pub within_budget: bool,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub suite: Suite,
    pub profile: &'static str,
    pub seed: u64,
    pub metrics: Vec<Metric>,
    pub within_budget: bool,
}

/// Latencies of one kind, summarised by nearest-rank percentiles.
#[derive(Debug, Default)]
pub struct Samples(Vec<Duration>);

impl Metric {
    /// A whole number as the report's float, saturating at what `u32` holds.
    pub fn counted(value: u64) -> f64 {
        f64::from(u32::try_from(value).unwrap_or(u32::MAX))
    }

    /// A count of what the run did, with no budget.
    pub fn count(name: &'static str, value: u64) -> Self {
        Self::observed(name, Unit::Count, Self::counted(value))
    }

    /// A number with no budget: a count of what the run did, or a rate to compare over time.
    pub fn observed(name: &'static str, unit: Unit, value: f64) -> Self {
        Self {
            name,
            unit,
            value,
            budget: None,
            within_budget: true,
        }
    }

    /// A number that must not exceed `budget`.
    pub fn at_most(name: &'static str, unit: Unit, value: f64, budget: f64) -> Self {
        Self {
            name,
            unit,
            value,
            budget: Some(budget),
            within_budget: value <= budget,
        }
    }
}

impl Report {
    pub fn new(suite: Suite, profile: &'static str, seed: u64, metrics: Vec<Metric>) -> Self {
        Self {
            schema: REPORT_SCHEMA,
            suite,
            profile,
            seed,
            within_budget: metrics.iter().all(|metric| metric.within_budget),
            metrics,
        }
    }

    pub fn metric(&self, name: &str) -> Option<&Metric> {
        self.metrics.iter().find(|metric| metric.name == name)
    }
}

impl Samples {
    pub fn push(&mut self, sample: Duration) {
        self.0.push(sample);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = Duration> + '_ {
        self.0.iter().copied()
    }

    /// The nearest-rank percentile `pct` (1 to 100) in milliseconds; zero without samples.
    pub fn percentile_ms(&self, pct: usize) -> f64 {
        let mut sorted = self.0.clone();
        sorted.sort();
        let rank = sorted.len().saturating_mul(pct).div_ceil(100).max(1);
        sorted
            .get(rank.saturating_sub(1))
            .map_or(0.0, |sample| sample.as_secs_f64() * 1_000.0)
    }
}
