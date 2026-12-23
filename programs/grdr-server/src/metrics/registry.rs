// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Every series the server exports, with the one method each part of the server records it by.

use std::time::Duration;

use axum::http::StatusCode;
use grdr_model::CodedError;
use grdr_schema::limits::ServerMetricsLimits;

use super::CODE_METRICS_SETUP;
use super::classes::RequestClasses;
use super::family::{CounterFamily, Dimension, FamilySnapshot, GaugeFamily, HistogramFamily};
use super::labels::{DenialReason, Label, Outcome, Plane, ProbePath, dimension};

pub(crate) struct Registry {
    classes: RequestClasses,
    requests: CounterFamily,
    request_seconds: HistogramFamily,
    auth_denials: CounterFamily,
    detect_events: CounterFamily,
    detect_findings: CounterFamily,
    detect_last_run: GaugeFamily,
    storage_up: GaugeFamily,
    probe_last_pass: GaugeFamily,
    probe_failures: CounterFamily,
    probe_alarm: GaugeFamily,
}

fn class_dimension(classes: &RequestClasses) -> Dimension {
    Dimension {
        label: "class",
        values: classes.names().to_vec(),
    }
}

/// Upper bounds in milliseconds: `first`, then each one `factor` times the last.
fn latency_bounds(limits: &ServerMetricsLimits) -> Result<Vec<u64>, CodedError> {
    let factor = u64::from(limits.latency_bucket_factor);
    let mut bound = u64::from(limits.latency_bucket_first_ms);
    let mut bounds = Vec::new();
    for _ in 0..limits.latency_bucket_count {
        bounds.push(bound);
        bound = bound.checked_mul(factor).ok_or_else(|| {
            CodedError::new(
                CODE_METRICS_SETUP,
                "The latency buckets of server.metrics overflow.",
                "Lower latency_bucket_factor or latency_bucket_count in contracts/limits.toml.",
            )
        })?;
    }
    Ok(bounds)
}

impl Registry {
    pub(crate) fn new(limits: &ServerMetricsLimits) -> Result<Self, CodedError> {
        let classes = RequestClasses::embedded(limits.max_request_classes)?;
        let plane_class = || vec![dimension::<Plane>("plane"), class_dimension(&classes)];
        let path = || vec![dimension::<ProbePath>("path")];
        Ok(Self {
            requests: CounterFamily::new(
                "grdr_server_requests_total",
                "Requests served, by listener plane, request class and outcome.",
                vec![
                    dimension::<Plane>("plane"),
                    class_dimension(&classes),
                    dimension::<Outcome>("outcome"),
                ],
            ),
            request_seconds: HistogramFamily::new(
                "grdr_server_request_duration_seconds",
                "Time to answer a request, by listener plane and request class.",
                plane_class(),
                latency_bounds(limits)?,
            ),
            auth_denials: CounterFamily::new(
                "grdr_server_auth_denials_total",
                "Requests refused for want of a valid sign-in, a permission or a rate allowance.",
                vec![
                    dimension::<Plane>("plane"),
                    dimension::<DenialReason>("reason"),
                ],
            ),
            detect_events: CounterFamily::new(
                "grdr_server_detect_events_total",
                "Actions the detection stage judged.",
                Vec::new(),
            ),
            detect_findings: CounterFamily::new(
                "grdr_server_detect_findings_total",
                "Findings the detection stage raised.",
                Vec::new(),
            ),
            detect_last_run: GaugeFamily::new(
                "grdr_server_detect_last_run_timestamp_seconds",
                "When the detection stage last judged a batch, in Unix seconds.",
                Vec::new(),
            ),
            storage_up: GaugeFamily::new(
                "grdr_server_storage_up",
                "1 when the server's store answered at the last scrape, 0 when it did not.",
                Vec::new(),
            ),
            probe_last_pass: GaugeFamily::new(
                "grdr_server_watchdog_last_pass_timestamp_seconds",
                "When the synthetic sensor last passed a path, in Unix seconds.",
                path(),
            ),
            probe_failures: CounterFamily::new(
                "grdr_server_watchdog_probe_failures_total",
                "Probes of the synthetic sensor that failed or ran out of time.",
                path(),
            ),
            probe_alarm: GaugeFamily::new(
                "grdr_server_watchdog_alarm",
                "1 while a path has gone without a passing probe for longer than the alarm window.",
                path(),
            ),
            classes,
        })
    }

    pub(crate) fn classes(&self) -> &RequestClasses {
        &self.classes
    }

    pub(crate) fn record_request(
        &self,
        plane: Plane,
        class: usize,
        status: StatusCode,
        elapsed: Duration,
    ) {
        let outcome = Outcome::of(status);
        let plane = plane.ordinal();
        self.requests.inc(&[plane, class, outcome.ordinal()]);
        self.request_seconds.observe(&[plane, class], elapsed);
        if let Some(reason) = outcome.denial() {
            self.auth_denials.inc(&[plane, reason.ordinal()]);
        }
    }

    pub(crate) fn record_detect(&self, events: usize, findings: usize, now_unix: u64) {
        self.detect_events
            .add(&[], u64::try_from(events).unwrap_or(u64::MAX));
        self.detect_findings
            .add(&[], u64::try_from(findings).unwrap_or(u64::MAX));
        self.detect_last_run.set(&[], now_unix);
    }

    pub(crate) fn set_storage_up(&self, up: bool) {
        self.storage_up.set(&[], u64::from(up));
    }

    pub(crate) fn probe_passed(&self, path: ProbePath, now_unix: u64) {
        self.probe_last_pass.set(&[path.ordinal()], now_unix);
    }

    pub(crate) fn probe_failed(&self, path: ProbePath) {
        self.probe_failures.inc(&[path.ordinal()]);
    }

    pub(crate) fn set_alarm(&self, path: ProbePath, raised: bool) {
        self.probe_alarm.set(&[path.ordinal()], u64::from(raised));
    }

    #[cfg(test)]
    pub(crate) fn alarm(&self, path: ProbePath) -> bool {
        self.probe_alarm.get(&[path.ordinal()]) == Some(1)
    }

    #[cfg(test)]
    pub(crate) fn probe_failure_count(&self, path: ProbePath) -> u64 {
        self.probe_failures.get(&[path.ordinal()]).unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn detect_events_total(&self) -> u64 {
        self.detect_events.get(&[]).unwrap_or(0)
    }

    pub(crate) fn snapshot(&self) -> Vec<FamilySnapshot> {
        vec![
            self.requests.snapshot(),
            self.request_seconds.snapshot(),
            self.auth_denials.snapshot(),
            self.detect_events.snapshot(),
            self.detect_findings.snapshot(),
            self.detect_last_run.snapshot(),
            self.storage_up.snapshot(),
            self.probe_last_pass.snapshot(),
            self.probe_failures.snapshot(),
            self.probe_alarm.snapshot(),
        ]
    }
}
