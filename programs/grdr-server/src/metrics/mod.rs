// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The server's own metrics: one registry of closed-label series, pulled as Prometheus text on
//! the metrics listener and optionally pushed as OTLP (`docs/design/20` section 13, `20-O-1`).
//! No label holds request or tenant text (P8): each label value comes from a vocabulary this
//! process declares before the first request.

mod classes;
mod family;
mod labels;
mod layer;
mod otlp;
mod registry;
mod render;
mod scrape;
#[cfg(test)]
mod tests;

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use grdr_model::CodedError;
use grdr_schema::limits::ServerMetricsLimits;

pub(crate) use self::labels::{Label, Plane, ProbePath};
pub(crate) use self::layer::instrument;
pub(crate) use self::otlp::OtlpExporter;
pub(crate) use self::registry::Registry;
#[cfg(test)]
pub(crate) use self::scrape::metrics_router;
pub(crate) use self::scrape::{binding_for, handler_ids, serve};

/// A metrics registry, request class table or OTLP endpoint that could not be set up.
pub(crate) const CODE_METRICS_SETUP: &str = "GRDR-OBS-0001";
/// A probe path has gone without a passing probe for longer than the alarm window.
pub(crate) const CODE_WATCHDOG_ALARM: &str = "GRDR-OBS-0002";
/// A push of the metrics to the OTLP endpoint failed.
pub(crate) const CODE_OTLP_PUSH: &str = "GRDR-OBS-0003";

static REGISTRY: OnceLock<Registry> = OnceLock::new();

/// Builds the process-wide registry once; later calls return the same one.
pub(crate) fn init(limits: &ServerMetricsLimits) -> Result<&'static Registry, CodedError> {
    if let Some(registry) = REGISTRY.get() {
        return Ok(registry);
    }
    let registry = Registry::new(limits)?;
    Ok(REGISTRY.get_or_init(|| registry))
}

/// The process-wide registry, or `None` before `init`.
pub(crate) fn get() -> Option<&'static Registry> {
    REGISTRY.get()
}

pub(crate) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Counts one batch the detection stage judged.
pub(crate) fn record_detect(events: usize, findings: usize) {
    if let Some(registry) = get() {
        registry.record_detect(events, findings, unix_seconds());
    }
}

#[cfg(test)]
pub(crate) fn init_for_tests() -> &'static Registry {
    match init(&test_limits()) {
        Ok(registry) => registry,
        Err(err) => panic!("embedded metrics limits must build a registry: {err:?}"),
    }
}

#[cfg(test)]
pub(crate) fn test_limits() -> ServerMetricsLimits {
    grdr_schema::limits::load_embedded_limits()
        .map(|limits| limits.server.metrics)
        .unwrap_or_else(|err| panic!("embedded limits must load: {err}"))
}
