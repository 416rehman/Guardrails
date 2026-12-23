// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::process::ExitCode;
use std::sync::Arc;

use grdr_model::CodedError;
use grdr_server_config::BootConfig;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::error;

use crate::metrics::{self, OtlpExporter, Registry};
use crate::shutdown::Shutdown;
use crate::store::AppState;
use crate::targets::{Task, TaskStarter};
use crate::watchdog::{self, KnownBad, Schedule, Watchdog};

/// What the process reports about itself: the metrics registry, the optional OTLP push of it,
/// and the synthetic sensor that feeds it.
pub(super) struct Observability {
    pub(super) registry: &'static Registry,
    exporter: Option<OtlpExporter>,
    sensor: Watchdog,
}

/// The tasks `Observability::start` began, stopped once the listeners have drained.
pub(super) struct ObservabilityTasks(Vec<JoinHandle<()>>);

impl Observability {
    pub(super) fn prepare(state: &AppState, boot: &BootConfig) -> Result<Self, ExitCode> {
        let limits = &state.limits.server;
        let registry = metrics::init(&limits.metrics).map_err(refuse)?;
        let exporter =
            OtlpExporter::from_config(&boot.metrics, limits.metrics.otlp_export_interval_s)
                .map_err(refuse)?;
        let sequence = Arc::new(KnownBad::embedded().map_err(refuse)?);
        let sensor = Watchdog::new(
            watchdog::for_state(state, &sequence),
            Schedule::from_limits(&limits.watchdog),
            Instant::now(),
        );
        Ok(Self {
            registry,
            exporter,
            sensor,
        })
    }

    /// The sensor runs only where its target does; the push runs wherever it is configured, as
    /// the scrape listener does.
    pub(super) fn start(self, starter: &TaskStarter, shutdown: &Shutdown) -> ObservabilityTasks {
        let Self {
            registry,
            exporter,
            sensor,
        } = self;
        let sensor_task = starter.start(Task::SyntheticSensor, || {
            tokio::spawn(sensor.run(registry, shutdown.requested()))
        });
        let export_task =
            exporter.map(|exporter| tokio::spawn(exporter.run(registry, shutdown.requested())));
        ObservabilityTasks(sensor_task.into_iter().chain(export_task).collect())
    }
}

impl ObservabilityTasks {
    pub(super) fn stop(self) {
        for task in self.0 {
            task.abort();
        }
    }
}

fn refuse(err: CodedError) -> ExitCode {
    error!(code = %err.code, message = %err.message, next_step = %err.next_step, "Could not set up the server's own telemetry");
    ExitCode::FAILURE
}
