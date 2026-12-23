// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Running the server once every listener is bound: the Console, the Operator Plane, the
//! status and metrics listeners, and the tasks that watch the server beside them.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use grdr_server_config::BootConfig;
use tokio::time::Instant;
use tracing::{error, info};

use crate::listeners::{self, BoundListeners};
use crate::metrics::{self, OtlpExporter, Plane};
use crate::shutdown::Shutdown;
use crate::store::AppState;
use crate::tls_listener::Transport;
use crate::watchdog::{self, KnownBad, Schedule, Watchdog};

/// A plane's transport and router, served on the listener `BoundListeners` holds for it.
pub(crate) struct ServedPlane {
    pub(crate) transport: Transport,
    pub(crate) router: Router,
}

/// Serves until a stop signal, then drains. The exit code is the process's.
pub(crate) async fn run(
    state: AppState,
    boot: &BootConfig,
    bound: BoundListeners,
    console: ServedPlane,
    operator: ServedPlane,
) -> ExitCode {
    let registry = match metrics::init(&state.limits.server.metrics) {
        Ok(registry) => registry,
        Err(err) => {
            error!(code = %err.code, message = %err.message, next_step = %err.next_step, "Could not set up the metrics registry");
            return ExitCode::FAILURE;
        }
    };
    let exporter = match OtlpExporter::from_config(
        &boot.metrics,
        state.limits.server.metrics.otlp_export_interval_s,
    ) {
        Ok(exporter) => exporter,
        Err(err) => {
            error!(code = %err.code, message = %err.message, next_step = %err.next_step, "Could not set up the OTLP metrics export");
            return ExitCode::FAILURE;
        }
    };
    let sequence = match KnownBad::embedded() {
        Ok(sequence) => Arc::new(sequence),
        Err(err) => {
            error!(code = %err.code, message = %err.message, next_step = %err.next_step, "Could not load the synthetic sensor's sequence");
            return ExitCode::FAILURE;
        }
    };
    let sensor = Watchdog::new(
        watchdog::for_state(&state, &sequence),
        Schedule::from_limits(&state.limits.server.watchdog),
        Instant::now(),
    );

    let shutdown = Shutdown::new();
    let BoundListeners {
        console: console_listener,
        operator: operator_listener,
        management,
        metrics: metrics_listener,
    } = bound;
    // The sensor and the export run on worker threads: their first pass is as deep as a request,
    // and the main thread's stack is smaller.
    let sensor_task = tokio::spawn(sensor.run(registry, shutdown.requested()));
    let export_task = tokio::spawn(export(exporter, registry, shutdown.requested()));
    // Boxed so the join holds pointers: the listeners' state would overflow the main thread's
    // stack in a debug build.
    let servers = async {
        tokio::try_join!(
            Box::pin(console.transport.serve(
                console_listener,
                metrics::instrument(console.router, Plane::Console, registry),
                "console",
                shutdown.requested()
            )),
            Box::pin(operator.transport.serve(
                operator_listener,
                metrics::instrument(operator.router, Plane::Operator, registry),
                "operator",
                shutdown.requested()
            )),
            Box::pin(listeners::serve_management(
                management,
                state.clone(),
                shutdown.requested()
            )),
            Box::pin(metrics::serve(
                metrics_listener,
                state.clone(),
                shutdown.requested()
            )),
        )
    };
    let drain = Duration::from_millis(state.limits.server.rest.shutdown_drain_ms);
    let served = shutdown.serve(servers, drain).await;
    sensor_task.abort();
    export_task.abort();
    if let Err(err) = served {
        error!(error = %err, "Server terminated unexpectedly");
        return ExitCode::FAILURE;
    }
    info!("Server stopped");
    ExitCode::SUCCESS
}

async fn export(
    exporter: Option<OtlpExporter>,
    registry: &'static metrics::Registry,
    stop: impl std::future::Future<Output = ()> + Send,
) {
    match exporter {
        Some(exporter) => exporter.run(registry, stop).await,
        None => stop.await,
    }
}
