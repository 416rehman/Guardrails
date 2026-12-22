// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt::Write as _;

use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;

use grdr_model::{LakeHealthStatus, ServerHealth};

use crate::store::AppState;

const EXPOSITION_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// One gauge in the Prometheus text exposition (design 20 section 13).
struct Gauge {
    name: &'static str,
    help: &'static str,
    value: String,
}

/// Self-observability metrics for the store and the trace lake. Values are aggregates over
/// every organisation, so no series carries an organisation label.
pub(crate) async fn metrics(State(state): State<AppState>) -> Response {
    let (status, lake) = state.health_snapshot(Timestamp::now().as_millisecond());
    let lake = lake.map(|report| report.status());
    let body = render(&gauges(status, lake.as_ref()));
    ([(CONTENT_TYPE, EXPOSITION_CONTENT_TYPE)], body).into_response()
}

fn gauges(status: ServerHealth, lake: Option<&LakeHealthStatus>) -> Vec<Gauge> {
    let mut out = vec![Gauge {
        name: "grdr_server_healthy",
        help: "1 when the server reports itself healthy, otherwise 0.",
        value: u8::from(status == ServerHealth::Healthy).to_string(),
    }];
    let Some(lake) = lake else {
        return out;
    };
    out.extend([
        Gauge {
            name: "grdr_server_lake_memtable_bytes",
            help: "Bytes of trace rows buffered in memory and not yet flushed.",
            value: lake.memtable_bytes.to_string(),
        },
        Gauge {
            name: "grdr_server_lake_memtable_budget_bytes",
            help: "Configured memtable budget from contracts/limits.toml.",
            value: lake.memtable_budget_bytes.to_string(),
        },
        Gauge {
            name: "grdr_server_store_flush_lag_seconds",
            help: "Age of the oldest buffered row that no flush has written yet.",
            value: ms_as_seconds(lake.flush_lag_ms),
        },
        Gauge {
            name: "grdr_server_store_pending_messages",
            help: "Acknowledged bus messages the store has not yet committed to the lake.",
            value: lake.store_pending_messages.to_string(),
        },
        Gauge {
            name: "grdr_server_store_cycle_failed",
            help: "1 when the last store pass failed, otherwise 0.",
            value: u8::from(lake.last_error_code.is_some()).to_string(),
        },
        Gauge {
            name: "grdr_server_lake_organisations_compacted",
            help: "Organisations whose compaction and retention ran since the server started.",
            value: lake.organisations_compacted.to_string(),
        },
    ]);
    if let Some(at) = lake.last_flush_at {
        out.push(Gauge {
            name: "grdr_server_lake_last_flush_timestamp_seconds",
            help: "Unix time of the last flush that wrote rows.",
            value: at.as_second().to_string(),
        });
    }
    if let Some(at) = lake.oldest_compaction_at {
        out.push(Gauge {
            name: "grdr_server_lake_oldest_compaction_timestamp_seconds",
            help: "Unix time of the least recent compaction among organisations that compacted.",
            value: at.as_second().to_string(),
        });
    }
    out
}

fn render(gauges: &[Gauge]) -> String {
    let mut body = String::new();
    for gauge in gauges {
        let _ = writeln!(body, "# HELP {} {}", gauge.name, gauge.help);
        let _ = writeln!(body, "# TYPE {} gauge", gauge.name);
        let _ = writeln!(body, "{} {}", gauge.name, gauge.value);
    }
    body
}

fn ms_as_seconds(ms: u64) -> String {
    let whole = ms.checked_div(1_000).unwrap_or(0);
    let frac = ms.checked_rem(1_000).unwrap_or(0);
    format!("{whole}.{frac:03}")
}

#[cfg(test)]
mod tests {
    use grdr_model::{LakeHealthStatus, ServerHealth};
    use jiff::Timestamp;

    use super::{gauges, ms_as_seconds, render};

    #[test]
    fn lake_gauges_render_in_text_exposition_without_organisation_labels() {
        let lake = LakeHealthStatus {
            memtable_bytes: 2_048,
            memtable_budget_bytes: 1_073_741_824,
            flush_lag_ms: 61_250,
            store_pending_messages: 7,
            last_flush_at: Some(Timestamp::from_second(1_767_225_600).unwrap()),
            oldest_compaction_at: None,
            organisations_compacted: 0,
            last_error_code: None,
        };
        let body = render(&gauges(ServerHealth::Healthy, Some(&lake)));
        assert!(body.contains("# TYPE grdr_server_lake_memtable_bytes gauge\n"));
        assert!(body.contains("grdr_server_lake_memtable_bytes 2048\n"));
        assert!(body.contains("grdr_server_store_flush_lag_seconds 61.250\n"));
        assert!(body.contains("grdr_server_store_pending_messages 7\n"));
        assert!(body.contains("grdr_server_lake_last_flush_timestamp_seconds 1767225600\n"));
        assert!(!body.contains("oldest_compaction"));
        assert!(!body.contains('{'));
    }

    #[test]
    fn memory_backend_reports_only_server_health() {
        let body = render(&gauges(ServerHealth::Degraded, None));
        assert_eq!(
            body,
            "# HELP grdr_server_healthy 1 when the server reports itself healthy, otherwise 0.\n\
             # TYPE grdr_server_healthy gauge\n\
             grdr_server_healthy 0\n"
        );
        assert_eq!(ms_as_seconds(5), "0.005");
    }
}
