// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Optional push of the metrics to an OpenTelemetry collector over OTLP/HTTP with JSON bodies.
//! It reads the same registry snapshot as the scrape, so the two cannot disagree, and it sends
//! through the egress policy like every other outbound call (P16).

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use grdr_egress::{EgressPolicy, HttpRequest, OrgEgressSettings, send};
use grdr_model::CodedError;
use grdr_server_config::MetricsConfig;
use serde::Serialize;
use tracing::warn;
use url::Url;

use super::family::{
    FamilySnapshot, HistogramPoint, Kind, Point, PointValue, micros_text, seconds_text,
};
use super::registry::Registry;
use super::{CODE_METRICS_SETUP, CODE_OTLP_PUSH, unix_seconds};

const METRICS_PATH: &str = "v1/metrics";
const JSON: &str = "application/json";
const SERVICE_NAME: &str = env!("CARGO_PKG_NAME");
const NANOS_PER_SECOND: u64 = 1_000_000_000;
/// OTLP `AggregationTemporality::CUMULATIVE`.
const CUMULATIVE: u8 = 2;

pub(crate) struct OtlpExporter {
    url: String,
    policy: EgressPolicy,
    interval: Duration,
    started_nanos: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportRequest {
    resource_metrics: Vec<ResourceMetrics>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResourceMetrics {
    resource: Resource,
    scope_metrics: Vec<ScopeMetrics>,
}

#[derive(Serialize)]
struct Resource {
    attributes: Vec<Attribute>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScopeMetrics {
    scope: Scope,
    metrics: Vec<Metric>,
}

#[derive(Serialize)]
struct Scope {
    name: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Attribute {
    key: String,
    value: AttributeValue,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AttributeValue {
    string_value: String,
}

#[derive(Serialize)]
struct Metric {
    name: &'static str,
    description: &'static str,
    #[serde(flatten)]
    data: MetricData,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum MetricData {
    Sum(Sum),
    Gauge(Gauge),
    Histogram(Histogram),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Sum {
    aggregation_temporality: u8,
    is_monotonic: bool,
    data_points: Vec<NumberPoint>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Gauge {
    data_points: Vec<NumberPoint>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Histogram {
    aggregation_temporality: u8,
    data_points: Vec<HistogramDataPoint>,
}

/// Integers are strings in OTLP's JSON mapping of 64-bit values.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NumberPoint {
    attributes: Vec<Attribute>,
    start_time_unix_nano: String,
    time_unix_nano: String,
    as_int: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistogramDataPoint {
    attributes: Vec<Attribute>,
    start_time_unix_nano: String,
    time_unix_nano: String,
    count: String,
    sum: f64,
    bucket_counts: Vec<String>,
    explicit_bounds: Vec<f64>,
}

fn setup_error(message: String) -> CodedError {
    CodedError::new(
        CODE_METRICS_SETUP,
        message,
        "Fix server.metrics.otlp_endpoint and server.metrics.otlp_allowed_internal_ranges in the boot configuration.",
    )
}

impl OtlpExporter {
    /// The exporter the boot configuration asks for; `None` when no endpoint is set.
    pub(crate) fn from_config(
        config: &MetricsConfig,
        interval_secs: u64,
    ) -> Result<Option<Self>, CodedError> {
        let Some(endpoint) = config.otlp_endpoint.as_deref() else {
            return Ok(None);
        };
        let settings = OrgEgressSettings {
            allowed_internal_ranges: config.otlp_allowed_internal_ranges.clone(),
            ..OrgEgressSettings::default()
        };
        let policy = EgressPolicy::for_org(&settings)
            .map_err(|err| setup_error(format!("the OTLP egress settings are invalid: {err}")))?;
        Ok(Some(Self {
            url: signal_url(endpoint)?,
            policy,
            interval: Duration::from_secs(interval_secs),
            started_nanos: unix_seconds().saturating_mul(NANOS_PER_SECOND),
        }))
    }

    /// Pushes a snapshot every interval until `stop`; a failed push is logged and the next
    /// interval's cumulative values carry what it missed.
    pub(crate) async fn run(
        self,
        registry: &'static Registry,
        stop: impl Future<Output = ()> + Send,
    ) {
        tokio::pin!(stop);
        let mut ticker = tokio::time::interval(self.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = &mut stop => return,
                _ = ticker.tick() => {}
            }
            if let Err(reason) = self.push(&registry.snapshot()).await {
                warn!(code = CODE_OTLP_PUSH, reason = %reason, "Could not push metrics to the OTLP endpoint");
            }
        }
    }

    async fn push(&self, families: &[FamilySnapshot]) -> Result<(), String> {
        let body = encode(families, self.started_nanos, now_nanos()).map_err(|e| e.to_string())?;
        let request = HttpRequest {
            method: "POST".to_owned(),
            url: self.url.clone(),
            content_type: JSON.to_owned(),
            headers: BTreeMap::new(),
            body,
        };
        let response = send(&request, &self.policy)
            .await
            .map_err(|err| err.to_string())?;
        if (200..300).contains(&response.http_status) {
            return Ok(());
        }
        Err(format!(
            "the endpoint answered HTTP {}",
            response.http_status
        ))
    }
}

/// OTLP/HTTP appends the signal path to the endpoint it is given.
fn signal_url(endpoint: &str) -> Result<String, CodedError> {
    let mut url = Url::parse(endpoint)
        .map_err(|_| setup_error("server.metrics.otlp_endpoint is not a URL".to_owned()))?;
    if !url.path().ends_with('/') {
        let with_slash = format!("{}/", url.path());
        url.set_path(&with_slash);
    }
    url.join(METRICS_PATH).map(String::from).map_err(|_| {
        setup_error("server.metrics.otlp_endpoint cannot take a signal path".to_owned())
    })
}

fn now_nanos() -> u64 {
    unix_seconds().saturating_mul(NANOS_PER_SECOND)
}

fn encode(
    families: &[FamilySnapshot],
    started_nanos: u64,
    now_nanos: u64,
) -> Result<Vec<u8>, serde_json::Error> {
    let times = Times {
        start: started_nanos.to_string(),
        now: now_nanos.to_string(),
    };
    let request = ExportRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Resource {
                attributes: vec![Attribute::new("service.name", SERVICE_NAME)],
            },
            scope_metrics: vec![ScopeMetrics {
                scope: Scope { name: SERVICE_NAME },
                metrics: families.iter().map(|f| metric(f, &times)).collect(),
            }],
        }],
    };
    serde_json::to_vec(&request)
}

struct Times {
    start: String,
    now: String,
}

impl Attribute {
    fn new(key: &str, value: &str) -> Self {
        Self {
            key: key.to_owned(),
            value: AttributeValue {
                string_value: value.to_owned(),
            },
        }
    }
}

fn attributes(labels: &[(&'static str, String)]) -> Vec<Attribute> {
    labels
        .iter()
        .map(|(key, value)| Attribute::new(key, value))
        .collect()
}

fn metric(family: &FamilySnapshot, times: &Times) -> Metric {
    let data = match family.kind {
        Kind::Counter => MetricData::Sum(Sum {
            aggregation_temporality: CUMULATIVE,
            is_monotonic: true,
            data_points: number_points(&family.points, times),
        }),
        Kind::Gauge => MetricData::Gauge(Gauge {
            data_points: number_points(&family.points, times),
        }),
        Kind::Histogram => MetricData::Histogram(Histogram {
            aggregation_temporality: CUMULATIVE,
            data_points: family
                .points
                .iter()
                .filter_map(|point| histogram_point(point, times))
                .collect(),
        }),
    };
    Metric {
        name: family.name,
        description: family.help,
        data,
    }
}

fn number_points(points: &[Point], times: &Times) -> Vec<NumberPoint> {
    points
        .iter()
        .filter_map(|point| match point.value {
            PointValue::Scalar(value) => Some(NumberPoint {
                attributes: attributes(&point.labels),
                start_time_unix_nano: times.start.clone(),
                time_unix_nano: times.now.clone(),
                as_int: value.to_string(),
            }),
            PointValue::Histogram(_) => None,
        })
        .collect()
}

fn seconds(decimal: &str) -> f64 {
    decimal.parse().unwrap_or(0.0)
}

fn histogram_point(point: &Point, times: &Times) -> Option<HistogramDataPoint> {
    let PointValue::Histogram(HistogramPoint {
        bounds_ms,
        buckets,
        count,
        sum_micros,
    }) = &point.value
    else {
        return None;
    };
    Some(HistogramDataPoint {
        attributes: attributes(&point.labels),
        start_time_unix_nano: times.start.clone(),
        time_unix_nano: times.now.clone(),
        count: count.to_string(),
        sum: seconds(&micros_text(*sum_micros)),
        bucket_counts: buckets.iter().map(u64::to_string).collect(),
        explicit_bounds: bounds_ms
            .iter()
            .map(|ms| seconds(&seconds_text(*ms)))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::metrics::family::{CounterFamily, Dimension, GaugeFamily, HistogramFamily};

    fn exporter(config: &MetricsConfig) -> Result<Option<OtlpExporter>, CodedError> {
        OtlpExporter::from_config(config, 60)
    }

    #[test]
    fn no_endpoint_means_no_exporter() {
        assert!(exporter(&MetricsConfig::default()).unwrap().is_none());
    }

    #[test]
    fn the_signal_path_is_appended_to_the_endpoint() {
        for (endpoint, expected) in [
            (
                "https://otel.example.com:4318",
                "https://otel.example.com:4318/v1/metrics",
            ),
            (
                "https://otel.example.com/otlp",
                "https://otel.example.com/otlp/v1/metrics",
            ),
            (
                "https://otel.example.com/otlp/",
                "https://otel.example.com/otlp/v1/metrics",
            ),
        ] {
            assert_eq!(signal_url(endpoint).unwrap(), expected);
        }
    }

    #[test]
    fn an_unusable_internal_range_stops_the_start() {
        let config = MetricsConfig {
            otlp_endpoint: Some("https://otel.example.com".to_owned()),
            otlp_allowed_internal_ranges: vec!["not-a-range".to_owned()],
            ..MetricsConfig::default()
        };
        let Err(err) = exporter(&config) else {
            panic!("an invalid CIDR must be refused");
        };
        assert_eq!(err.code, CODE_METRICS_SETUP);
    }

    #[test]
    fn a_snapshot_encodes_as_otlp_json_without_text_beyond_the_declared_labels() {
        let counter = CounterFamily::new(
            "grdr_t_total",
            "Counts.",
            vec![Dimension {
                label: "plane",
                values: vec!["console".into()],
            }],
        );
        counter.add(&[0], 7);
        let gauge = GaugeFamily::new("grdr_t_up", "Up.", Vec::new());
        gauge.set(&[], 1);
        let histogram = HistogramFamily::new("grdr_t_seconds", "Time.", Vec::new(), vec![5]);
        histogram.observe(&[], Duration::from_millis(2));
        let body = encode(
            &[counter.snapshot(), gauge.snapshot(), histogram.snapshot()],
            10,
            20,
        )
        .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let metrics = &json["resourceMetrics"][0]["scopeMetrics"][0]["metrics"];
        assert_eq!(metrics[0]["name"], "grdr_t_total");
        assert_eq!(metrics[0]["sum"]["isMonotonic"], true);
        assert_eq!(metrics[0]["sum"]["dataPoints"][0]["asInt"], "7");
        assert_eq!(
            metrics[0]["sum"]["dataPoints"][0]["attributes"][0]["value"]["stringValue"],
            "console"
        );
        assert_eq!(metrics[1]["gauge"]["dataPoints"][0]["asInt"], "1");
        let point = &metrics[2]["histogram"]["dataPoints"][0];
        assert_eq!(point["count"], "1");
        assert_eq!(point["bucketCounts"], serde_json::json!(["1", "0"]));
        assert_eq!(point["explicitBounds"], serde_json::json!([0.005]));
        assert_eq!(
            json["resourceMetrics"][0]["resource"]["attributes"][0]["key"],
            "service.name"
        );
    }
}
