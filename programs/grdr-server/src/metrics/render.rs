// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Prometheus text exposition format, version 0.0.4.

use std::fmt::Write as _;

use super::family::{
    FamilySnapshot, HistogramPoint, Kind, Point, PointValue, micros_text, seconds_text,
};

pub(crate) const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

pub(crate) fn prometheus_text(families: &[FamilySnapshot]) -> String {
    let mut out = String::new();
    for family in families {
        let kind = match family.kind {
            Kind::Counter => "counter",
            Kind::Gauge => "gauge",
            Kind::Histogram => "histogram",
        };
        let _ = writeln!(out, "# HELP {} {}", family.name, escape_help(family.help));
        let _ = writeln!(out, "# TYPE {} {kind}", family.name);
        for point in &family.points {
            write_point(&mut out, family.name, point);
        }
    }
    out
}

fn write_point(out: &mut String, name: &str, point: &Point) {
    match &point.value {
        PointValue::Scalar(value) => {
            let _ = writeln!(out, "{name}{} {value}", label_set(&point.labels, None));
        }
        PointValue::Histogram(histogram) => write_histogram(out, name, point, histogram),
    }
}

fn write_histogram(out: &mut String, name: &str, point: &Point, histogram: &HistogramPoint) {
    let mut cumulative = 0_u64;
    for (bound, count) in histogram.bounds_ms.iter().zip(&histogram.buckets) {
        cumulative = cumulative.saturating_add(*count);
        let le = seconds_text(*bound);
        let _ = writeln!(
            out,
            "{name}_bucket{} {cumulative}",
            label_set(&point.labels, Some(&le))
        );
    }
    let _ = writeln!(
        out,
        "{name}_bucket{} {}",
        label_set(&point.labels, Some("+Inf")),
        histogram.count
    );
    let labels = label_set(&point.labels, None);
    let _ = writeln!(
        out,
        "{name}_sum{labels} {}",
        micros_text(histogram.sum_micros)
    );
    let _ = writeln!(out, "{name}_count{labels} {}", histogram.count);
}

fn label_set(labels: &[(&'static str, String)], le: Option<&str>) -> String {
    let mut pairs: Vec<String> = labels
        .iter()
        .map(|(name, value)| format!("{name}=\"{}\"", escape_label_value(value)))
        .collect();
    if let Some(le) = le {
        pairs.push(format!("le=\"{le}\""));
    }
    if pairs.is_empty() {
        return String::new();
    }
    format!("{{{}}}", pairs.join(","))
}

fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

fn escape_help(help: &str) -> String {
    help.replace('\\', "\\\\").replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::metrics::family::{CounterFamily, Dimension, HistogramFamily};

    #[test]
    fn counters_render_with_help_type_and_sorted_label_pairs() {
        let family = CounterFamily::new(
            "grdr_test_total",
            "A test.",
            vec![Dimension {
                label: "plane",
                values: vec!["console".into()],
            }],
        );
        family.inc(&[0]);
        let text = prometheus_text(&[family.snapshot()]);
        assert_eq!(
            text,
            "# HELP grdr_test_total A test.\n# TYPE grdr_test_total counter\ngrdr_test_total{plane=\"console\"} 1\n"
        );
    }

    #[test]
    fn a_histogram_renders_cumulative_buckets_then_sum_and_count() {
        let family = HistogramFamily::new("grdr_t_seconds", "T.", Vec::new(), vec![5, 10]);
        family.observe(&[], Duration::from_millis(4));
        family.observe(&[], Duration::from_millis(9));
        family.observe(&[], Duration::from_millis(50));
        let text = prometheus_text(&[family.snapshot()]);
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines.contains(&"grdr_t_seconds_bucket{le=\"0.005\"} 1"),
            "{text}"
        );
        assert!(
            lines.contains(&"grdr_t_seconds_bucket{le=\"0.01\"} 2"),
            "{text}"
        );
        assert!(
            lines.contains(&"grdr_t_seconds_bucket{le=\"+Inf\"} 3"),
            "{text}"
        );
        assert!(lines.contains(&"grdr_t_seconds_sum 0.063"), "{text}");
        assert!(lines.contains(&"grdr_t_seconds_count 3"), "{text}");
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(escape_label_value("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
