// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Duration;

use grdr_discover::discover::{ClassifierConfig, DiscoveryVisibilityTier as Visibility};
use serde_json::json;

use crate::cells::{Cell, Connection, Label, Packaging, Partition, Suite, Tool};
use crate::replay::{Event, Signal};
use crate::score::{Report, evaluate};

fn cell(visibility: Visibility, label: Label, tool: Tool) -> Cell {
    Cell {
        label,
        packaging: Packaging::NativeBinary,
        visibility,
        connection: Connection::Reused,
        turns: 1,
        requested_tool: tool,
        unrelated_tool: Tool::None,
        tool_delay_ms: 0,
        dependency: None,
    }
}

fn event(ms: u64, signal: Signal) -> Event {
    Event {
        elapsed: Duration::from_millis(ms),
        signal,
    }
}

#[test]
fn counts_first_detection_at_the_deadline_and_rejects_a_late_effect() {
    let agent = cell(Visibility::ConnectSni, Label::Agent, Tool::File);
    let config = ClassifierConfig::default();
    let request = event(899_999, Signal::ModelRequest);
    let on_time = [request, event(900_000, Signal::ToolEffect(Tool::File))];
    let late = [request, event(900_001, Signal::ToolEffect(Tool::File))];
    let mut report = Report::new(Partition::HeldOut);
    for events in [&on_time, &late] {
        report.record(&agent, evaluate(&agent, events, None, &config));
    }
    let output = serde_json::to_value(report.finish()).unwrap();
    assert_eq!(output["overall"]["detected_reachable_agents"], 1);
    assert_eq!(output["overall"]["recall"]["estimate"], 0.5);
    assert_eq!(
        output["overall"]["recall"]["target_status"],
        "insufficient-samples"
    );
}

#[test]
fn projects_visibility_and_keeps_unreachable_positives_out_of_recall() {
    let config = ClassifierConfig::default();
    let events = [
        event(1000, Signal::ModelRequest),
        event(1100, Signal::ToolEffect(Tool::InProcess)),
    ];
    let mut report = Report::new(Partition::Public);
    for tier in [
        Visibility::ConnectSni,
        Visibility::ExplicitListener,
        Visibility::NetIndirect,
    ] {
        let agent = cell(tier, Label::Agent, Tool::InProcess);
        report.record(&agent, evaluate(&agent, &events, None, &config));
    }
    let output = serde_json::to_value(report.finish()).unwrap();
    assert_eq!(output["overall"]["unreachable_agents"], 2);
    assert_eq!(
        output["overall"]["unreachable_reasons"],
        json!({"in-process": 1, "net-indirect": 1})
    );
    assert_eq!(output["overall"]["recall"]["estimate"], 1.0);
    assert!(output["by_visibility"]["net-indirect"]["recall"].is_null());
    assert_eq!(
        output["by_packaging"]["native-binary"]["reachable_agents"],
        1
    );
    assert_eq!(
        output["by_packaging_and_visibility"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn classifier_result_is_independent_of_the_label() {
    let config = ClassifierConfig::default();
    let observations = [
        event(100, Signal::ModelRequest),
        event(110, Signal::ToolEffect(Tool::Exec)),
    ];
    let agent = cell(Visibility::ConnectSni, Label::Agent, Tool::Exec);
    let client = cell(Visibility::ConnectSni, Label::LlmClient, Tool::None);
    let mut report = Report::new(Partition::Public);
    report.record(&agent, evaluate(&agent, &observations, None, &config));
    report.record(&client, evaluate(&client, &observations, None, &config));
    let output = serde_json::to_value(report.finish()).unwrap();
    assert_eq!(output["overall"]["detected_reachable_agents"], 1);
    assert_eq!(output["overall"]["false_positives"], 1);
    assert_eq!(output["overall"]["precision"]["estimate"], 0.5);
}

#[test]
fn held_out_validation_checks_workload_overlap_and_rejects_unsafe_metadata() {
    let public = Suite::parse(include_bytes!("public.json")).unwrap();
    let mut manifest = json!({
        "runs_per_cell": 1,
        "cells": [
            {"label":"agent","packaging":"native-binary","visibility":"connect-sni","connection":"fresh","turns":1,"requested_tool":"file","unrelated_tool":"none","tool_delay_ms":0},
            {"label":"llm-client","packaging":"node-script","visibility":"explicit-listener","connection":"fresh","turns":2,"requested_tool":"none","unrelated_tool":"none","tool_delay_ms":0}
        ]
    });
    let held_out = Suite::parse(manifest.to_string().as_bytes()).unwrap();
    assert!(held_out.check_disjoint(&public).is_ok());

    manifest["cells"][0]["requested_tool"] = json!("in-process");
    manifest["cells"][0]["visibility"] = json!("sdk-or-hooks");
    let overlap = Suite::parse(manifest.to_string().as_bytes()).unwrap();
    assert!(overlap.check_disjoint(&public).is_err());

    manifest["cells"][0]["dependency"] =
        json!({"manifest": "requirements", "package": "openai\n--index-url=example"});
    assert!(Suite::parse(manifest.to_string().as_bytes()).is_err());
}
