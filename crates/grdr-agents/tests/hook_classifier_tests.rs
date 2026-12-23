// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The canary classifies a probe with the code the installed hook runs: `grdr-hook-capture`.

use grdr_agents::{AgentCatalogue, probe_action_class};
use grdr_hook_capture::{AgentSelection, capture_hook};

const FIXTURES: &str = include_str!("fixtures/hook-payloads.tsv");

struct Fixture<'a> {
    agent_id: &'a str,
    class: &'a str,
    target: &'a str,
    payload: &'a str,
}

fn fixtures() -> Vec<Fixture<'static>> {
    FIXTURES
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let mut cols = line.splitn(4, '\t');
            Some(Fixture {
                agent_id: cols.next()?,
                class: cols.next()?,
                target: cols.next()?,
                payload: cols.next()?,
            })
        })
        .collect()
}

#[test]
fn the_canary_classifies_every_fixture_payload() {
    let rows = fixtures();
    let lines = FIXTURES
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .count();
    assert!(!rows.is_empty());
    assert_eq!(rows.len(), lines, "every fixture row has 4 columns");
    for row in rows {
        let class = probe_action_class(row.agent_id, row.payload).unwrap();
        assert_eq!(format!("{class:?}"), row.class, "{}", row.payload);
    }
}

#[test]
fn every_fixture_event_carries_the_catalogue_agent_id() {
    let catalogue = AgentCatalogue::embedded().unwrap();
    for row in fixtures() {
        let manifest = catalogue.resolve(row.agent_id).unwrap();
        assert_eq!(manifest.id, row.agent_id, "fixture names an alias");
        let observed = capture_hook(
            row.payload.as_bytes(),
            AgentSelection::from_cli(row.agent_id),
        )
        .unwrap();
        assert_eq!(observed.agent_id(), manifest.id, "{}", row.payload);
        assert_eq!(observed.decided().unwrap().0, row.target, "{}", row.payload);
    }
}

#[test]
fn an_alias_resolves_to_the_catalogue_id() {
    let catalogue = AgentCatalogue::embedded().unwrap();
    let observed = capture_hook(
        br#"{"session_id":"g","hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"ls"}}"#,
        AgentSelection::from_cli("gemini"),
    )
    .unwrap();
    assert_eq!(observed.agent_id(), "gemini-cli");
    assert_eq!(catalogue.resolve("gemini").unwrap().id, "gemini-cli");
}

#[test]
fn a_probe_for_an_agent_without_a_hook_format_is_rejected() {
    let err = probe_action_class("no-such-agent", r#"{"tool_name":"Bash"}"#).unwrap_err();
    assert!(err.to_string().contains("GRDR-HOOK-0005"), "{err}");
}
