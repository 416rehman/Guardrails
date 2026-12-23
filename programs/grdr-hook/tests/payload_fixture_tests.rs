// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The hook and the canary of `grdr-agents` return the same class for every shared fixture.

use grdr_agents::probe_action_class;
use grdr_hook::dialect::scan_hook_json;

const FIXTURES: &str = include_str!("../../../crates/grdr-agents/tests/fixtures/hook-payloads.tsv");

#[test]
fn hook_and_canary_classify_every_fixture_payload_alike() {
    let mut checked = 0usize;
    for line in FIXTURES
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
    {
        let cols: Vec<&str> = line.splitn(4, '\t').collect();
        let [agent_id, class, target, payload] = cols.as_slice() else {
            panic!("fixture row needs 4 columns: {line}");
        };
        let scanned = scan_hook_json(payload.as_bytes(), agent_id).unwrap();
        let canary = probe_action_class(agent_id, payload).unwrap();
        assert_eq!(format!("{:?}", scanned.action_class), *class, "{payload}");
        assert_eq!(format!("{canary:?}"), *class, "{payload}");
        assert_eq!(scanned.target, *target, "{payload}");
        assert_eq!(scanned.dialect.as_agent_str(), *agent_id, "{payload}");
        checked = checked.saturating_add(1);
    }
    assert!(checked > 0);
}
