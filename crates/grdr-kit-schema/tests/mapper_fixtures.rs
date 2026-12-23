// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! The ProtoJSON event fixtures `grdr-schema` maps in its kit mapping tests must be events the
//! typed schema reads and writes back unchanged, so the mapper is tested on real kit output.

use std::fs;
use std::path::PathBuf;

use grdr_kit_schema::KitEvent;
use serde_json::Value;

#[test]
fn every_mapper_fixture_is_a_kit_event_that_round_trips() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../grdr-schema/tests/kit/events");
    let mut checked = 0_usize;
    for entry in fs::read_dir(&dir).expect("fixture directory") {
        let path = entry.expect("fixture entry").path();
        let raw = fs::read_to_string(&path).expect("fixture file");
        let event = KitEvent::from_proto_json(&raw)
            .unwrap_or_else(|err| panic!("{} is not a kit event: {err}", path.display()));
        let written = event.to_proto_json().expect("event writes");
        let before: Value = serde_json::from_str(&raw).expect("fixture JSON");
        let after: Value = serde_json::from_str(&written).expect("written JSON");
        assert_eq!(before, after, "{} does not round-trip", path.display());
        checked += 1;
    }
    assert!(checked >= 20, "only {checked} fixtures found");
}
