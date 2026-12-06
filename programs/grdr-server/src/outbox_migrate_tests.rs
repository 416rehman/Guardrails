// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr server migrate` reads embedded outbox rows without this server's types. These
//! tests hold its fixture and its signed-webhook lookup to them.

use grdr_egress::OrgEgressSettings;
use grdr_server_config::outbox_sink::{SIGNED_WEBHOOK_SINK_KIND, SINK_KIND_POINTER};
use serde_json::Value;

use super::dispatch::{DeadLetterEntry, OutboxDestinationSpec, OutboxSinkKind};

const MIGRATE_FIXTURE: &str =
    include_str!("../../grdr/tests/fixtures/migrate/embedded-outbox.json");

fn fixture(pointer: &str) -> Value {
    let all: Value = serde_json::from_str(MIGRATE_FIXTURE).unwrap();
    all.pointer(pointer).unwrap().clone()
}

#[test]
fn the_migration_fixture_holds_rows_this_server_decodes() {
    let Value::Object(destinations) = fixture("/destinations") else {
        panic!("the fixture has no destinations");
    };
    for (id, spec) in destinations {
        let decoded: OutboxDestinationSpec = serde_json::from_value(spec).unwrap();
        assert_eq!(decoded.destination_id, id);
    }
    serde_json::from_value::<DeadLetterEntry>(fixture("/dead_letter")).unwrap();
    serde_json::from_value::<OrgEgressSettings>(fixture("/egress")).unwrap();
}

#[test]
fn a_signed_webhook_serialises_where_the_migration_looks_for_it() {
    let spec = OutboxDestinationSpec {
        destination_id: "hook".into(),
        endpoint_url: "https://hook.example/in".into(),
        host_constraints: Vec::new(),
        sink_kind: OutboxSinkKind::WebhookEd25519,
        paused: false,
        feed: Default::default(),
    };
    let json = serde_json::to_value(spec).unwrap();
    assert_eq!(
        json.pointer(SINK_KIND_POINTER).and_then(Value::as_str),
        Some(SIGNED_WEBHOOK_SINK_KIND)
    );
}
