// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `grdr server migrate` reads embedded outbox rows without this server's types. These
//! tests hold its fixture, its signed-webhook lookup and its feed subscription lookup to
//! them.

use grdr_egress::OrgEgressSettings;
use grdr_server_config::outbox_sink::{
    FEED_STREAMS_POINTER, SIGNED_WEBHOOK_SINK_KIND, SINK_KIND_POINTER,
};
use serde_json::Value;

use super::dispatch::{DeadLetterEntry, OutboxDestinationSpec, OutboxSinkKind};
use crate::feed::FeedSubscription;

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
    let feed: FeedSubscription = serde_json::from_value(fixture("/feed")).unwrap();
    assert!(!feed.streams.is_empty());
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

#[test]
fn feed_streams_serialise_where_the_migration_looks_for_them() {
    let spec = OutboxDestinationSpec {
        destination_id: "splunk".into(),
        endpoint_url: "https://hec.example/services".into(),
        host_constraints: Vec::new(),
        sink_kind: OutboxSinkKind::WebhookEd25519,
        paused: true,
        feed: serde_json::from_value(fixture("/feed")).unwrap(),
    };
    let json = serde_json::to_value(spec).unwrap();
    assert_eq!(
        json.pointer(FEED_STREAMS_POINTER).and_then(Value::as_array),
        Some(&vec![Value::from("finding")])
    );
}
