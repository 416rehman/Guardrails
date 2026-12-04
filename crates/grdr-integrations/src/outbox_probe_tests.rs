// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_egress::DeliveryOutcome;
use jiff::Timestamp;
use serde_json::json;

use crate::outbox::{
    Admission, CircuitBreakerConfig, CircuitState, ExportEnvelope, ExportStream, OutboxLimits,
    OutboxQueue,
};

const ROOMY: OutboxLimits = OutboxLimits {
    max_items: 64,
    max_cursors: 64,
    dedup_ttl_ms: 60_000,
};

fn queue(limits: OutboxLimits) -> OutboxQueue {
    OutboxQueue::new(
        "dest",
        CircuitBreakerConfig {
            failure_threshold: 1,
            open_cooldown_secs: 60,
            half_open_success_threshold: 2,
        },
        limits,
    )
}

fn envelope(id: &str, now: Timestamp) -> ExportEnvelope {
    ExportEnvelope {
        grdr_export: "1".to_owned(),
        stream: ExportStream::Health,
        record_id: id.to_owned(),
        revision: 1,
        dedup_key: id.to_owned(),
        emitted_at: now,
        organisation: "org_probe".to_owned(),
        replay: false,
        record: json!({}),
    }
}

fn open_circuit_with_items(now: Timestamp) -> OutboxQueue {
    let mut q = queue(ROOMY);
    for id in ["a", "b", "c"] {
        q.enqueue(envelope(id, now)).expect("enqueue");
    }
    q.record_delivery(
        "b",
        DeliveryOutcome::RetryableFailure {
            http_status: 503,
            retry_after_secs: None,
            reason: "down".to_owned(),
        },
        now,
    )
    .expect("trip");
    assert!(matches!(q.circuit_state(), CircuitState::Open { .. }));
    q
}

fn later(now: Timestamp, secs: i64) -> Timestamp {
    Timestamp::from_second(now.as_second().saturating_add(secs)).expect("timestamp")
}

#[test]
fn the_claimed_item_becomes_the_half_open_probe_not_the_alphabetical_first() {
    let t0 = Timestamp::UNIX_EPOCH;
    let mut q = open_circuit_with_items(t0);
    assert!(q.admit("c", t0).is_err(), "still cooling down");
    let t1 = later(t0, 61);

    assert_eq!(q.admit("c", t1).expect("probe"), Admission::Dispatch);
    assert_eq!(q.admit("a", t1).expect("second"), Admission::Defer);

    q.record_delivery(
        "c",
        DeliveryOutcome::Delivered {
            http_status: 200,
            bytes_sent: 0,
        },
        t1,
    )
    .expect("probe delivered");
    assert!(matches!(
        q.circuit_state(),
        CircuitState::HalfOpen {
            probes_in_flight: 0,
            probes_succeeded: 1
        }
    ));
    assert_eq!(q.admit("a", t1).expect("next probe"), Admission::Dispatch);
    q.record_delivery(
        "a",
        DeliveryOutcome::Delivered {
            http_status: 200,
            bytes_sent: 0,
        },
        t1,
    )
    .expect("second probe delivered");
    assert!(matches!(q.circuit_state(), CircuitState::Closed { .. }));
}

#[test]
fn a_probe_that_is_deferred_is_released_for_the_next_item() {
    let t0 = Timestamp::UNIX_EPOCH;
    let mut q = open_circuit_with_items(t0);
    let t1 = later(t0, 61);

    assert_eq!(q.admit("c", t1).expect("probe"), Admission::Dispatch);
    assert_eq!(q.admit("a", t1).expect("blocked"), Admission::Defer);
    q.release_probe();
    assert_eq!(
        q.admit("a", t1).expect("after release"),
        Admission::Dispatch
    );
}

#[test]
fn finished_items_are_pruned_so_the_queue_never_fills_with_history() {
    let now = Timestamp::UNIX_EPOCH;
    let mut q = queue(OutboxLimits {
        max_items: 2,
        max_cursors: 16,
        dedup_ttl_ms: 60_000,
    });
    for n in 0..6 {
        let id = format!("item-{n}");
        q.enqueue(envelope(&id, now)).expect("room for new item");
        q.record_delivery(
            &id,
            DeliveryOutcome::Delivered {
                http_status: 200,
                bytes_sent: 0,
            },
            now,
        )
        .expect("deliver");
    }
    assert!(q.item("item-0").is_none());
    q.enqueue(envelope("item-0", now)).expect("deduplicated");
    assert!(q.item("item-0").is_none());
    assert!(q.terminal_state("item-0").is_some());

    q.enqueue(envelope("x", now)).expect("x");
    q.enqueue(envelope("y", now)).expect("y");
    assert!(
        q.enqueue(envelope("z", now)).is_err(),
        "queued items still count"
    );
}

#[test]
fn only_queued_items_can_be_admitted() {
    let now = Timestamp::UNIX_EPOCH;
    let mut q = queue(ROOMY);
    q.enqueue(envelope("a", now)).expect("enqueue");
    q.record_delivery(
        "a",
        DeliveryOutcome::Delivered {
            http_status: 200,
            bytes_sent: 0,
        },
        now,
    )
    .expect("deliver");
    assert!(q.admit("a", now).is_err());
    assert!(q.admit("missing", now).is_err());
}

#[test]
fn acknowledgement_follows_stream_sequence_and_admission_follows_record_revision() {
    let now = Timestamp::UNIX_EPOCH;
    let mut q = queue(ROOMY);
    q.enqueue(envelope("A", now)).unwrap();
    q.enqueue(ExportEnvelope {
        revision: 5,
        ..envelope("B", now)
    })
    .unwrap();
    q.enqueue(ExportEnvelope {
        record_id: "A".into(),
        revision: 2,
        ..envelope("A2", now)
    })
    .unwrap();
    q.record_delivered("B", now).unwrap();
    assert!(q.cursor(ExportStream::Health).is_none());
    assert_eq!(q.admit("A2", now).unwrap(), Admission::Defer);
    q.record_delivered("A", now).unwrap();
    assert_eq!(
        q.cursor(ExportStream::Health).unwrap().last_acked_sequence,
        2
    );
    assert_eq!(q.admit("A2", now).unwrap(), Admission::Dispatch);
    q.record_delivered("A2", now).unwrap();
    assert_eq!(
        q.record_cursor(ExportStream::Health, "A")
            .unwrap()
            .last_acked_revision,
        2
    );
    q.enqueue(ExportEnvelope {
        record_id: "A".into(),
        ..envelope("late-A1", now)
    })
    .unwrap();
    assert!(q.item("late-A1").is_none());
}

#[test]
fn dedup_receipt_expires_independently_of_active_items() {
    let now = Timestamp::UNIX_EPOCH;
    let mut q = queue(OutboxLimits {
        max_cursors: 0,
        ..ROOMY
    });
    q.enqueue(envelope("item", now)).unwrap();
    q.record_dead_letter("item", "rejected".into(), now)
        .unwrap();
    q.enqueue(envelope("item", now)).unwrap();
    assert!(q.item("item").is_none());
    q.enqueue(envelope("item", later(now, 61))).unwrap();
    assert!(q.item("item").is_some());
}
