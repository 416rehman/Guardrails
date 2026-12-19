// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::AeadKey;
use grdr_ports::{CODE_LAKE_IO, LakeObservable, LakeRecord, OrgId, RetentionClass};

use crate::crypto::derive_segment_dek;
use crate::segment_bounds::SegmentBounds;
use crate::segment_crypto::ObjectKeys;
use crate::segment_file::encode_segment;
use crate::segment_read::decode_segment;

/// Flips are sampled; the stride is coprime with the 4-byte framing fields it must also reach.
const FLIP_STRIDE: usize = 5;
const DAY: &str = "2023-11-14";
const REL_KEY: &str = "class=activity/day=2023-11-14/seg-activity-x.parquet";

struct Fixture {
    org: OrgId,
    key_id: String,
    dek: AeadKey,
    records: Vec<LakeRecord>,
    bytes: Vec<u8>,
}

fn record(seq: u64) -> LakeRecord {
    LakeRecord {
        event_id: format!("evt-{seq}"),
        device_id: "dev-1".into(),
        epoch: 1,
        lane: "activity".into(),
        seq,
        retention_class: RetentionClass::Activity,
        category: "tool".into(),
        root_session_id: "sess-1".into(),
        session_id: "sess-1".into(),
        tool_call_id: None,
        observed_time_ms: 1_700_000_000_000,
        monotonic_ns: seq,
        received_at_ms: 1_700_000_000_000,
        schema_rev: 1,
        fields: BTreeMap::from([("verdict".to_string(), "allow".to_string())]),
        content_fields: BTreeMap::from([("prompt_body".to_string(), "sealed-token".to_string())]),
        observables: vec![LakeObservable {
            observable_type: "host".into(),
            value: "a.example.test".into(),
        }],
    }
}

fn fixture() -> Fixture {
    let org = OrgId::new("org-hostile").unwrap();
    let (key_id, dek) = derive_segment_dek(&AeadKey::generate().unwrap(), &org, "activity", DAY);
    let records: Vec<LakeRecord> = (0..50).map(record).collect();
    let keys = keys(&org, &key_id, &dek, REL_KEY);
    let bytes = encode_segment(&keys, &SegmentBounds::new(1_000, u64::MAX), &records)
        .unwrap()
        .bytes;
    Fixture {
        org,
        key_id,
        dek,
        records,
        bytes,
    }
}

fn keys<'a>(org: &'a OrgId, key_id: &'a str, dek: &'a AeadKey, rel_key: &'a str) -> ObjectKeys<'a> {
    ObjectKeys {
        org_id: org,
        class_label: "activity",
        day: DAY,
        data_key_id: key_id,
        rel_key,
        day_dek: dek,
    }
}

#[test]
fn a_segment_reads_back_with_its_own_keys_and_nothing_else() {
    let f = fixture();
    let own = keys(&f.org, &f.key_id, &f.dek, REL_KEY);
    assert_eq!(
        decode_segment(&own, f.bytes.clone(), 50).unwrap(),
        f.records
    );

    let other_org = OrgId::new("org-other").unwrap();
    let wrong_org = keys(&other_org, &f.key_id, &f.dek, REL_KEY);
    let moved = keys(
        &f.org,
        &f.key_id,
        &f.dek,
        "class=activity/day=2023-11-14/elsewhere.parquet",
    );
    let other_dek = AeadKey::generate().unwrap();
    let wrong_key = keys(&f.org, &f.key_id, &other_dek, REL_KEY);
    for (label, keys) in [("org", wrong_org), ("path", moved), ("key", wrong_key)] {
        let err = decode_segment(&keys, f.bytes.clone(), 50).unwrap_err();
        assert_eq!(err.code, CODE_LAKE_IO, "{label}");
    }
}

#[test]
fn a_row_count_that_disagrees_with_the_catalogue_is_rejected() {
    let f = fixture();
    let own = keys(&f.org, &f.key_id, &f.dek, REL_KEY);
    for wrong in [0, 49, 51] {
        assert_eq!(
            decode_segment(&own, f.bytes.clone(), wrong)
                .unwrap_err()
                .code,
            CODE_LAKE_IO
        );
    }
}

#[test]
fn every_truncation_of_a_segment_is_an_error() {
    let f = fixture();
    let own = keys(&f.org, &f.key_id, &f.dek, REL_KEY);
    let step = (f.bytes.len() / 64).max(1);
    for cut in (0..f.bytes.len()).step_by(step) {
        let truncated = f.bytes.get(..cut).unwrap_or_default().to_vec();
        assert!(decode_segment(&own, truncated, 50).is_err(), "cut at {cut}");
    }
}

/// A flipped byte either fails authentication or lands in framing the reader does not use (the
/// opening magic, the length prefix of an encrypted page), so it never changes what is returned.
#[test]
fn a_flipped_byte_never_changes_the_records_that_come_back() {
    let f = fixture();
    let own = keys(&f.org, &f.key_id, &f.dek, REL_KEY);
    let mut rejected = 0usize;
    let mut tried = 0usize;
    for position in (0..f.bytes.len()).step_by(FLIP_STRIDE) {
        tried = tried.saturating_add(1);
        let mut damaged = f.bytes.clone();
        if let Some(byte) = damaged.get_mut(position) {
            *byte ^= 0x01;
        }
        match decode_segment(&own, damaged, 50) {
            Err(_) => rejected = rejected.saturating_add(1),
            Ok(records) => assert_eq!(records, f.records, "flip at {position} altered the rows"),
        }
    }
    assert!(
        rejected > tried / 2,
        "only {rejected} of {tried} flips were rejected"
    );
}

#[test]
fn the_object_is_encrypted_footer_parquet_without_readable_values() {
    let f = fixture();
    assert_eq!(f.bytes.get(..4), Some(&b"PARE"[..]));
    assert_eq!(
        f.bytes.get(f.bytes.len().saturating_sub(4)..),
        Some(&b"PARE"[..])
    );
    let text = String::from_utf8_lossy(&f.bytes);
    for leaked in ["evt-7", "sess-1", "a.example.test", "sealed-token", "allow"] {
        assert!(
            !text.contains(leaked),
            "`{leaked}` is readable in the object"
        );
    }
}
