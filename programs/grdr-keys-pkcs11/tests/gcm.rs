// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use grdr_keys_pkcs11::gcm::{IV_BYTES, TAG_BYTES, sealed_with, split_iv_and_body};
use grdr_ports::KeyFailure;

#[test]
fn the_envelope_keeps_the_iv_the_token_wrote_back() {
    let sealed = sealed_with([1; IV_BYTES], |iv| {
        *iv = [7; IV_BYTES];
        Ok(vec![0xC0, 0xDE])
    })
    .unwrap();
    assert_eq!(sealed.get(..IV_BYTES), Some(&[7; IV_BYTES][..]));
    assert_eq!(sealed.get(IV_BYTES..), Some(&[0xC0, 0xDE][..]));
}

#[test]
fn the_envelope_keeps_an_iv_the_token_left_alone() {
    let sealed = sealed_with([3; IV_BYTES], |_| Ok(vec![1])).unwrap();
    assert_eq!(sealed, [[3; IV_BYTES].as_slice(), &[1]].concat());
}

#[test]
fn truncated_payloads_shorter_than_the_gcm_tag_fail_as_integrity() {
    for len in 0..IV_BYTES.saturating_add(TAG_BYTES) {
        let payload = vec![0xAA; len];
        let err = split_iv_and_body(&payload).unwrap_err();
        assert_eq!(err.failure, KeyFailure::Integrity, "len={len}");
    }
    let min_valid = vec![0xBB; IV_BYTES.saturating_add(TAG_BYTES)];
    let (iv, body) = split_iv_and_body(&min_valid).unwrap();
    assert_eq!(iv, [0xBB; IV_BYTES]);
    assert_eq!(body.len(), TAG_BYTES);
}
