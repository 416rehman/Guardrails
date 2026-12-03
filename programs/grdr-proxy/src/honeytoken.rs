// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Decoy credential (E1) matching for the proxy: the shared decoy registry keyed with a
//! per-process secret, snapshotted behind an `Arc` so large payloads are scanned off the
//! controls lock and off the async runtime.

use std::sync::Arc;

use axum::body::Bytes;

use grdr_crypto::{domain_hmac_sha256, fill_random};
use grdr_llm_proto::decoy_registry::{DecoyDigest, DecoyRegistry};
use zeroize::Zeroizing;

use crate::ProxyError;
use crate::mitm_budget::MitmBodyBudget;
use crate::router::MAX_PROXY_BODY_BYTES;

const HONEYTOKEN_HMAC_DOMAIN: &str = "grdr.decoy.honeytoken.v1";

pub type HoneytokenMatcher = DecoyRegistry;

/// Request parts to check for decoys: header lines, the request target and the payload.
pub struct DecoyScanInput {
    pub headers: String,
    pub target: String,
    pub payload: Bytes,
}

pub fn new_honeytoken_matcher() -> Result<HoneytokenMatcher, ProxyError> {
    let mut key = Zeroizing::new([0u8; 32]);
    fill_random(key.as_mut())
        .map_err(|e| ProxyError::Transport(format!("CSPRNG honeytoken key init failed: {e}")))?;
    let mut seed = [0u8; 8];
    fill_random(&mut seed).map_err(|e| {
        ProxyError::Transport(format!("CSPRNG honeytoken fingerprint init failed: {e}"))
    })?;
    let digest: DecoyDigest =
        Arc::new(move |value| domain_hmac_sha256(key.as_slice(), HONEYTOKEN_HMAC_DOMAIN, value));
    Ok(DecoyRegistry::new(u64::from_le_bytes(seed), digest))
}

pub fn register_honeytoken(
    matcher: &mut HoneytokenMatcher,
    token_id: &str,
    token_value: &str,
) -> Result<(), ProxyError> {
    matcher.register(token_id, token_value).map_err(|err| {
        ProxyError::PolicyDenied(format!("GRDR-PROXY-0003: decoy `{token_id}`: {err}"))
    })
}

/// Scans on the budget's bounded blocking slots. Returns the id of the decoy found, if any.
pub async fn find_decoy_off_runtime(
    matcher: Arc<HoneytokenMatcher>,
    input: DecoyScanInput,
    budget: &MitmBodyBudget,
) -> Result<Option<String>, ProxyError> {
    if matcher.is_empty() {
        return Ok(None);
    }
    budget
        .run_blocking(move || {
            matcher
                .find_in_text(&input.headers)
                .or_else(|| matcher.find_in_uri(&input.target))
                .or_else(|| matcher.find_in_payload(&input.payload, MAX_PROXY_BODY_BYTES))
                .map(str::to_owned)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECOY: &str = "AIzaSy-decoy/Zm9v+YmFy==";

    fn matcher() -> HoneytokenMatcher {
        let mut m = new_honeytoken_matcher().unwrap();
        register_honeytoken(&mut m, "decoy-uri", DECOY).unwrap();
        m
    }

    #[test]
    fn finds_a_decoy_carried_in_a_request_target() {
        let m = matcher();
        let encoded = DECOY
            .replace('/', "%2F")
            .replace('+', "%2B")
            .replace('=', "%3D");
        for target in [
            format!("/v1beta/models/x:generateContent?key={DECOY}"),
            format!("/v1beta/models/x:generateContent?key={encoded}"),
            format!("/bucket/obj?X-Amz-Credential={encoded}&X-Amz-Signature=00"),
            format!("/p/{encoded}/tail"),
            format!("/q?k={}", DECOY.replace('+', "%2b").replace('/', "%2f")),
        ] {
            assert_eq!(m.find_in_uri(&target), Some("decoy-uri"), "{target}");
        }
    }

    #[test]
    fn plus_encoded_spaces_are_decoded_too() {
        let mut m = new_honeytoken_matcher().unwrap();
        register_honeytoken(&mut m, "spaced", "decoy value with spaces").unwrap();
        assert_eq!(
            m.find_in_uri("/q?note=decoy+value+with+spaces"),
            Some("spaced")
        );
    }

    #[test]
    fn clean_targets_pass_and_short_decoys_are_refused() {
        let mut m = matcher();
        assert_eq!(m.find_in_uri("/v1/messages?stream=true"), None);
        assert_eq!(
            m.find_in_uri(&format!("/q?k={}", DECOY.trim_end_matches('='))),
            None
        );
        assert!(register_honeytoken(&mut m, "short", "abc").is_err());
    }
}
