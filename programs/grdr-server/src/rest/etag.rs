// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AIP-154 concurrency: the resource version is its strong etag, `If-Match` is honoured on
//! every mutation and a mismatch is `ETAG_MISMATCH`.

use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::Response;

use grdr_proto::common::CollectionKind;

use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::rpc::revision_for_ctx;
use crate::store::AppState;

use super::endpoints::EtagSource;
use crate::store::kv::etag_mismatch;

/// The etag of a collection-backed resource, as the matching GET returns it.
pub fn source_etag(state: &AppState, auth: &AuthContext, source: EtagSource) -> String {
    let (kind, seed) = source_collection(source);
    let rev = revision_for_ctx(state, auth, kind, seed);
    format!("\"{}\"", rev.etag.trim_matches('"'))
}

/// The collection a REST resource belongs to, and the seed of its etag.
pub fn source_collection(source: EtagSource) -> (CollectionKind, &'static str) {
    match source {
        EtagSource::Packs => (CollectionKind::Packs, "packs"),
        EtagSource::Containments => (CollectionKind::Containments, "containments"),
        EtagSource::BrowserPolicies => (CollectionKind::BrowserPolicies, "browser-policies"),
        EtagSource::Findings => (CollectionKind::Findings, "findings"),
        EtagSource::Approvals => (CollectionKind::Approvals, "approvals"),
        EtagSource::Keys => (CollectionKind::Keys, "keys"),
    }
}

pub fn with_tag(mut response: Response, tag: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(tag) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

pub fn etag_value(version: u64) -> String {
    format!("\"{version}\"")
}

pub fn with_etag(mut response: Response, version: u64) -> Response {
    if let Ok(value) = HeaderValue::from_str(&etag_value(version)) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}

/// Succeeds when the request has no `If-Match`, names `*`, or lists the current etag.
pub fn check_if_match(headers: &HeaderMap, current_version: u64) -> Result<(), ApiError> {
    check_if_match_tag(headers, &current_version.to_string())
}

/// The version a request's `If-Match` names, for a write that must check it under the store lock.
/// No header, or `*`, names none; a tag that is not a version can never match.
pub fn expected_version(headers: &HeaderMap) -> Result<Option<u64>, ApiError> {
    let Some(raw) = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let mut named = None;
    for candidate in raw.split(',').map(str::trim) {
        if candidate == "*" {
            return Ok(None);
        }
        let tag = candidate.trim_start_matches("W/").trim_matches('"');
        if let Ok(version) = tag.parse::<u64>() {
            named = Some(version);
            break;
        }
    }
    named
        .map(Some)
        .ok_or_else(|| etag_mismatch("If-Match does not match the resource's current etag."))
}

pub fn check_if_match_tag(headers: &HeaderMap, current: &str) -> Result<(), ApiError> {
    let Some(raw_val) = headers.get(header::IF_MATCH) else {
        return Ok(());
    };
    let raw = raw_val
        .to_str()
        .map_err(|_| etag_mismatch("If-Match does not match the resource's current etag."))?;
    check_if_match_raw(Some(raw), current)
}

pub fn check_if_match_raw(raw: Option<&str>, current: &str) -> Result<(), ApiError> {
    let Some(raw) = raw else {
        return Ok(());
    };
    let matches = raw.split(',').map(str::trim).any(|candidate| {
        candidate == "*"
            || candidate.trim_start_matches("W/").trim_matches('"') == current.trim_matches('"')
    });
    if matches {
        Ok(())
    } else {
        Err(etag_mismatch(
            "If-Match does not match the resource's current etag.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(value: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        map.insert(header::IF_MATCH, HeaderValue::from_str(value).unwrap());
        map
    }

    #[test]
    fn if_match_accepts_current_wildcard_and_absent_but_not_stale() {
        assert!(check_if_match(&HeaderMap::new(), 3).is_ok());
        assert!(check_if_match(&headers("\"3\""), 3).is_ok());
        assert!(check_if_match(&headers("W/\"3\", \"9\""), 3).is_ok());
        assert!(check_if_match(&headers("*"), 3).is_ok());
        let err = check_if_match(&headers("\"2\""), 3).unwrap_err();
        assert_eq!(err.reason(), "ETAG_MISMATCH");
    }
}
