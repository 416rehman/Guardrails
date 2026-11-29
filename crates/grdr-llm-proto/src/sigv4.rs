// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! AWS SigV4 header & presigned-query validation (`N1.4` non-modification enforcement).

use serde::{Deserialize, Serialize};

use crate::error::ProtoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigV4PayloadHashKind {
    Sha256Hex,
    UnsignedPayload,
    StreamingPayload,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigV4Metadata {
    pub access_key_id: String,
    pub date_stamp: String,
    pub region: String,
    pub service: String,
    pub signed_headers: Vec<String>,
    pub payload_hash_kind: SigV4PayloadHashKind,
    pub security_token_present: bool,
    pub amz_date: Option<String>,
}

/// Validates AWS SigV4 headers strictly, rejecting duplicate or conflicting fields.
pub fn parse_sigv4_headers(
    headers: &[(String, String)],
) -> Result<Option<SigV4Metadata>, ProtoError> {
    let auth_values = collect_header_values_ci(headers, "authorization");
    if auth_values.len() > 1 {
        return Err(ProtoError::Parse(
            "duplicate Authorization header rejected".to_string(),
        ));
    }
    let amz_date = single_optional_header_ci(headers, "x-amz-date")?;
    let payload_hash_raw = single_optional_header_ci(headers, "x-amz-content-sha256")?;
    let x_amz_cred = single_optional_header_ci(headers, "x-amz-credential")?;
    let security_token_present = count_header_ci(headers, "x-amz-security-token") > 0;
    if count_header_ci(headers, "x-amz-security-token") > 1 {
        return Err(ProtoError::Parse(
            "duplicate x-amz-security-token header rejected".to_string(),
        ));
    }

    if let Some(auth_val) = auth_values.first().copied() {
        let trimmed = auth_val.trim();
        if let Some(rest) = strip_aws4_scheme_prefix(trimmed) {
            if x_amz_cred.is_some() {
                return Err(ProtoError::Parse(
                    "conflicting Authorization SigV4 and X-Amz-Credential header".to_string(),
                ));
            }
            return parse_aws4_auth_header(
                rest,
                amz_date,
                payload_hash_raw,
                security_token_present,
            )
            .map(Some);
        }
    }

    if let Some(cred_raw) = x_amz_cred {
        let (access_key, date_stamp, region, service) = parse_credential_scope(cred_raw.trim())?;
        let payload_hash_kind = classify_amz_content_sha256(payload_hash_raw)?;
        return Ok(Some(SigV4Metadata {
            access_key_id: access_key.to_string(),
            date_stamp: date_stamp.to_string(),
            region: region.to_string(),
            service: service.to_string(),
            signed_headers: vec!["host".to_string()],
            payload_hash_kind,
            security_token_present,
            amz_date: amz_date.map(str::to_string),
        }));
    }

    Ok(None)
}

/// Parses either AWS SigV4 request headers or SigV4 presigned URL query parameters.
pub fn parse_sigv4_request(
    path_and_query: &str,
    headers: &[(String, String)],
) -> Result<Option<SigV4Metadata>, ProtoError> {
    let hdr_meta = parse_sigv4_headers(headers)?;
    let query_meta = parse_sigv4_query(path_and_query, headers)?;
    match (hdr_meta, query_meta) {
        (Some(_), Some(_)) => Err(ProtoError::Parse(
            "conflicting SigV4 authorization in both headers and query string".to_string(),
        )),
        (Some(m), None) | (None, Some(m)) => Ok(Some(m)),
        (None, None) => Ok(None),
    }
}

/// SigV4 requests carry cryptographic signatures over headers and payload.
/// Rewriting any `Modify` verdict into `Deny` enforces N1.4 non-mutation.
#[must_use]
pub fn resolve_sigv4_verdict(
    sigv4: Option<&SigV4Metadata>,
    verdict: grdr_model::Verdict,
) -> (grdr_model::Verdict, Option<&'static str>) {
    if sigv4.is_some() && verdict == grdr_model::Verdict::Modify {
        (grdr_model::Verdict::Deny, Some("sigv4.modify-denied"))
    } else {
        (verdict, None)
    }
}

/// Fails closed if any header overwritten/modified by the proxy is covered by `SignedHeaders`.
pub fn ensure_sigv4_headers_unmodified<'a>(
    sigv4: Option<&SigV4Metadata>,
    modified_header_names: impl IntoIterator<Item = &'a str>,
) -> Result<(), ProtoError> {
    let Some(meta) = sigv4 else {
        return Ok(());
    };
    for hdr in modified_header_names {
        let lower = hdr.trim().to_ascii_lowercase();
        if !lower.is_empty() && meta.signed_headers.iter().any(|s| s == &lower) {
            return Err(ProtoError::Parse(format!(
                "sigv4 signed header `{lower}` cannot be overwritten without invalidating signature"
            )));
        }
    }
    Ok(())
}

fn parse_aws4_auth_header(
    rest: &str,
    amz_date: Option<&str>,
    payload_hash_raw: Option<&str>,
    security_token_present: bool,
) -> Result<SigV4Metadata, ProtoError> {
    let mut cred: Option<&str> = None;
    let mut signed_hdrs: Option<&str> = None;
    let mut sig: Option<&str> = None;
    for part in rest.trim().split(',') {
        let piece = part.trim();
        if let Some(v) = piece.strip_prefix("Credential=") {
            if cred.is_some() {
                return Err(ProtoError::Parse("duplicate SigV4 Credential".to_string()));
            }
            cred = Some(v.trim());
        } else if let Some(v) = piece.strip_prefix("SignedHeaders=") {
            if signed_hdrs.is_some() {
                return Err(ProtoError::Parse(
                    "duplicate SigV4 SignedHeaders".to_string(),
                ));
            }
            signed_hdrs = Some(v.trim());
        } else if let Some(v) = piece.strip_prefix("Signature=") {
            if sig.is_some() {
                return Err(ProtoError::Parse("duplicate SigV4 Signature".to_string()));
            }
            sig = Some(v.trim());
        } else {
            return Err(ProtoError::Parse(
                "unexpected SigV4 Authorization parameter".to_string(),
            ));
        }
    }
    let cred_str = cred.ok_or_else(|| ProtoError::Parse("sigv4 missing Credential".to_string()))?;
    let sig_str = sig.ok_or_else(|| ProtoError::Parse("sigv4 missing Signature".to_string()))?;
    validate_sigv4_signature_hex(sig_str)?;
    let (access_key, date_stamp, region, service) = parse_credential_scope(cred_str)?;
    let signed_headers = parse_signed_headers(
        signed_hdrs.ok_or_else(|| ProtoError::Parse("sigv4 missing SignedHeaders".to_string()))?,
    )?;
    let payload_hash_kind = classify_amz_content_sha256(payload_hash_raw)?;
    Ok(SigV4Metadata {
        access_key_id: access_key.to_string(),
        date_stamp: date_stamp.to_string(),
        region: region.to_string(),
        service: service.to_string(),
        signed_headers,
        payload_hash_kind,
        security_token_present,
        amz_date: amz_date.map(str::to_string),
    })
}

fn parse_sigv4_query(
    path_and_query: &str,
    headers: &[(String, String)],
) -> Result<Option<SigV4Metadata>, ProtoError> {
    let Some((_, query)) = path_and_query.split_once('?') else {
        return Ok(None);
    };
    let mut alg: Option<String> = None;
    let mut cred: Option<String> = None;
    let mut signed_hdrs: Option<String> = None;
    let mut sig: Option<String> = None;
    let mut date: Option<String> = None;
    let mut sec_tok = false;

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = percent_decode_ascii(raw_k).to_ascii_lowercase();
        let v = percent_decode_ascii(raw_v);
        match k.as_str() {
            "x-amz-algorithm" => set_once(&mut alg, v, "X-Amz-Algorithm")?,
            "x-amz-credential" => set_once(&mut cred, v, "X-Amz-Credential")?,
            "x-amz-signedheaders" => set_once(&mut signed_hdrs, v, "X-Amz-SignedHeaders")?,
            "x-amz-signature" => set_once(&mut sig, v, "X-Amz-Signature")?,
            "x-amz-date" => set_once(&mut date, v, "X-Amz-Date")?,
            "x-amz-security-token" => sec_tok = true,
            _ => {}
        }
    }

    if alg.is_none() && cred.is_none() && signed_hdrs.is_none() && sig.is_none() {
        return Ok(None);
    }
    if !alg
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("AWS4-HMAC-SHA256"))
    {
        return Err(ProtoError::Parse(
            "presigned SigV4 requires X-Amz-Algorithm=AWS4-HMAC-SHA256".to_string(),
        ));
    }
    let cred_str = cred
        .as_deref()
        .ok_or_else(|| ProtoError::Parse("presigned SigV4 missing X-Amz-Credential".into()))?;
    let sig_str = sig
        .as_deref()
        .ok_or_else(|| ProtoError::Parse("presigned SigV4 missing X-Amz-Signature".into()))?;
    validate_sigv4_signature_hex(sig_str)?;
    let (access_key, date_stamp, region, service) = parse_credential_scope(cred_str)?;
    let sh_str = signed_hdrs
        .as_deref()
        .ok_or_else(|| ProtoError::Parse("presigned SigV4 missing X-Amz-SignedHeaders".into()))?;
    let signed_headers = parse_signed_headers(sh_str)?;
    let payload_hash_kind =
        classify_amz_content_sha256(single_optional_header_ci(headers, "x-amz-content-sha256")?)?;
    Ok(Some(SigV4Metadata {
        access_key_id: access_key.to_string(),
        date_stamp: date_stamp.to_string(),
        region: region.to_string(),
        service: service.to_string(),
        signed_headers,
        payload_hash_kind,
        security_token_present: sec_tok,
        amz_date: date,
    }))
}

fn set_once(slot: &mut Option<String>, value: String, name: &str) -> Result<(), ProtoError> {
    if slot.is_some() {
        return Err(ProtoError::Parse(format!(
            "duplicate SigV4 query parameter `{name}`"
        )));
    }
    *slot = Some(value);
    Ok(())
}

fn validate_sigv4_signature_hex(sig_str: &str) -> Result<(), ProtoError> {
    if sig_str.len() != 64 || !sig_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ProtoError::Parse("sigv4 invalid Signature hex".to_string()));
    }
    Ok(())
}

fn parse_credential_scope(cred_str: &str) -> Result<(&str, &str, &str, &str), ProtoError> {
    let mut scope_parts = cred_str.split('/');
    let access_key = scope_parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtoError::Parse("sigv4 missing access key".to_string()))?;
    let date_stamp = scope_parts
        .next()
        .filter(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| ProtoError::Parse("sigv4 invalid date stamp".to_string()))?;
    let region = scope_parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtoError::Parse("sigv4 missing region".to_string()))?;
    let service = scope_parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtoError::Parse("sigv4 missing service".to_string()))?;
    let term = scope_parts
        .next()
        .ok_or_else(|| ProtoError::Parse("sigv4 missing terminator".to_string()))?;
    if term != "aws4_request" || scope_parts.next().is_some() {
        return Err(ProtoError::Parse(
            "sigv4 invalid credential scope".to_string(),
        ));
    }
    Ok((access_key, date_stamp, region, service))
}

fn parse_signed_headers(raw: &str) -> Result<Vec<String>, ProtoError> {
    let mut out = Vec::new();
    for piece in raw.split(';') {
        let norm = piece.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Err(ProtoError::Parse(
                "sigv4 SignedHeaders contains empty entry".to_string(),
            ));
        }
        if out.iter().any(|existing| existing == &norm) {
            return Err(ProtoError::Parse(format!(
                "sigv4 SignedHeaders contains duplicate header `{norm}`"
            )));
        }
        out.push(norm);
    }
    if !out.iter().any(|h| h == "host") {
        return Err(ProtoError::Parse(
            "sigv4 SignedHeaders must include host".to_string(),
        ));
    }
    Ok(out)
}

fn classify_amz_content_sha256(val: Option<&str>) -> Result<SigV4PayloadHashKind, ProtoError> {
    let Some(raw) = val.map(str::trim) else {
        return Ok(SigV4PayloadHashKind::Missing);
    };
    if raw == "UNSIGNED-PAYLOAD" {
        return Ok(SigV4PayloadHashKind::UnsignedPayload);
    }
    if raw.starts_with("STREAMING-") {
        return Ok(SigV4PayloadHashKind::StreamingPayload);
    }
    if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(SigV4PayloadHashKind::Sha256Hex);
    }
    Err(ProtoError::Parse(
        "invalid x-amz-content-sha256 header".to_string(),
    ))
}

fn strip_aws4_scheme_prefix(trimmed: &str) -> Option<&str> {
    let prefix = "AWS4-HMAC-SHA256";
    if trimmed.len() <= prefix.len() {
        return None;
    }
    let head = trimmed.get(..prefix.len())?;
    let tail = trimmed.get(prefix.len()..)?;
    if head.eq_ignore_ascii_case(prefix) && tail.chars().next().is_some_and(char::is_whitespace) {
        Some(tail)
    } else {
        None
    }
}

fn collect_header_values_ci<'a>(headers: &'a [(String, String)], target: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
        .collect()
}

fn count_header_ci(headers: &[(String, String)], target: &str) -> usize {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(target))
        .count()
}

fn single_optional_header_ci<'a>(
    headers: &'a [(String, String)],
    target: &str,
) -> Result<Option<&'a str>, ProtoError> {
    let vals = collect_header_values_ci(headers, target);
    if vals.len() > 1 {
        return Err(ProtoError::Parse(format!(
            "duplicate `{target}` header rejected"
        )));
    }
    Ok(vals.first().copied())
}

pub(crate) fn percent_decode_ascii(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        let cur = bytes.get(idx).copied().unwrap_or(b'?');
        if cur == b'%'
            && let Some(hi) = bytes.get(idx.saturating_add(1)).and_then(|&b| hex_val(b))
            && let Some(lo) = bytes.get(idx.saturating_add(2)).and_then(|&b| hex_val(b))
        {
            out.push((hi << 4) | lo);
            idx = idx.saturating_add(3);
            continue;
        }
        out.push(cur);
        idx = idx.saturating_add(1);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}
