// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared syntax validators for threat intel observables, URLs, domains, CVEs, GHSAs, and PURLs.

use idna::domain_to_ascii;
use url::Url;

use crate::canonical::{canonicalize_purl, parse_canonical_ip, split_purl_body_and_version};
use crate::record::ObservableKind;

const MAX_DNS_BYTES: usize = 253;
const MAX_DNS_LABEL_BYTES: usize = 63;
const MAX_PURL_BYTES: usize = 512;
const MAX_PURL_VERSION_BYTES: usize = 128;
const MIN_CVE_YEAR: u16 = 1999;

pub(crate) fn validate_sha256_syntax(raw: &str) -> Result<(), &'static str> {
    if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err("SHA-256 observable must be 64 hex chars")
    }
}

pub(crate) fn validate_cve_syntax(cve: &str) -> Result<(), &'static str> {
    if cve != cve.trim() || cve.chars().any(char::is_control) {
        return Err("invalid CVE identifier");
    }
    let Some(rest) = cve
        .strip_prefix("CVE-")
        .or_else(|| cve.strip_prefix("cve-"))
    else {
        return Err("CVE must start with `CVE-` or `cve-`");
    };
    let Some((year_s, seq_s)) = rest.split_once('-') else {
        return Err("CVE missing sequence separator");
    };
    if year_s.len() != 4
        || !year_s.bytes().all(|b| b.is_ascii_digit())
        || year_s.parse::<u16>().is_ok_and(|y| y < MIN_CVE_YEAR)
    {
        return Err("invalid CVE year");
    }
    if !(4..=10).contains(&seq_s.len()) || !seq_s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid CVE sequence number");
    }
    Ok(())
}

pub(crate) fn validate_ghsa_syntax(ghsa: &str) -> Result<(), &'static str> {
    if ghsa != ghsa.trim() || ghsa.len() != 19 || ghsa.chars().any(char::is_control) {
        return Err("invalid GHSA identifier format");
    }
    let Some(rest) = ghsa
        .strip_prefix("GHSA-")
        .or_else(|| ghsa.strip_prefix("ghsa-"))
    else {
        return Err("GHSA must start with `GHSA-` or `ghsa-`");
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() != 3
        || !parts
            .iter()
            .all(|p| p.len() == 4 && p.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return Err("invalid GHSA segment format");
    }
    Ok(())
}

pub(crate) fn validate_http_https_url(raw: &str, max_bytes: usize) -> Result<Url, &'static str> {
    if raw.trim().is_empty()
        || raw != raw.trim()
        || raw.len() > max_bytes
        || raw.chars().any(char::is_control)
    {
        return Err("URL must be non-empty, control-free, and within byte bound");
    }
    let parsed = Url::parse(raw).map_err(|_| "invalid HTTP(S) URL syntax")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("URL scheme must be http or https");
    }
    let Some(host_str) = parsed.host_str().filter(|h| !h.is_empty()) else {
        return Err("URL missing host");
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL cannot contain embedded credentials");
    }
    let clean_host = host_str.trim_matches(|c| c == '[' || c == ']');
    if parse_canonical_ip(clean_host).is_none()
        && canonicalize_strict_dns_domain(clean_host).is_none()
    {
        return Err("URL host is not a valid IP or DNS domain");
    }
    Ok(parsed)
}

pub(crate) fn canonicalize_strict_dns_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let without_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_dot.is_empty() || without_dot.len() > MAX_DNS_BYTES {
        return None;
    }
    let ascii = domain_to_ascii(without_dot).ok()?;
    if ascii.is_empty() || ascii.len() > MAX_DNS_BYTES {
        return None;
    }
    if ascii.split('.').any(|lbl| {
        lbl.is_empty()
            || lbl.len() > MAX_DNS_LABEL_BYTES
            || lbl.starts_with('-')
            || lbl.ends_with('-')
            || !lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    Some(ascii.to_ascii_lowercase())
}

pub(crate) fn validate_purl_syntax(raw: &str) -> Result<(), &'static str> {
    if raw.trim().is_empty()
        || raw != raw.trim()
        || raw.len() > MAX_PURL_BYTES
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("invalid PURL field");
    }
    let lower = canonicalize_purl(raw);
    let Some(rest) = lower.strip_prefix("pkg:") else {
        return Err("PURL must start with `pkg:`");
    };
    let Some((eco, rest_name)) = rest.split_once('/') else {
        return Err("PURL missing ecosystem/name");
    };
    if eco.is_empty()
        || !eco
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+'))
        || rest_name.is_empty()
    {
        return Err("PURL missing ecosystem or package name");
    }
    let (base, ver) = split_purl_body_and_version(&lower);
    if ver.is_none() && rest_name.ends_with('@') {
        return Err("PURL has empty version suffix");
    }
    if let Some(version) = ver
        && !is_valid_purl_version(version)
    {
        return Err("invalid PURL version suffix");
    }
    let base_name = base
        .strip_prefix("pkg:")
        .and_then(|s| s.split_once('/'))
        .map_or("", |(_, n)| n);
    if base_name.is_empty() || base_name.starts_with('/') || base_name.ends_with('/') {
        return Err("PURL missing package name");
    }
    if base_name.starts_with('@') {
        if !base_name.split_once('/').is_some_and(|(scope, pkg)| {
            scope.len() > 1
                && !scope.strip_prefix('@').is_some_and(|s| s.contains('@'))
                && !pkg.is_empty()
                && !pkg.contains('/')
                && !pkg.contains('@')
        }) {
            return Err("invalid scoped PURL package name");
        }
    } else if base_name.contains('@') || base_name.split('/').any(str::is_empty) {
        return Err("invalid PURL path segment");
    }
    Ok(())
}

pub(crate) fn validate_observable_syntax(
    kind: ObservableKind,
    val: &str,
    max_bytes: usize,
) -> Result<(), &'static str> {
    if val.trim().is_empty() || val.len() > max_bytes || val.chars().any(char::is_control) {
        return Err("observable value is empty, oversized, or contains control characters");
    }
    match kind {
        ObservableKind::Sha256 => validate_sha256_syntax(val),
        ObservableKind::IpAddress => parse_canonical_ip(val)
            .map(|_| ())
            .ok_or("invalid IP address observable"),
        ObservableKind::Domain => canonicalize_strict_dns_domain(val)
            .map(|_| ())
            .ok_or("invalid domain observable"),
        ObservableKind::Url => validate_http_https_url(val, max_bytes).map(|_| ()),
        ObservableKind::PackagePurl => validate_purl_syntax(val),
        ObservableKind::Cve => validate_cve_syntax(val),
        ObservableKind::Ghsa => validate_ghsa_syntax(val),
        ObservableKind::SignerFingerprint => {
            if val != val.trim() || val.chars().any(char::is_whitespace) {
                Err("invalid signer fingerprint observable")
            } else {
                Ok(())
            }
        }
    }
}

fn is_valid_purl_version(ver: &str) -> bool {
    !ver.is_empty()
        && ver.len() <= MAX_PURL_VERSION_BYTES
        && !ver.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, ',' | '|' | '<' | '>' | '=' | '!' | '~' | '^' | '@' | '/')
        })
}

pub(crate) fn enforce_json_nesting_depth(
    raw_json: &str,
    max_depth: usize,
) -> Result<(), &'static str> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for b in raw_json.bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err("JSON nesting depth exceeds maximum bound");
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn is_valid_rfc3339(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    let date_ok = bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && matches!(bytes.get(10), Some(&b'T' | &b't'))
        && bytes.get(13) == Some(&b':')
        && bytes.get(16) == Some(&b':');
    if !date_ok {
        return false;
    }
    let parse_digits = |start: usize, end: usize| -> Option<u32> {
        let slice = raw.get(start..end)?;
        if !slice.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        slice.parse::<u32>().ok()
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(min), Some(sec)) = (
        parse_digits(0, 4),
        parse_digits(5, 7),
        parse_digits(8, 10),
        parse_digits(11, 13),
        parse_digits(14, 16),
        parse_digits(17, 19),
    ) else {
        return false;
    };
    let leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if !(1..=max_day).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return false;
    }
    let Some(mut rest) = raw.get(19..) else {
        return false;
    };
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 || frac_len > 9 {
            return false;
        }
        let Some(tail) = after_dot.get(frac_len..) else {
            return false;
        };
        rest = tail;
    }
    if rest.eq_ignore_ascii_case("Z") {
        return true;
    }
    if rest.len() == 6
        && matches!(rest.as_bytes().first(), Some(&b'+' | &b'-'))
        && rest.as_bytes().get(3) == Some(&b':')
        && let (Some(oh), Some(om)) = (
            rest.get(1..3).and_then(|s| s.parse::<u32>().ok()),
            rest.get(4..6).and_then(|s| s.parse::<u32>().ok()),
        )
    {
        return oh <= 23 && om <= 59;
    }
    false
}

pub(crate) const MAX_WITHDRAWAL_ORG_BYTES: usize = 256;
pub(crate) const MAX_WITHDRAWAL_REASON_BYTES: usize = 1_024;
const MAX_WITHDRAWAL_TS_BYTES: usize = 64;
const MAX_WITHDRAWAL_CRYPTO_BYTES: usize = 256;

#[derive(serde::Serialize)]
pub(crate) struct WithdrawalPayload<'a> {
    pub(crate) issuer_organisation: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) record_id: &'a str,
    pub(crate) withdrawn_at: &'a str,
}

pub(crate) fn encode_validated_withdrawal_payload(
    record_id: &str,
    issuer_norm: &str,
    raw_issuer_len: usize,
    reason: &str,
    withdrawn_at: &str,
    public_key_b64: &str,
    signature_b64: &str,
) -> Result<String, &'static str> {
    if issuer_norm.is_empty()
        || raw_issuer_len > MAX_WITHDRAWAL_ORG_BYTES
        || reason.is_empty()
        || reason.len() > MAX_WITHDRAWAL_REASON_BYTES
        || withdrawn_at.is_empty()
        || withdrawn_at.len() > MAX_WITHDRAWAL_TS_BYTES
        || public_key_b64.len() > MAX_WITHDRAWAL_CRYPTO_BYTES
        || signature_b64.len() > MAX_WITHDRAWAL_CRYPTO_BYTES
        || reason.chars().any(char::is_control)
        || withdrawn_at.chars().any(char::is_control)
        || !is_valid_rfc3339(withdrawn_at)
    {
        return Err("withdrawal tombstone fields must be bounded, RFC 3339, and control-free");
    }
    serde_json::to_string(&WithdrawalPayload {
        issuer_organisation: issuer_norm,
        reason,
        record_id,
        withdrawn_at,
    })
    .map_err(|_| "withdrawal tombstone payload failed")
}
