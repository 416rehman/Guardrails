// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use reqwest::{Client, Response};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::IdentityError;

pub(crate) const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 10;
pub(crate) const MAX_HTTP_RESPONSE_BYTES: usize = 1_048_576;

pub(crate) async fn read_bounded_response_text(
    mut resp: Response,
    label: &str,
) -> Result<Zeroizing<String>, IdentityError> {
    let max_u64 = u64::try_from(MAX_HTTP_RESPONSE_BYTES).unwrap_or(u64::MAX);
    if let Some(len) = resp.content_length()
        && len > max_u64
    {
        return Err(IdentityError::SecretStore(format!(
            "{label} response exceeds 1MiB cap"
        )));
    }
    let mut buf = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| IdentityError::SecretStore(format!("{label} response read failed: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_HTTP_RESPONSE_BYTES {
            return Err(IdentityError::SecretStore(format!(
                "{label} response body exceeds 1MiB cap"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    let raw_bytes = std::mem::take(&mut *buf);
    let text = String::from_utf8(raw_bytes)
        .map_err(|e| IdentityError::SecretStore(format!("{label} response invalid UTF-8: {e}")))?;
    Ok(Zeroizing::new(text))
}

pub(crate) fn validate_single_segment(label: &str, value: &str) -> Result<(), IdentityError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || value.contains("..")
    {
        return Err(IdentityError::InvalidHttpEndpoint(format!(
            "invalid {label} path segment"
        )));
    }
    Ok(())
}

pub(crate) fn validate_endpoint_url(
    raw: &str,
    allow_insecure_loopback: bool,
) -> Result<Url, IdentityError> {
    let mut url = validate_exact_endpoint_url(raw, allow_insecure_loopback)?;
    if !url.path().ends_with('/') {
        let new_path = format!("{}/", url.path());
        url.set_path(&new_path);
    }
    Ok(url)
}

pub fn validate_exact_endpoint_url(
    raw: &str,
    allow_insecure_loopback: bool,
) -> Result<Url, IdentityError> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(IdentityError::InvalidHttpEndpoint(
            "endpoint URL contains control characters or is empty".to_string(),
        ));
    }
    let url = Url::parse(raw)
        .map_err(|e| IdentityError::InvalidHttpEndpoint(format!("invalid endpoint URL: {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(IdentityError::InvalidHttpEndpoint(
            "endpoint URL must not embed credentials".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(IdentityError::InvalidHttpEndpoint(
            "endpoint URL must not contain query or fragment".to_string(),
        ));
    }
    let Some(host) = url.host() else {
        return Err(IdentityError::InvalidHttpEndpoint(
            "endpoint URL missing host".to_string(),
        ));
    };
    if is_forbidden_metadata_or_unspecified_host(&host) {
        return Err(IdentityError::InvalidHttpEndpoint(
            "endpoint host is unspecified, link-local metadata, or multicast".to_string(),
        ));
    }
    let loopback = is_loopback_host(&host);
    if loopback && !allow_insecure_loopback {
        return Err(IdentityError::InvalidHttpEndpoint(
            "endpoint loopback host requires explicit allow_insecure_loopback".to_string(),
        ));
    }
    let is_https = url.scheme() == "https";
    let is_loopback_http = allow_insecure_loopback && url.scheme() == "http" && loopback;
    if !is_https && !is_loopback_http {
        return Err(IdentityError::InvalidHttpEndpoint(
            "endpoint must use https (or explicit loopback http in test)".to_string(),
        ));
    }
    Ok(url)
}

pub fn validate_protected_resource_uri(raw: &str) -> Result<Url, IdentityError> {
    if !crate::ceiling_ref::is_safe_resource_string(raw) {
        return Err(IdentityError::InvalidHttpEndpoint(
            "RFC 8707 resource is not a safe resource URI".to_string(),
        ));
    }
    let url = Url::parse(raw)
        .map_err(|e| IdentityError::InvalidHttpEndpoint(format!("invalid resource URI: {e}")))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(IdentityError::InvalidHttpEndpoint(
            "RFC 8707 resource must not embed credentials, query, or fragment".to_string(),
        ));
    }
    let Some(host) = url.host() else {
        return Err(IdentityError::InvalidHttpEndpoint(
            "RFC 8707 resource missing host".to_string(),
        ));
    };
    if is_forbidden_metadata_or_unspecified_host(&host) {
        return Err(IdentityError::InvalidHttpEndpoint(
            "RFC 8707 resource host is forbidden".to_string(),
        ));
    }
    let valid_scheme =
        url.scheme() == "https" || (url.scheme() == "http" && is_loopback_host(&host));
    if !valid_scheme {
        return Err(IdentityError::InvalidHttpEndpoint(
            "RFC 8707 resource must use https (or http on local loopback)".to_string(),
        ));
    }
    Ok(url)
}

pub(crate) fn is_forbidden_ip_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return false;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return !mapped.is_loopback() && is_forbidden_ipv4(mapped);
            }
            if let Some(compat) = v6.to_ipv4()
                && is_forbidden_ipv4(compat)
            {
                return true;
            }
            let [s0, s1, s2, s3, s4, s5, _, _] = v6.segments();
            let ipv4_compat_96 = s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
            let ipv4_translated =
                s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0xffff && s5 == 0;
            let nat64_well_known =
                s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0;
            let nat64_local = s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001;
            let discard_net = s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0;
            let teredo = s0 == 0x2001 && s1 == 0x0000;
            let orchid_v2 = s0 == 0x2001 && (s1 & 0xfff0) == 0x0020;
            let benchmark_v6 = s0 == 0x2001 && s1 == 0x0002;
            let doc_net = s0 == 0x2001 && s1 == 0x0db8;
            let six_to_four = s0 == 0x2002;
            let unique_local = (s0 & 0xfe00) == 0xfc00;
            let link_local = (s0 & 0xffc0) == 0xfe80;
            let site_local = (s0 & 0xffc0) == 0xfec0;

            v6.is_unspecified()
                || v6.is_multicast()
                || ipv4_compat_96
                || ipv4_translated
                || nat64_well_known
                || nat64_local
                || discard_net
                || teredo
                || orchid_v2
                || benchmark_v6
                || doc_net
                || six_to_four
                || unique_local
                || link_local
                || site_local
        }
    }
}

pub(crate) fn validate_resolved_ips(
    addrs: &[SocketAddr],
    allow_insecure_loopback: bool,
) -> Result<(), IdentityError> {
    if addrs.is_empty() {
        return Err(IdentityError::InvalidHttpEndpoint(
            "endpoint DNS lookup returned no addresses".to_string(),
        ));
    }
    for addr in addrs {
        if is_forbidden_ip_addr(addr.ip())
            || (!allow_insecure_loopback && is_loopback_ip(addr.ip()))
        {
            return Err(IdentityError::InvalidHttpEndpoint(
                "endpoint host resolves to forbidden metadata, loopback, or unspecified address"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn pinned_client_for_url(
    url: &Url,
    fallback: &Client,
    allow_insecure_loopback: bool,
) -> Result<Client, IdentityError> {
    let Some(Host::Domain(domain)) = url.host() else {
        return Ok(fallback.clone());
    };
    if allow_insecure_loopback && domain.eq_ignore_ascii_case("localhost") {
        return Ok(fallback.clone());
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
        .await
        .map_err(|e| IdentityError::InvalidHttpEndpoint(format!("endpoint DNS resolution: {e}")))?
        .collect();
    validate_resolved_ips(&resolved, allow_insecure_loopback)?;
    Client::builder()
        .https_only(!allow_insecure_loopback)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS))
        .resolve_to_addrs(domain, &resolved)
        .build()
        .map_err(|e| {
            IdentityError::InvalidHttpEndpoint(format!("pinned HTTP client init failed: {e}"))
        })
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let zero_net = a == 0;
    let cgnat = a == 100 && (b & 0b1100_0000) == 64;
    let ietf_proto = a == 192 && b == 0 && c == 0;
    let test_net_1 = a == 192 && b == 0 && c == 2;
    let benchmark_net = a == 198 && (b == 18 || b == 19);
    let test_net_2 = a == 198 && b == 51 && c == 100;
    let test_net_3 = a == 203 && b == 0 && c == 113;
    let reserved_or_broadcast = a >= 240;

    zero_net
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || cgnat
        || ietf_proto
        || test_net_1
        || benchmark_net
        || test_net_2
        || test_net_3
        || reserved_or_broadcast
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => {
            ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Host::Domain(d) => d.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
    }
}

fn is_forbidden_metadata_or_unspecified_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(ip) => is_forbidden_ipv4(*ip),
        Host::Ipv6(ip) => is_forbidden_ip_addr(IpAddr::V6(*ip)),
        Host::Domain(d) => {
            let trimmed = d.trim_end_matches('.').to_ascii_lowercase();
            trimmed.is_empty()
                || trimmed == "metadata"
                || trimmed == "instance-data"
                || trimmed == "metadata.google.internal"
                || trimmed == "metadata.azure.internal"
                || trimmed.ends_with(".internal")
                || trimmed.ends_with(".local")
                || trimmed.ends_with(".arpa")
                || trimmed.ends_with(".localdomain")
                || trimmed.ends_with(".localhost")
        }
    }
}
