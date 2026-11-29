// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use ipnet::{Ipv4Net, Ipv6Net};
use reqwest::{Client, Response};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::ExportError;

pub const DEFAULT_EGRESS_TIMEOUT_MS: u64 = 10_000;
pub const MAX_EGRESS_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

const DISALLOWED_HOST_EXACT: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata",
    "metadata.google.internal",
];

const DISALLOWED_HOST_SUFFIXES: &[&str] =
    &[".localhost", ".local", ".internal", ".localdomain", ".arpa"];

const RESERVED_V4_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

const RESERVED_V6_CIDRS: &[&str] = &[
    "::/128",
    "::1/128",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:2::/48",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPolicy {
    pub allow_private_ranges: bool,
    pub host_constraints: Vec<String>,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEgressTarget {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub resolved_addrs: Vec<SocketAddr>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            allow_private_ranges: false,
            host_constraints: Vec::new(),
            timeout_ms: DEFAULT_EGRESS_TIMEOUT_MS,
            max_response_bytes: MAX_EGRESS_RESPONSE_BYTES,
        }
    }
}

pub fn validate_export_url(raw: &str, policy: &EgressPolicy) -> Result<Url, ExportError> {
    if raw.is_empty()
        || raw.chars().any(|c| {
            c.is_ascii_control() || c.is_ascii_whitespace() || matches!(c, '\\' | '?' | '#')
        })
    {
        return Err(ExportError::SinkUnavailable(
            "egress URL contains whitespace, control, query, or fragment characters".to_owned(),
        ));
    }

    let url = Url::parse(raw)
        .map_err(|e| ExportError::SinkUnavailable(format!("invalid egress URL: {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ExportError::SinkUnavailable(
            "egress URL must not embed credentials".to_owned(),
        ));
    }

    let is_https = url.scheme() == "https";
    let is_http = url.scheme() == "http";
    if !is_https && !(policy.allow_private_ranges && is_http) {
        return Err(ExportError::SinkUnavailable(
            "egress URL must use https://".to_owned(),
        ));
    }

    let Some(host) = url.host() else {
        return Err(ExportError::SinkUnavailable(
            "egress URL missing host".to_owned(),
        ));
    };

    if is_always_forbidden_metadata_host(&host)
        || (!policy.allow_private_ranges && is_forbidden_host(&host))
    {
        return Err(ExportError::SinkUnavailable(format!(
            "private, loopback, or metadata host `{host}` rejected"
        )));
    }

    let ascii_host = match host {
        Host::Domain(domain) => idna::domain_to_ascii(domain)
            .map_err(|_| ExportError::SinkUnavailable("invalid IDNA host".to_owned()))?,
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };

    if !policy.host_constraints.is_empty()
        && !policy
            .host_constraints
            .iter()
            .any(|suffix| matches_dns_suffix(&ascii_host, suffix))
    {
        return Err(ExportError::SinkUnavailable(format!(
            "host `{ascii_host}` violates manifest host_constraints"
        )));
    }

    Ok(url)
}

pub fn validate_resolved_addrs(
    addrs: &[SocketAddr],
    allow_private_ranges: bool,
) -> Result<(), ExportError> {
    if addrs.is_empty() {
        return Err(ExportError::SinkUnavailable(
            "DNS lookup returned zero socket addresses".to_owned(),
        ));
    }
    for addr in addrs {
        if is_always_forbidden_metadata_ip(addr.ip())
            || (!allow_private_ranges && is_private_or_reserved_ip(addr.ip()))
        {
            return Err(ExportError::SinkUnavailable(format!(
                "resolved IP `{}` rejected by SSRF guard",
                addr.ip()
            )));
        }
    }
    Ok(())
}

pub async fn resolve_and_pin_target(
    raw_url: &str,
    policy: &EgressPolicy,
) -> Result<ValidatedEgressTarget, ExportError> {
    let url = validate_export_url(raw_url, policy)?;
    let port = url.port_or_known_default().unwrap_or(443);
    let host_str = url
        .host_str()
        .ok_or_else(|| ExportError::SinkUnavailable("URL missing host".to_owned()))?
        .to_owned();

    let resolved: Vec<SocketAddr> = match url.host() {
        Some(Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Some(Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        Some(Host::Domain(domain)) => {
            let timeout = Duration::from_millis(policy.timeout_ms.max(100));
            let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((domain, port)))
                .await
                .map_err(|_| ExportError::Transient("DNS resolution timed out".to_owned()))?
                .map_err(|e| ExportError::Transient(format!("DNS resolution failed: {e}")))?;
            addrs.collect()
        }
        None => {
            return Err(ExportError::SinkUnavailable(
                "URL missing parsed host".to_owned(),
            ));
        }
    };

    validate_resolved_addrs(&resolved, policy.allow_private_ranges)?;
    if url.scheme() == "http" && !all_private_or_reserved(&resolved) {
        return Err(ExportError::SinkUnavailable(
            "plain http is only allowed to private or loopback addresses".to_owned(),
        ));
    }
    Ok(ValidatedEgressTarget {
        url,
        host: host_str,
        port,
        resolved_addrs: resolved,
    })
}

fn all_private_or_reserved(addrs: &[SocketAddr]) -> bool {
    addrs.iter().all(|a| is_private_or_reserved_ip(a.ip()))
}

pub fn build_pinned_http_client(
    target: &ValidatedEgressTarget,
    policy: &EgressPolicy,
) -> Result<Client, ExportError> {
    let mut builder = Client::builder()
        .https_only(target.url.scheme() != "http")
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(policy.timeout_ms.max(100)));

    if target.url.domain().is_some() {
        builder = builder.resolve_to_addrs(&target.host, &target.resolved_addrs);
    }

    builder
        .build()
        .map_err(|e| ExportError::SinkUnavailable(format!("pinned HTTP client init failed: {e}")))
}

pub async fn read_bounded_http_body(
    mut resp: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ExportError> {
    let limit = max_bytes.min(MAX_EGRESS_RESPONSE_BYTES);
    let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
    if let Some(len) = resp.content_length()
        && len > limit_u64
    {
        return Err(ExportError::SinkUnavailable(format!(
            "HTTP response length {len} exceeds {limit} byte cap"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ExportError::SinkUnavailable(format!("HTTP body read failed: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > limit {
            return Err(ExportError::SinkUnavailable(format!(
                "HTTP response body exceeds {limit} byte cap"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub(crate) fn validate_syslog_host_and_port(
    host: &str,
    port: u16,
    policy: &EgressPolicy,
) -> Result<String, ExportError> {
    if port == 0 {
        return Err(ExportError::SinkUnavailable(
            "syslog port 0 is invalid".to_owned(),
        ));
    }
    if host.is_empty()
        || host.chars().any(|c| {
            c.is_ascii_control()
                || c.is_ascii_whitespace()
                || matches!(c, '@' | '/' | '\\' | '?' | '#')
        })
    {
        return Err(ExportError::SinkUnavailable(
            "syslog host contains invalid authority or control characters".to_owned(),
        ));
    }
    let clean_host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if clean_host.is_empty()
        || (clean_host.contains(':') && clean_host.parse::<Ipv6Addr>().is_err())
    {
        return Err(ExportError::SinkUnavailable(
            "syslog host contains invalid port/colon syntax".to_owned(),
        ));
    }

    let formatted_url = if clean_host.parse::<Ipv6Addr>().is_ok() {
        format!("https://[{clean_host}]:{port}/")
    } else {
        format!("https://{clean_host}:{port}/")
    };
    let parsed = Url::parse(&formatted_url)
        .map_err(|e| ExportError::SinkUnavailable(format!("invalid syslog host `{host}`: {e}")))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ExportError::SinkUnavailable(
            "syslog host must not include userinfo, path, query, or fragment".to_owned(),
        ));
    }
    let Some(parsed_host) = parsed.host() else {
        return Err(ExportError::SinkUnavailable(
            "syslog target missing parsed host".to_owned(),
        ));
    };
    if is_always_forbidden_metadata_host(&parsed_host)
        || (!policy.allow_private_ranges && is_forbidden_host(&parsed_host))
    {
        return Err(ExportError::SinkUnavailable(format!(
            "syslog host `{host}` rejected by SSRF guard"
        )));
    }
    let ascii_host = match parsed_host {
        Host::Domain(d) => idna::domain_to_ascii(d)
            .map_err(|_| ExportError::SinkUnavailable("invalid syslog IDNA host".to_owned()))?,
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    if !policy.host_constraints.is_empty()
        && !policy
            .host_constraints
            .iter()
            .any(|s| matches_dns_suffix(&ascii_host, s))
    {
        return Err(ExportError::SinkUnavailable(format!(
            "syslog host `{ascii_host}` violates host_constraints"
        )));
    }
    Ok(ascii_host)
}

fn is_always_forbidden_metadata_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(v4) => is_always_forbidden_metadata_ip(IpAddr::V4(*v4)),
        Host::Ipv6(v6) => is_always_forbidden_metadata_ip(IpAddr::V6(*v6)),
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower == "metadata" || lower == "metadata.google.internal" {
                return true;
            }
            if let Ok(ip) = lower.parse::<IpAddr>() {
                return is_always_forbidden_metadata_ip(ip);
            }
            false
        }
    }
}

fn is_forbidden_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(v4) => is_private_or_reserved_ip(IpAddr::V4(*v4)),
        Host::Ipv6(v6) => is_private_or_reserved_ip(IpAddr::V6(*v6)),
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if DISALLOWED_HOST_EXACT.contains(&lower.as_str())
                || DISALLOWED_HOST_SUFFIXES.iter().any(|s| lower.ends_with(s))
            {
                return true;
            }
            if let Ok(ip) = lower.parse::<IpAddr>() {
                return is_private_or_reserved_ip(ip);
            }
            false
        }
    }
}

fn is_always_forbidden_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || matches!(
                    v4.octets(),
                    [169, 254, 169, 254] | [169, 254, 170, 2] | [100, 100, 100, 200]
                )
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_always_forbidden_metadata_ip(IpAddr::V4(mapped));
            }
            if let Some(compat) = v6.to_ipv4() {
                return is_always_forbidden_metadata_ip(IpAddr::V4(compat));
            }
            if let Some(embedded) = extract_nat64_or_6to4_ipv4(v6)
                && is_always_forbidden_metadata_ip(IpAddr::V4(embedded))
            {
                return true;
            }
            let seg = v6.segments();
            let is_aws_imds_v6 = seg == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            is_aws_imds_v6 || v6.is_unspecified() || v6.is_multicast()
        }
    }
}

fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => is_forbidden_v6(v6),
    }
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    for cidr in RESERVED_V4_CIDRS {
        if let Ok(net) = cidr.parse::<Ipv4Net>()
            && net.contains(&v4)
        {
            return true;
        }
    }
    false
}

fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_forbidden_v4(mapped);
    }
    if let Some(compat) = v6.to_ipv4() {
        return is_forbidden_v4(compat);
    }
    if let Some(embedded) = extract_nat64_or_6to4_ipv4(v6)
        && is_forbidden_v4(embedded)
    {
        return true;
    }
    for cidr in RESERVED_V6_CIDRS {
        if let Ok(net) = cidr.parse::<Ipv6Net>()
            && net.contains(&v6)
        {
            return true;
        }
    }
    false
}

fn extract_nat64_or_6to4_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = v6.segments();
    let is_nat64_wk = seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0;
    if is_nat64_wk {
        return Some(Ipv4Addr::new(
            u8::try_from(seg[6] >> 8).unwrap_or(0),
            u8::try_from(seg[6] & 0xff).unwrap_or(0),
            u8::try_from(seg[7] >> 8).unwrap_or(0),
            u8::try_from(seg[7] & 0xff).unwrap_or(0),
        ));
    }
    if seg[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            u8::try_from(seg[1] >> 8).unwrap_or(0),
            u8::try_from(seg[1] & 0xff).unwrap_or(0),
            u8::try_from(seg[2] >> 8).unwrap_or(0),
            u8::try_from(seg[2] & 0xff).unwrap_or(0),
        ));
    }
    None
}

fn matches_dns_suffix(host: &str, suffix: &str) -> bool {
    let host_l = host.trim_end_matches('.').to_ascii_lowercase();
    let norm = suffix.trim().to_ascii_lowercase();
    let label = norm.strip_prefix('.').unwrap_or(&norm);
    if label.is_empty() {
        return false;
    }
    host_l == label || host_l.ends_with(&format!(".{label}"))
}
