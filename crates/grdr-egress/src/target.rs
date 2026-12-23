// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Destination checks before and after DNS, and address pinning so the connection goes to
//! the address that was checked.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use url::{Host, Url};

use crate::EgressError;
use crate::address::{
    is_internal_host_name, is_metadata_host_name, is_valid_dns_label, matches_dns_suffix,
};
use crate::policy::EgressPolicy;

const HTTPS: &str = "https";
const HTTP: &str = "http";

/// An HTTP destination whose addresses were resolved and checked once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedTarget {
    pub url: Url,
    pub host: String,
    pub port: u16,
    pub addrs: Vec<SocketAddr>,
}

/// A socket destination (syslog, SMTP) whose addresses were resolved and checked once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedSocket {
    /// ASCII host name or canonical IP literal, used for TLS server name checks.
    pub host: String,
    pub port: u16,
    pub addrs: Vec<SocketAddr>,
}

/// Checks a destination URL without resolving it. Plain `http` is accepted only for an
/// organisation that allowed internal ranges, and `pin_url` later requires every address to
/// sit inside them.
pub fn validate_url(raw: &str, policy: &EgressPolicy) -> Result<Url, EgressError> {
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_ascii_control() || c.is_ascii_whitespace() || matches!(c, '\\' | '#'))
    {
        return Err(EgressError::Denied(
            "destination URL contains whitespace, control or fragment characters".to_owned(),
        ));
    }
    let url = Url::parse(raw)
        .map_err(|e| EgressError::Denied(format!("destination URL is invalid: {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(EgressError::Denied(
            "destination URL must not embed credentials".to_owned(),
        ));
    }
    let scheme_ok =
        url.scheme() == HTTPS || (url.scheme() == HTTP && policy.has_allowed_internal_ranges());
    if !scheme_ok {
        return Err(EgressError::Denied(
            "destination URL must use https://".to_owned(),
        ));
    }
    if url.port() == Some(0) {
        return Err(EgressError::Denied(
            "destination port 0 is invalid".to_owned(),
        ));
    }
    let host = url
        .host()
        .ok_or_else(|| EgressError::Denied("destination URL has no host".to_owned()))?;
    check_host(&host, policy)?;
    Ok(url)
}

/// Checks a socket destination without resolving it and returns its canonical host.
pub fn validate_host_port(
    host: &str,
    port: u16,
    policy: &EgressPolicy,
) -> Result<String, EgressError> {
    if port == 0 {
        return Err(EgressError::Denied(
            "destination port 0 is invalid".to_owned(),
        ));
    }
    if host.is_empty()
        || host.chars().any(|c| {
            c.is_ascii_control()
                || c.is_ascii_whitespace()
                || matches!(c, '@' | '/' | '\\' | '?' | '#' | '[' | ']')
        })
    {
        return Err(EgressError::Denied(
            "destination host contains authority or control characters".to_owned(),
        ));
    }
    let authority = if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else if host.contains(':') {
        return Err(EgressError::Denied(
            "destination host must not carry a port".to_owned(),
        ));
    } else {
        host.to_owned()
    };
    let url = Url::parse(&format!("{HTTPS}://{authority}:{port}/"))
        .map_err(|e| EgressError::Denied(format!("destination host is invalid: {e}")))?;
    let parsed = url
        .host()
        .ok_or_else(|| EgressError::Denied("destination host is missing".to_owned()))?;
    check_host(&parsed, policy)
}

/// Refuses any resolved address the policy does not permit.
pub fn check_resolved(addrs: &[SocketAddr], policy: &EgressPolicy) -> Result<(), EgressError> {
    if addrs.is_empty() {
        return Err(EgressError::Denied(
            "DNS lookup returned no addresses".to_owned(),
        ));
    }
    match addrs.iter().find(|a| !policy.permits_ip(a.ip())) {
        Some(addr) => Err(EgressError::Denied(format!(
            "resolved address `{}` is not a permitted destination",
            addr.ip()
        ))),
        None => Ok(()),
    }
}

/// True when every address is inside a range the organisation allowed, the only case in which
/// a delivery may travel without TLS.
#[must_use]
pub fn plaintext_permitted(addrs: &[SocketAddr], policy: &EgressPolicy) -> bool {
    !addrs.is_empty() && addrs.iter().all(|a| policy.allows_internal(a.ip()))
}

/// Validates, resolves and checks an HTTP destination.
pub async fn pin_url(raw: &str, policy: &EgressPolicy) -> Result<PinnedTarget, EgressError> {
    let url = validate_url(raw, policy)?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| EgressError::Denied("destination URL has no port".to_owned()))?;
    let host = url
        .host_str()
        .ok_or_else(|| EgressError::Denied("destination URL has no host".to_owned()))?
        .to_owned();
    let addrs = match url.host() {
        Some(Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Some(Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        Some(Host::Domain(domain)) => resolve(domain, port, policy.request_timeout()).await?,
        None => {
            return Err(EgressError::Denied(
                "destination URL has no host".to_owned(),
            ));
        }
    };
    check_resolved(&addrs, policy)?;
    if url.scheme() == HTTP && !plaintext_permitted(&addrs, policy) {
        return Err(EgressError::Denied(
            "plain http is only allowed inside the organisation's allowed internal ranges"
                .to_owned(),
        ));
    }
    Ok(PinnedTarget {
        url,
        host,
        port,
        addrs,
    })
}

/// Validates, resolves and checks a socket destination.
pub async fn pin_host_port(
    host: &str,
    port: u16,
    policy: &EgressPolicy,
    timeout: Duration,
) -> Result<PinnedSocket, EgressError> {
    let canonical = validate_host_port(host, port, policy)?;
    let addrs = match canonical.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => resolve(&canonical, port, timeout).await?,
    };
    check_resolved(&addrs, policy)?;
    Ok(PinnedSocket {
        host: canonical,
        port,
        addrs,
    })
}

async fn resolve(host: &str, port: u16, timeout: Duration) -> Result<Vec<SocketAddr>, EgressError> {
    let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| EgressError::Transient("DNS lookup timed out".to_owned()))?
        .map_err(|e| EgressError::Transient(format!("DNS lookup failed: {e}")))?;
    Ok(addrs.collect())
}

fn check_host(host: &Host<&str>, policy: &EgressPolicy) -> Result<String, EgressError> {
    let canonical = match host {
        Host::Ipv4(ip) => {
            check_literal(IpAddr::V4(*ip), policy)?;
            ip.to_string()
        }
        Host::Ipv6(ip) => {
            check_literal(IpAddr::V6(*ip), policy)?;
            ip.to_string()
        }
        Host::Domain(domain) => check_domain(domain, policy)?,
    };
    if policy.host_constraints_blocked() {
        return Err(EgressError::Denied(
            "host constraint intersection left no permitted hosts".to_owned(),
        ));
    }
    if !policy.host_constraints().is_empty()
        && !policy
            .host_constraints()
            .iter()
            .any(|suffix| matches_dns_suffix(&canonical, suffix))
    {
        return Err(EgressError::Denied(format!(
            "host `{canonical}` is outside the allowed host constraints"
        )));
    }
    Ok(canonical)
}

fn check_literal(ip: IpAddr, policy: &EgressPolicy) -> Result<(), EgressError> {
    if policy.permits_ip(ip) {
        Ok(())
    } else {
        Err(EgressError::Denied(format!(
            "address `{ip}` is not a permitted destination"
        )))
    }
}

fn check_domain(domain: &str, policy: &EgressPolicy) -> Result<String, EgressError> {
    let ascii = idna::domain_to_ascii(domain)
        .map_err(|_| EgressError::Denied("destination host is not a valid name".to_owned()))?;
    if ascii.ends_with('.') || !ascii.split('.').all(is_valid_dns_label) {
        return Err(EgressError::Denied(format!(
            "destination host `{ascii}` is not a valid DNS name"
        )));
    }
    if is_metadata_host_name(&ascii)
        || (!policy.has_allowed_internal_ranges() && is_internal_host_name(&ascii))
    {
        return Err(EgressError::Denied(format!(
            "host `{ascii}` names a local, internal or metadata service"
        )));
    }
    Ok(ascii)
}
