// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use grdr_egress::{EnrolmentTlsTrust, EnrolmentVerdict, PinnedTarget};
use grdr_wire::enrolment_file::SignedEnrolmentOffer;
use url::Url;

use crate::egress::unwrap_embedded_ipv4;
use crate::enrol::EnrolCliError;

/// How the joining machine authenticates the server's TLS. A root the administrator handed over
/// (an enrolment file's private CA) or a pinned certificate key also admits a server on this
/// machine's loopback address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginTrust {
    PublicRoots,
    PinnedRoots,
}

pub fn https_origin(raw: &str, trust: OriginTrust) -> Result<Url, EnrolCliError> {
    let invalid = || EnrolCliError::Invalid("server address must be an HTTPS origin".into());
    let raw = raw.trim();
    let authority = raw.strip_prefix("https://").ok_or_else(invalid)?;
    if authority
        .strip_suffix('/')
        .unwrap_or(authority)
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '@' | '\\'))
    {
        return Err(invalid());
    }
    let mut url = Url::parse(raw).map_err(|_| invalid())?;
    if url.port() == Some(0) || url.host().is_none() {
        return Err(invalid());
    }
    if url
        .host_str()
        .is_some_and(|host| is_forbidden_origin_host(host, trust))
    {
        return Err(EnrolCliError::Invalid(match trust {
            OriginTrust::PublicRoots => "a loopback, link-local or cloud metadata address is not a server origin; a server on this machine needs its enrolment file, which carries its TLS root".into(),
            OriginTrust::PinnedRoots => "a link-local or cloud metadata address is not a server origin".into(),
        }));
    }
    if url.username() != "" || url.password().is_some() {
        return Err(invalid());
    }
    if let Some(domain) = url.domain().and_then(|host| host.strip_suffix('.')) {
        let domain = domain.to_owned();
        url.set_host(Some(&domain)).map_err(|_| invalid())?;
    }
    Ok(url)
}

/// Proves the enrolment key to the server over verified HTTPS and returns the offer the server
/// signed for it. The caller checks the signature against a fleet key it pinned beforehand.
pub fn fetch_offer(
    origin: &Url,
    token: &str,
    trust: EnrolmentTlsTrust<'_>,
    origin_trust: OriginTrust,
) -> Result<SignedEnrolmentOffer, EnrolCliError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| EnrolCliError::Invalid("cannot initialise enrolment transport".into()))?;
    let verdict = runtime.block_on(verify_origin(origin.clone(), token, trust, origin_trust));
    runtime.shutdown_background();
    match verdict? {
        EnrolmentVerdict::Offered(offer) => Ok(offer),
        EnrolmentVerdict::Unavailable(status) => Err(EnrolCliError::Invalid(format!(
            "the server is temporarily unavailable for enrolment (HTTP {status}); ask your server administrator to check server readiness and try again"
        ))),
        EnrolmentVerdict::Refused(status) => Err(EnrolCliError::Invalid(format!(
            "GRDR-ENROL-0006: the server refused the enrolment key (HTTP {status}); ask your administrator for an active key"
        ))),
    }
}

async fn verify_origin(
    origin: Url,
    token: &str,
    tls: EnrolmentTlsTrust<'_>,
    trust: OriginTrust,
) -> Result<EnrolmentVerdict, EnrolCliError> {
    let limits = crate::brand::cli_limits().map_err(EnrolCliError::Invalid)?;
    let timeout = Duration::from_millis(limits.enrolment_verify_timeout_ms);
    let proxied = grdr_egress::proxy_applies_to(&origin);
    let target = prepare_pinned_target(&origin, trust, timeout, proxied).await?;
    let max_response_bytes = usize::try_from(limits.enrolment_credential_max_bytes)
        .map_err(|_| EnrolCliError::Invalid("enrolment size limit is out of range".into()))?;
    grdr_egress::verify_enrolment(target, token, tls, timeout, max_response_bytes)
        .await
        .map_err(|_| {
            EnrolCliError::Invalid("could not verify the enrolment server over HTTPS".into())
        })
}

async fn prepare_pinned_target(
    origin: &Url,
    trust: OriginTrust,
    timeout: Duration,
    proxied: bool,
) -> Result<PinnedTarget, EnrolCliError> {
    if origin.scheme() != "https" {
        return Err(EnrolCliError::Invalid(
            "server address must be an HTTPS origin".into(),
        ));
    }
    let port = origin.port().unwrap_or(443);
    let host = origin
        .host()
        .ok_or_else(|| EnrolCliError::Invalid("enrolment server address has no host".into()))?;
    if let Some(host_str) = origin.host_str()
        && is_forbidden_origin_host(host_str, trust)
    {
        return Err(EnrolCliError::Invalid(
            match trust {
                OriginTrust::PublicRoots => "a loopback, link-local or cloud metadata address is not a server origin; a server on this machine needs its enrolment file, which carries its TLS root".into(),
                OriginTrust::PinnedRoots => "a link-local or cloud metadata address is not a server origin".into(),
            },
        ));
    }
    let addrs = match host {
        url::Host::Domain(_) if proxied => Vec::new(),
        url::Host::Domain(domain) => {
            let lookup = tokio::net::lookup_host((domain, port));
            let addresses = tokio::time::timeout(timeout, lookup)
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or_else(|| EnrolCliError::Invalid("cannot resolve enrolment server".into()))?;
            checked_addresses(addresses, trust)?
        }
        url::Host::Ipv4(ip) => {
            checked_addresses(std::iter::once(SocketAddr::from((ip, port))), trust)?
        }
        url::Host::Ipv6(ip) => {
            checked_addresses(std::iter::once(SocketAddr::from((ip, port))), trust)?
        }
    };
    Ok(PinnedTarget {
        host: host.to_string(),
        url: origin.clone(),
        port,
        addrs,
    })
}

fn checked_addresses(
    addresses: impl Iterator<Item = SocketAddr>,
    trust: OriginTrust,
) -> Result<Vec<SocketAddr>, EnrolCliError> {
    let addresses: Vec<_> = addresses.collect();
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|addr| is_forbidden_origin_ip_with_trust(addr.ip(), trust))
    {
        return Err(EnrolCliError::Invalid(
            "enrolment server resolved to no address or a forbidden address".into(),
        ));
    }
    Ok(addresses)
}

fn is_forbidden_origin_host(host: &str, trust: OriginTrust) -> bool {
    let norm = host.trim_end_matches('.');
    if matches!(
        norm,
        "metadata" | "metadata.google.internal" | "metadata.goog" | "instance-data"
    ) {
        return true;
    }
    if norm == "localhost" || norm.ends_with(".localhost") || norm.ends_with(".local") {
        return trust == OriginTrust::PublicRoots;
    }
    if let Ok(ip) = norm.trim_matches(['[', ']']).parse::<IpAddr>() {
        return is_forbidden_origin_ip_with_trust(ip, trust);
    }
    false
}

pub(crate) fn is_forbidden_origin_ip(ip: IpAddr) -> bool {
    is_forbidden_origin_ip_with_trust(ip, OriginTrust::PublicRoots)
}

fn is_forbidden_origin_ip_with_trust(ip: IpAddr, trust: OriginTrust) -> bool {
    let loopback = match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || unwrap_embedded_ipv4(v6).is_some_and(|v4| v4.is_loopback())
        }
    };
    if loopback {
        return trust == OriginTrust::PublicRoots;
    }
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let segs = v6.segments();
            // AWS IPv6 IMDS fd00:ec2::254 and link-local fe80::/10 and documentation 2001:db8::/32.
            if (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
                || (segs[0] == 0xfd00 && segs[1] == 0x0ec2 && segs[7] == 0x0254)
            {
                return true;
            }
            unwrap_embedded_ipv4(v6).is_some_and(is_forbidden_v4)
        }
    }
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, d] = v4.octets();
    v4.is_loopback()
        || v4.is_unspecified()
        || a == 0
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (a == 100 && b == 100 && c == 100 && d == 200)
        || (a == 192 && b == 0 && c == 0 && d == 192)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC: OriginTrust = OriginTrust::PublicRoots;
    const PINNED: OriginTrust = OriginTrust::PinnedRoots;

    #[test]
    fn rejects_mixed_resolution_and_non_origin_urls() {
        for value in [
            "https://metadata.google.internal",
            "https://127.0.0.1",
            "https://localhost:8443",
            "https://user@example.org",
            "https://example.org/path",
            "https://example.org/path/..",
            "https://example.org\\",
            "https://exa\tmple.org",
            "https://example.org:0",
            "https://example.org/?target=test",
            "https://example.org/#anchor",
            "http://example.org",
        ] {
            assert!(https_origin(value, PUBLIC).is_err(), "{value}");
        }
        let mixed = [
            SocketAddr::from(([192, 168, 1, 10], 8443)),
            SocketAddr::from(([169, 254, 169, 254], 8443)),
        ];
        assert!(checked_addresses(mixed.into_iter(), PINNED).is_err());
        assert_eq!(
            https_origin("https://EXAMPLE.org.:443/", PUBLIC)
                .expect("absolute DNS name")
                .origin()
                .ascii_serialization(),
            "https://example.org"
        );
    }

    #[test]
    fn a_pinned_root_admits_a_loopback_server_but_never_metadata() {
        for value in [
            "https://127.0.0.1:28216",
            "https://localhost:28216",
            "https://[::1]:28216",
        ] {
            assert!(https_origin(value, PINNED).is_ok(), "{value}");
            assert!(https_origin(value, PUBLIC).is_err(), "{value}");
        }
        for value in [
            "https://169.254.169.254",
            "https://[::ffff:169.254.169.254]",
            "https://metadata.google.internal",
            "http://127.0.0.1:28216",
        ] {
            assert!(https_origin(value, PINNED).is_err(), "{value}");
        }
        let loopback = [SocketAddr::from(([127, 0, 0, 1], 28216))];
        assert!(checked_addresses(loopback.into_iter(), PINNED).is_ok());
        assert!(checked_addresses(loopback.into_iter(), PUBLIC).is_err());
        assert!(https_origin("https://10.0.0.5:8443", PUBLIC).is_ok());
    }

    #[tokio::test]
    async fn proxied_domain_skips_local_dns_while_preserving_origin_trust_and_direct_requires_dns()
    {
        let timeout = Duration::from_millis(200);
        let unresolvable = Url::parse("https://no-local-dns.invalid:8443").expect("url");
        let direct = prepare_pinned_target(&unresolvable, PUBLIC, timeout, false).await;
        assert!(
            matches!(direct, Err(EnrolCliError::Invalid(ref msg)) if msg.contains("cannot resolve enrolment server")),
            "direct unresolvable domain must fail DNS: {direct:?}"
        );

        let proxied = prepare_pinned_target(&unresolvable, PUBLIC, timeout, true)
            .await
            .expect("proxied domain skips local DNS");
        assert!(proxied.addrs.is_empty());
        assert_eq!(proxied.host, "no-local-dns.invalid");

        let metadata_ip = Url::parse("https://169.254.169.254:8443").expect("url");
        assert!(
            prepare_pinned_target(&metadata_ip, PINNED, timeout, true)
                .await
                .is_err(),
            "forbidden IP literal still fails OriginTrust even when proxied"
        );
        let loopback_host = Url::parse("https://localhost:8443").expect("url");
        assert!(
            prepare_pinned_target(&loopback_host, PUBLIC, timeout, true)
                .await
                .is_err(),
            "OriginTrust host check stays active when proxied"
        );
        let http_scheme = Url::parse("http://no-local-dns.invalid:8443").expect("url");
        assert!(
            prepare_pinned_target(&http_scheme, PUBLIC, timeout, true)
                .await
                .is_err(),
            "HTTPS scheme check stays active when proxied"
        );
    }
}
