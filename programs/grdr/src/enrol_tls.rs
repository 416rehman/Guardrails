// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use grdr_egress::PinnedTarget;
use grdr_wire::enrolment_file::{ENROLMENT_FILE_VERSION, EnrolmentFile};
use reqwest::StatusCode;
use url::Url;

use crate::egress::unwrap_embedded_ipv4;
use crate::enrol::EnrolCliError;

pub fn https_origin(raw: &str) -> Result<Url, EnrolCliError> {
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
    if url.host_str().is_some_and(is_forbidden_origin_host) {
        return Err(EnrolCliError::Invalid(
            "forbidden loopback, link-local, or cloud metadata origin".into(),
        ));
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

pub fn verify_server(file: &EnrolmentFile, server: &str) -> Result<String, EnrolCliError> {
    if file.version != ENROLMENT_FILE_VERSION {
        return Err(EnrolCliError::Invalid(
            "unsupported enrolment file version".into(),
        ));
    }
    let origin = https_origin(server)?;
    let server_origin = origin.origin();
    if https_origin(&file.server_origin)?.origin() != server_origin {
        return Err(EnrolCliError::Invalid(
            "enrolment file names a different HTTPS origin".into(),
        ));
    }
    if file.token.len() < 8
        || file
            .token
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(EnrolCliError::Invalid(
            "invalid enrolment file credential".into(),
        ));
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| EnrolCliError::Invalid("cannot initialise enrolment transport".into()))?;
    let status = runtime.block_on(verify_origin(origin, file));
    runtime.shutdown_background();
    let status = status?;
    if status != StatusCode::NO_CONTENT.as_u16() {
        return Err(EnrolCliError::Invalid(format!(
            "server refused enrolment verification (HTTP {status})"
        )));
    }
    Ok(server_origin.ascii_serialization())
}

async fn verify_origin(origin: Url, file: &EnrolmentFile) -> Result<u16, EnrolCliError> {
    let timeout = Duration::from_millis(
        crate::brand::cli_limits()
            .map_err(EnrolCliError::Invalid)?
            .enrolment_verify_timeout_ms,
    );
    let port = origin.port().unwrap_or(443);
    let host = origin
        .host()
        .ok_or_else(|| EnrolCliError::Invalid("enrolment server address has no host".into()))?;
    let addrs = match host {
        url::Host::Domain(domain) => {
            let lookup = tokio::net::lookup_host((domain, port));
            let addresses = tokio::time::timeout(timeout, lookup)
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or_else(|| EnrolCliError::Invalid("cannot resolve enrolment server".into()))?;
            checked_addresses(addresses)?
        }
        url::Host::Ipv4(ip) => checked_addresses(std::iter::once(SocketAddr::from((ip, port))))?,
        url::Host::Ipv6(ip) => checked_addresses(std::iter::once(SocketAddr::from((ip, port))))?,
    };
    let target = PinnedTarget {
        host: host.to_string(),
        url: origin,
        port,
        addrs,
    };
    grdr_egress::verify_enrolment(
        target,
        &file.token,
        file.server_tls_anchors.as_deref(),
        timeout,
    )
    .await
    .map_err(|_| EnrolCliError::Invalid("could not verify the enrolment server over HTTPS".into()))
}

fn checked_addresses(
    addresses: impl Iterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>, EnrolCliError> {
    let addresses: Vec<_> = addresses.collect();
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|addr| is_forbidden_origin_ip(addr.ip()))
    {
        return Err(EnrolCliError::Invalid(
            "enrolment server resolved to no address or a forbidden address".into(),
        ));
    }
    Ok(addresses)
}

fn is_forbidden_origin_host(host: &str) -> bool {
    let norm = host.trim_end_matches('.');
    if matches!(
        norm,
        "localhost" | "metadata" | "metadata.google.internal" | "metadata.goog" | "instance-data"
    ) || norm.ends_with(".localhost")
        || norm.ends_with(".local")
    {
        return true;
    }
    if let Ok(ip) = norm.trim_matches(['[', ']']).parse::<IpAddr>() {
        return is_forbidden_origin_ip(ip);
    }
    false
}

pub(crate) fn is_forbidden_origin_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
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

    #[test]
    fn rejects_mixed_resolution_and_non_origin_urls() {
        for value in [
            "https://metadata.google.internal",
            "https://127.0.0.1",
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
            assert!(https_origin(value).is_err(), "{value}");
        }
        let mixed = [
            SocketAddr::from(([192, 168, 1, 10], 8443)),
            SocketAddr::from(([169, 254, 169, 254], 8443)),
        ];
        assert!(checked_addresses(mixed.into_iter()).is_err());
        assert_eq!(
            https_origin("https://EXAMPLE.org.:443/")
                .expect("absolute DNS name")
                .origin()
                .ascii_serialization(),
            "https://example.org"
        );
    }

    #[test]
    fn rejects_origin_mismatch_before_using_the_credential() {
        let file = EnrolmentFile {
            version: ENROLMENT_FILE_VERSION,
            server_origin: "https://example.invalid:8443".into(),
            token: "some-credential".into(),
            server_tls_anchors: None,
        };
        let result = verify_server(&file, "https://example.invalid:44444");
        assert!(
            matches!(result, Err(EnrolCliError::Invalid(message)) if message.contains("different HTTPS origin"))
        );
    }
}
