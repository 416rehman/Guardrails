// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::SocketAddr;

use grdr_model::{CodedError, error::CODE_INVALID_INPUT};
use grdr_ports::ProfileKind;
use url::{Host, Url};

pub fn resolve_public_url(
    configured: Option<&str>,
    profile: ProfileKind,
    http_listener: Option<SocketAddr>,
) -> Result<String, CodedError> {
    let development_listener = http_listener
        .filter(|listener| profile == ProfileKind::Embedded && listener.ip().is_loopback());
    if let Some(value) = configured {
        let parsed = Url::parse(value).map_err(|_| invalid_public_url())?;
        let loopback = match parsed.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            Some(Host::Domain(name)) => name == "localhost",
            None => false,
        };
        if !(parsed.scheme() == "https"
            || (parsed.scheme() == "http" && loopback && development_listener.is_some()))
            || parsed.host().is_none()
            || parsed.port() == Some(0)
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !value.starts_with(&format!("{}://", parsed.scheme()))
            || value
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
            || value.split_once("://").is_some_and(|(_, authority)| {
                authority.trim_end_matches('/').contains(['/', '@']) || authority.ends_with("//")
            })
        {
            return Err(invalid_public_url());
        }
        return Ok(parsed.origin().ascii_serialization());
    }
    if let Some(listener) = development_listener {
        return Ok(format!("http://{listener}"));
    }
    Err(invalid_public_url())
}

fn invalid_public_url() -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        "Set a valid public URL via server.public_url, --public-url or GRDR_PUBLIC_URL.",
        "Use the HTTPS Console origin. Embedded loopback HTTP permits a local HTTP origin.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_url_is_required_outside_embedded_loopback() {
        let loopback = SocketAddr::from(([127, 0, 0, 1], 8415));
        assert_eq!(
            resolve_public_url(None, ProfileKind::Embedded, Some(loopback))
                .ok()
                .as_deref(),
            Some("http://127.0.0.1:8415"),
        );
        for (profile, listener) in [
            (
                ProfileKind::Embedded,
                SocketAddr::from(([0, 0, 0, 0], 8415)),
            ),
            (ProfileKind::Ha, loopback),
            (ProfileKind::Distributed, loopback),
        ] {
            let error = resolve_public_url(None, profile, Some(listener)).err();
            assert_eq!(
                error.as_ref().map(|err| err.code.as_str()),
                Some(CODE_INVALID_INPUT)
            );
            assert!(error.is_some_and(|err| err.message.contains("--public-url")
                && err.message.contains("GRDR_PUBLIC_URL")));
        }
        for invalid in [
            "http://example.internal",
            "https://user@example.internal",
            "https://example.internal/a/..",
            "https://example.internal/?query",
            "https://example.internal/#fragment",
            "https://example.internal:0",
        ] {
            assert!(
                resolve_public_url(Some(invalid), ProfileKind::Embedded, Some(loopback)).is_err()
            );
        }
        assert_eq!(
            resolve_public_url(
                Some("https://grdr.example.internal/"),
                ProfileKind::Ha,
                Some(loopback)
            )
            .ok()
            .as_deref(),
            Some("https://grdr.example.internal"),
        );
    }

    #[test]
    fn https_listener_never_advertises_an_http_origin() {
        for configured in [None, Some("http://127.0.0.1:8443")] {
            assert!(resolve_public_url(configured, ProfileKind::Embedded, None).is_err());
        }
    }
}
