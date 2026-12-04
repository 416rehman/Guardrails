// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::SocketAddr;

use grdr_model::CodedError;
use grdr_ports::ProfileKind;
use url::{Host, Url};

use super::{BootConfig, BootSettings, invalid};
use crate::validate_fields::is_canonical_loopback;

impl BootSettings {
    /// Returns whether `server.public_url` has been configured in file, env, or flags.
    pub fn has_public_url(&self) -> bool {
        self.file.server.public_url.is_some()
    }
}

impl BootConfig {
    pub(crate) fn validate_public_url(&self) -> Result<(), CodedError> {
        if self.public_url.is_none()
            && (self.profile != ProfileKind::Embedded
                || !self.api.listen.parse::<SocketAddr>().map_or_else(
                    |_| {
                        self.api
                            .listen
                            .rsplit_once(':')
                            .is_some_and(|(host, _)| host.eq_ignore_ascii_case("localhost"))
                    },
                    |addr| is_canonical_loopback(addr.ip()),
                ))
        {
            return Err(invalid_public_url());
        }
        Ok(())
    }

    /// Returns the Console URL explicitly configured in boot settings, if any.
    pub fn configured_public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }

    /// Returns the Console origin, using the bound address for embedded loopback.
    pub fn public_origin(&self, listener: SocketAddr) -> Result<String, CodedError> {
        self.public_origin_for_transport(listener, self.tls.server.is_enabled())
    }

    /// Returns the Console origin, enforcing HTTPS when the listener terminates TLS.
    pub fn public_origin_for_transport(
        &self,
        listener: SocketAddr,
        is_tls: bool,
    ) -> Result<String, CodedError> {
        if let Some(url) = &self.public_url {
            if is_tls && url.starts_with("http://") {
                return Err(invalid_public_url());
            }
            return Ok(url.clone());
        }
        if !is_tls && self.profile == ProfileKind::Embedded && is_canonical_loopback(listener.ip())
        {
            return Ok(format!("http://{listener}"));
        }
        Err(invalid_public_url())
    }

    /// Returns the configured Console URL when it uses HTTPS.
    pub fn public_url_https(&self) -> Option<&str> {
        self.public_url
            .as_deref()
            .filter(|url| url.starts_with("https://"))
    }

    /// Returns the configured `server.public_url` hostname, if any.
    pub fn public_url_host(&self) -> Option<String> {
        let origin = self.public_url.as_deref()?;
        let parsed = Url::parse(origin).ok()?;
        parsed.host_str().map(str::to_owned)
    }

    pub(crate) fn api_listen_host(&self) -> Option<String> {
        if let Ok(addr) = self.api.listen.parse::<SocketAddr>() {
            return Some(addr.ip().to_string());
        }
        let (host, _) = self.api.listen.rsplit_once(':')?;
        let trimmed = host.trim().trim_matches(['[', ']']);
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }
}

pub(crate) fn parse_public_url(value: &str, profile: ProfileKind) -> Result<String, CodedError> {
    let parsed = Url::parse(value).map_err(|_| invalid_public_url())?;
    let (_, authority) = value
        .split_once("://")
        .filter(|(scheme, _)| *scheme == parsed.scheme())
        .ok_or_else(invalid_public_url)?;
    let loopback = match parsed.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.to_canonical().is_loopback(),
        Some(Host::Domain(name)) => name == "localhost",
        None => false,
    };
    if !(parsed.scheme() == "https"
        || (parsed.scheme() == "http" && loopback && profile == ProfileKind::Embedded))
        || parsed.host().is_none()
        || parsed.port() == Some(0)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        || authority.trim_end_matches('/').contains(['/', '@'])
        || authority.ends_with("//")
    {
        return Err(invalid_public_url());
    }
    Ok(parsed.origin().ascii_serialization())
}

fn invalid_public_url() -> CodedError {
    invalid(
        "`server.public_url` must be the HTTPS Console origin. Embedded loopback permits HTTP."
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BootSettings, CODE_BOOT_CONFIG_INVALID};

    #[test]
    fn public_url_is_required_outside_embedded_loopback() {
        let loopback = SocketAddr::from(([127, 0, 0, 1], 8415));
        assert_eq!(
            BootSettings::load_unchecked(None, &|_| None)
                .unwrap()
                .resolve()
                .unwrap()
                .public_origin(loopback)
                .unwrap(),
            "http://127.0.0.1:8415",
        );
        let mapped_loopback: SocketAddr = "[::ffff:127.0.0.1]:8415".parse().unwrap();
        let mut mapped = BootSettings::load_unchecked(None, &|_| None).unwrap();
        mapped
            .set("server.api.listen", "[::ffff:127.0.0.1]:8415")
            .unwrap();
        assert_eq!(
            mapped
                .resolve()
                .unwrap()
                .public_origin(mapped_loopback)
                .unwrap(),
            "http://[::ffff:127.0.0.1]:8415",
        );
        for (profile, listener) in [
            (
                ProfileKind::Embedded,
                SocketAddr::from(([0, 0, 0, 0], 8415)),
            ),
            (ProfileKind::Ha, loopback),
            (ProfileKind::Distributed, loopback),
        ] {
            let mut settings = BootSettings::load_unchecked(None, &|_| None).unwrap();
            settings.set("server.profile", profile.as_str()).unwrap();
            settings
                .set("server.api.listen", &listener.to_string())
                .unwrap();
            let boot = settings.resolve().unwrap();
            assert_eq!(
                boot.validate_server_support().unwrap_err().code,
                CODE_BOOT_CONFIG_INVALID
            );
            assert_eq!(
                boot.public_origin(listener).unwrap_err().code,
                CODE_BOOT_CONFIG_INVALID
            );
        }
        for invalid in [
            "http://example.internal",
            "https://user@example.internal",
            "https://example.internal/a/..",
            "https://example.internal/?query",
            "https://example.internal/#fragment",
            "https://example.internal:0",
        ] {
            assert!(parse_public_url(invalid, ProfileKind::Embedded).is_err());
        }
        assert_eq!(
            parse_public_url("https://grdr.example.internal/", ProfileKind::Ha)
                .ok()
                .as_deref(),
            Some("https://grdr.example.internal"),
        );

        let mut settings = BootSettings::load_unchecked(None, &|_| None).unwrap();
        settings
            .set("server.api.listen", "console.example.internal:8787")
            .unwrap();
        assert_eq!(
            settings
                .resolve()
                .unwrap()
                .validate_server_support()
                .unwrap_err()
                .code,
            CODE_BOOT_CONFIG_INVALID,
        );
    }
}
