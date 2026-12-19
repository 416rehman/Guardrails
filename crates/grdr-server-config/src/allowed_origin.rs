// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Browser origins an administrator lets call the Console API (`server.api.allowed_origins`).

use std::net::IpAddr;

use grdr_model::CodedError;
use url::{Host, Url};

pub const CODE_BOOT_ALLOWED_ORIGIN: &str = "GRDR-BOOT-0002";
/// The boot key the Console API origins are read from.
pub const API_ALLOWED_ORIGINS_KEY: &str = "server.api.allowed_origins";

/// An exact serialised origin: scheme, host and optional port, with lower-case scheme and host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedOrigin(String);

impl AllowedOrigin {
    /// Accepts only the form a browser puts in its `Origin` header.
    pub fn parse(key: &str, raw: &str) -> Result<Self, CodedError> {
        let reason = match Self::check(raw) {
            Ok(origin) => return Ok(origin),
            Err(reason) => reason,
        };
        Err(CodedError::new(
            CODE_BOOT_ALLOWED_ORIGIN,
            format!(
                "`{key}` entry \"{}\" is not an allowed origin: {reason}. Expected form: scheme://host[:port], for example https://docs.example.com",
                raw.escape_debug()
            ),
            "Write each entry as an exact origin with no path, trailing slash, wildcard or credentials. Use https unless the host is localhost or a loopback address.",
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn check(raw: &str) -> Result<Self, &'static str> {
        if raw.is_empty() {
            return Err("it is empty");
        }
        if raw == "*" || raw.contains('*') {
            return Err("wildcards are not allowed");
        }
        if raw.eq_ignore_ascii_case("null") {
            return Err("the opaque origin `null` is not allowed");
        }
        let url = Url::parse(raw).map_err(|_| "it is not a URL origin")?;
        let scheme = url.scheme();
        if !matches!(scheme, "http" | "https") {
            return Err("the scheme must be http or https");
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("it must not carry a username or password");
        }
        let canonical = url.origin().ascii_serialization();
        if !canonical.eq_ignore_ascii_case(raw) {
            return Err(
                "it must be exactly scheme://host[:port], without a path, query, fragment, trailing slash or default port",
            );
        }
        if scheme == "http" && !is_loopback(url.host()) {
            return Err("https is required unless the host is localhost or a loopback address");
        }
        Ok(Self(canonical))
    }
}

/// Parses every entry in order, merging duplicates, and stops at the first invalid one.
pub fn parse_allowed_origins(
    key: &str,
    entries: &[String],
) -> Result<Vec<AllowedOrigin>, CodedError> {
    let mut origins: Vec<AllowedOrigin> = Vec::with_capacity(entries.len());
    for entry in entries {
        let origin = AllowedOrigin::parse(key, entry)?;
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    Ok(origins)
}

fn is_loopback(host: Option<Host<&str>>) -> bool {
    match host {
        Some(Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip).to_canonical().is_loopback(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::BootSettings;

    fn resolve(
        text: &str,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Vec<AllowedOrigin>, CodedError> {
        let settings = BootSettings::load_from_str(text, Path::new("server.toml"), env)?;
        Ok(settings.resolve()?.api.allowed_origins)
    }

    fn entries(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|entry| (*entry).to_owned()).collect()
    }

    #[test]
    fn exact_origins_load_and_lower_case_scheme_and_host() {
        for (raw, expected) in [
            ("http://localhost:3000", "http://localhost:3000"),
            ("https://docs.a.example:8443", "https://docs.a.example:8443"),
            ("HTTPS://Docs.A.Example", "https://docs.a.example"),
            ("http://127.0.0.1:5173", "http://127.0.0.1:5173"),
            ("http://[::1]:5173", "http://[::1]:5173"),
        ] {
            let origin = AllowedOrigin::parse(API_ALLOWED_ORIGINS_KEY, raw)
                .unwrap_or_else(|err| panic!("{raw}: {err:?}"));
            assert_eq!(origin.as_str(), expected);
        }
    }

    #[test]
    fn every_other_form_fails_with_the_boot_code_and_names_the_entry() {
        for raw in [
            "*",
            "null",
            "",
            "https://a.example/",
            "https://a.example/path",
            "https://a.example?x=1",
            "https://a.example#frag",
            "http://a.example",
            "https://*.a.example",
            "https://user@a.example",
            "https://user:pass@a.example",
            "https://a.example:443",
            "ftp://a.example",
            "a.example",
            "https://a.example, https://b.example",
        ] {
            let err = AllowedOrigin::parse(API_ALLOWED_ORIGINS_KEY, raw).expect_err(raw);
            assert_eq!(err.code, CODE_BOOT_ALLOWED_ORIGIN, "{raw}");
            assert!(
                err.message.contains(&raw.escape_debug().to_string()),
                "{raw}"
            );
            assert!(err.message.contains("scheme://host[:port]"), "{raw}");
        }
    }

    #[test]
    fn a_list_merges_duplicates_after_normalising_and_fails_on_the_first_bad_entry() {
        let merged = parse_allowed_origins(
            API_ALLOWED_ORIGINS_KEY,
            &entries(&[
                "https://a.example",
                "HTTPS://A.EXAMPLE",
                "http://localhost:3000",
            ]),
        )
        .unwrap();
        let shown: Vec<&str> = merged.iter().map(AllowedOrigin::as_str).collect();
        assert_eq!(shown, ["https://a.example", "http://localhost:3000"]);

        let err = parse_allowed_origins(
            API_ALLOWED_ORIGINS_KEY,
            &entries(&["https://a.example", "*"]),
        )
        .unwrap_err();
        assert_eq!(err.code, CODE_BOOT_ALLOWED_ORIGIN);
    }

    #[test]
    fn the_boot_settings_default_to_no_origins_and_read_file_and_environment() {
        let none = |_: &str| None;
        assert!(resolve("", &none).unwrap().is_empty());

        let file = "[server.api]\nallowed_origins = [\"https://docs.a.example:8443\", \"http://localhost:3000\"]\n";
        let from_file = resolve(file, &none).unwrap();
        assert_eq!(from_file.len(), 2);

        let env = |name: &str| {
            (name == "GRDR_API_ALLOWED_ORIGINS")
                .then(|| "https://b.example, https://b.example".to_owned())
        };
        let from_env = resolve(file, &env).unwrap();
        let shown: Vec<&str> = from_env.iter().map(AllowedOrigin::as_str).collect();
        assert_eq!(shown, ["https://b.example"]);
    }

    #[test]
    fn a_bad_entry_in_the_file_or_environment_stops_the_boot_settings() {
        let none = |_: &str| None;
        for entry in [
            "*",
            "null",
            "https://a.example/",
            "https://a.example/path",
            "http://a.example",
            "https://*.a.example",
        ] {
            let file = format!("[server.api]\nallowed_origins = [\"{entry}\"]\n");
            let err = resolve(&file, &none).expect_err(entry);
            assert_eq!(err.code, CODE_BOOT_ALLOWED_ORIGIN, "{entry}");
            assert!(err.message.contains(entry), "{entry}");

            let env = |name: &str| (name == "GRDR_API_ALLOWED_ORIGINS").then(|| entry.to_owned());
            let err = resolve("", &env).expect_err(entry);
            assert_eq!(err.code, CODE_BOOT_ALLOWED_ORIGIN, "{entry}");
        }
    }
}
