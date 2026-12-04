// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};

use grdr_model::CodedError;

use crate::invalid;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedListener {
    Socket(SocketAddr),
    HostPort { host: String, port: u16 },
}

impl ParsedListener {
    fn parse(key: &str, raw: &str) -> Result<Self, CodedError> {
        let addr = clean_text(key, raw)?;
        if addr.chars().any(char::is_whitespace)
            || addr.contains("://")
            || addr.contains('@')
            || addr.contains('/')
            || addr.contains('\\')
            || addr.contains('?')
            || addr.contains('#')
        {
            return Err(invalid(format!(
                "`{key}` must be a host:port listen address"
            )));
        }
        if let Ok(sock) = addr.parse::<SocketAddr>() {
            return Ok(Self::Socket(sock));
        }
        let Some((host, port_str)) = addr.rsplit_once(':') else {
            return Err(invalid(format!(
                "`{key}` must include a TCP port (`host:port`)"
            )));
        };
        if !is_valid_hostname(host) {
            return Err(invalid(format!("`{key}` has an invalid listen host")));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| invalid(format!("`{key}` has an invalid TCP port")))?;
        Ok(Self::HostPort {
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    fn port(&self) -> u16 {
        match self {
            Self::Socket(sock) => sock.port(),
            Self::HostPort { port, .. } => *port,
        }
    }

    fn clashes_with(&self, other: &Self) -> bool {
        if self.port() == 0 || self.port() != other.port() {
            return false;
        }
        match (self, other) {
            (Self::Socket(a), Self::Socket(b)) => {
                if a == b {
                    return true;
                }
                match (a.ip().to_canonical(), b.ip().to_canonical()) {
                    (IpAddr::V4(a), IpAddr::V4(b)) => {
                        a == b || a.is_unspecified() || b.is_unspecified()
                    }
                    (IpAddr::V6(a), IpAddr::V6(b)) => a.is_unspecified() || b.is_unspecified(),
                    _ => false,
                }
            }
            (Self::HostPort { host: a, .. }, Self::HostPort { host: b, .. }) => a == b,
            (Self::HostPort { host, .. }, Self::Socket(sock))
            | (Self::Socket(sock), Self::HostPort { host, .. }) => {
                host == "localhost"
                    && (is_canonical_loopback(sock.ip()) || is_canonical_unspecified(sock.ip()))
            }
        }
    }
}

/// Rejects overlapping Console, Operator, or management listen addresses (D-70).
pub fn check_listeners_distinct(
    api: &str,
    operator: &str,
    management: Option<&str>,
) -> Result<(), CodedError> {
    let mut listeners = vec![
        (
            "server.api.listen",
            api,
            ParsedListener::parse("server.api.listen", api)?,
        ),
        (
            "server.operator.listen",
            operator,
            ParsedListener::parse("server.operator.listen", operator)?,
        ),
    ];
    if let Some(addr) = management {
        listeners.push((
            "server.management.listen",
            addr,
            ParsedListener::parse("server.management.listen", addr)?,
        ));
    }
    for (idx, (key, addr, parsed)) in listeners.iter().enumerate() {
        let clash = listeners
            .iter()
            .skip(idx.saturating_add(1))
            .find(|(_, _, other)| parsed.clashes_with(other));
        if let Some((other_key, other_addr, _)) = clash {
            return Err(invalid(format!(
                "`{key}` ({addr}) and `{other_key}` ({other_addr}) overlap; each plane needs its own listener (D-70)"
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_kms_endpoint(raw: &str) -> Result<String, CodedError> {
    if raw.chars().any(char::is_whitespace)
        || raw.contains('@')
        || raw.contains('?')
        || raw.contains('#')
    {
        return Err(invalid(
            "`keys.endpoint` must not contain whitespace, userinfo, query parameters, or fragments"
                .into(),
        ));
    }
    let (is_https, after_scheme) = if let Some(rest) = raw.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(invalid(
            "`keys.endpoint` must use `https://` (or loopback `http://` for local development)"
                .into(),
        ));
    };
    let authority = after_scheme
        .split_once('/')
        .map_or(after_scheme, |(auth, _)| auth);
    if authority.is_empty() {
        return Err(invalid("`keys.endpoint` is missing a hostname".into()));
    }
    let host = extract_authority_host(authority)?;
    if !is_https && !is_loopback_host(host) {
        return Err(invalid(
            "non-loopback `keys.endpoint` must use `https://`".into(),
        ));
    }
    Ok(raw.to_owned())
}

fn extract_authority_host(authority: &str) -> Result<&str, CodedError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_str, rest)) = after_open.split_once(']') else {
            return Err(invalid(
                "`keys.endpoint` has an unclosed IPv6 literal".into(),
            ));
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| invalid("`keys.endpoint` has an invalid IPv6 literal".into()))?;
        if !matches!(ip, IpAddr::V6(_)) {
            return Err(invalid(
                "`keys.endpoint` bracketed host must be IPv6".into(),
            ));
        }
        if !rest.is_empty() {
            let Some(port_str) = rest.strip_prefix(':') else {
                return Err(invalid(
                    "`keys.endpoint` has unexpected trailing characters after IPv6 host".into(),
                ));
            };
            if port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none() {
                return Err(invalid("`keys.endpoint` has an invalid TCP port".into()));
            }
        }
        return Ok(ip_str);
    }
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.parse::<u16>().ok().filter(|&p| p > 0).is_none() {
                return Err(invalid("`keys.endpoint` has an invalid TCP port".into()));
            }
            h
        }
        None => authority,
    };
    if host.parse::<IpAddr>().is_ok() || is_valid_hostname(host) {
        Ok(host)
    } else {
        Err(invalid("`keys.endpoint` has an invalid hostname".into()))
    }
}

pub(crate) fn is_canonical_loopback(ip: IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

pub(crate) fn is_canonical_unspecified(ip: IpAddr) -> bool {
    ip.to_canonical().is_unspecified()
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(is_canonical_loopback)
}

fn is_valid_hostname(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub(crate) fn clean_text(key: &str, raw: &str) -> Result<String, CodedError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid(format!("boot configuration key `{key}` is empty")));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(invalid(format!(
            "boot configuration key `{key}` contains control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn clean_optional_text(
    key: &str,
    value: Option<String>,
) -> Result<Option<String>, CodedError> {
    value.map(|raw| clean_text(key, &raw)).transpose()
}

pub(crate) fn clean_optional_path(
    key: &str,
    value: Option<PathBuf>,
    file_base_dir: Option<&Path>,
) -> Result<Option<PathBuf>, CodedError> {
    value
        .map(|raw| {
            let text = raw.to_string_lossy();
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err(invalid(format!(
                    "boot configuration key `{key}` has an empty path"
                )));
            }
            if trimmed.chars().any(char::is_control) {
                return Err(invalid(format!(
                    "boot configuration key `{key}` contains control characters"
                )));
            }
            let path = match raw.to_str() {
                Some(s) => PathBuf::from(s.trim()),
                None => raw,
            };
            if path
                .components()
                .any(|comp| matches!(comp, Component::ParentDir))
            {
                return Err(invalid(format!(
                    "boot configuration key `{key}` must not contain `..` traversal"
                )));
            }
            if let Some(base) = file_base_dir
                && !path.has_root()
                && !path.is_absolute()
                && !matches!(
                    path.components().next(),
                    Some(Component::RootDir | Component::Prefix(_))
                )
            {
                let mut resolved = base.to_path_buf();
                for comp in path.components() {
                    if !matches!(comp, Component::CurDir) {
                        resolved.push(comp.as_os_str());
                    }
                }
                return Ok(resolved);
            }
            Ok(path)
        })
        .transpose()
}

pub(crate) fn missing(key: &str) -> CodedError {
    invalid(format!("boot configuration key `{key}` has no value"))
}
