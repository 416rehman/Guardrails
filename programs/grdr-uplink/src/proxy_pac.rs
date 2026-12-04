// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! PAC directive list evaluation, safe `FindProxyForURL` predicate matching, and proxy URL
//! canonicalization (`D-16`, `D-22`).

use zeroize::Zeroizing;

use crate::allowlist::{is_non_canonical_ip_literal, parse_proxy_host};
use crate::error::UplinkError;
use crate::proxy_pac_script::evaluate_pac_script_subset;
use crate::proxy_resolver::{ProxyAuthHeader, ProxyScheme, ResolvedProxy};

const MAX_PAC_SCRIPT_BYTES: usize = 65_536;

/// Evaluate PAC directives (`DIRECT`, `PROXY host:port`, `HTTPS host:port`) or standard PAC predicates.
pub fn evaluate_pac_text(
    pac_text: &str,
    target_host: &str,
    auth: ProxyAuthHeader,
) -> Result<ResolvedProxy, UplinkError> {
    if pac_text.len() > MAX_PAC_SCRIPT_BYTES {
        return Err(UplinkError::InvalidEndpoint {
            detail: format!(
                "PAC script length {} exceeds {MAX_PAC_SCRIPT_BYTES} byte limit",
                pac_text.len()
            ),
        });
    }
    let trimmed = pac_text.trim();
    if trimmed.is_empty() {
        return Err(UplinkError::InvalidEndpoint {
            detail: "empty PAC directive response".to_string(),
        });
    }
    if trimmed.contains("FindProxyForURL") {
        return evaluate_pac_script_subset(trimmed, target_host, auth);
    }
    parse_pac_directive_list(trimmed, auth)
}

/// Parse semicolon-separated PAC directive results such as `"PROXY p1:8080; DIRECT"`.
pub fn parse_pac_directive_list(
    directives: &str,
    auth: ProxyAuthHeader,
) -> Result<ResolvedProxy, UplinkError> {
    for raw_entry in directives.split(';') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.eq_ignore_ascii_case("DIRECT") {
            return Ok(ResolvedProxy::Direct);
        }
        let (scheme, host_port) = if let Some(rest) = entry
            .strip_prefix("PROXY ")
            .or_else(|| entry.strip_prefix("proxy "))
        {
            (ProxyScheme::Http, rest.trim())
        } else if let Some(rest) = entry
            .strip_prefix("HTTPS ")
            .or_else(|| entry.strip_prefix("https "))
        {
            (ProxyScheme::Https, rest.trim())
        } else {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!("unsupported PAC proxy directive '{entry}'"),
            });
        };
        let (host, port) = parse_host_and_port(host_port, default_port_for(scheme))?;
        return Ok(ResolvedProxy::Endpoint {
            scheme,
            host,
            port,
            resolved_ips: Vec::new(),
            auth,
        });
    }
    Err(UplinkError::InvalidEndpoint {
        detail: "PAC directive list contained no usable proxy directive".to_string(),
    })
}

pub(crate) fn parse_proxy_endpoint_with_auth(
    raw_url: &str,
) -> Result<(ProxyScheme, String, u16, Option<ProxyAuthHeader>), UplinkError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(UplinkError::InvalidEndpoint {
            detail: format!("invalid proxy URL '{raw_url}'"),
        });
    }
    let (scheme, after_scheme) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (ProxyScheme::Https, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (ProxyScheme::Http, rest)
    } else {
        return Err(UplinkError::InvalidEndpoint {
            detail: format!("proxy URL must start with http:// or https://: '{raw_url}'"),
        });
    };
    let authority_raw = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let remainder = after_scheme.get(authority_raw.len()..).unwrap_or("");
    if !remainder.is_empty() && remainder != "/" {
        return Err(UplinkError::InvalidEndpoint {
            detail: format!("proxy URL must not contain path/query/fragment: '{raw_url}'"),
        });
    }
    let (auth_opt, host_port) = if let Some((userinfo, hp)) = authority_raw.rsplit_once('@') {
        if userinfo.is_empty() {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!("empty userinfo in proxy URL '{raw_url}'"),
            });
        }
        let Some((user, pass)) = userinfo.split_once(':') else {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!("proxy URL basic auth missing password separator: '{raw_url}'"),
            });
        };
        if scheme != ProxyScheme::Https {
            return Err(UplinkError::ProxyAuthUserOnly {
                detail: "plaintext Basic proxy credentials are refused over http:// proxy"
                    .to_string(),
            });
        }
        (
            Some(ProxyAuthHeader::Basic {
                username: user.to_string(),
                password: Zeroizing::new(pass.to_string()),
            }),
            hp,
        )
    } else {
        (None, authority_raw)
    };
    let (host, port) = parse_host_and_port(host_port, default_port_for(scheme))?;
    Ok((scheme, host, port, auth_opt))
}

pub(crate) fn parse_host_or_url(
    raw: &str,
    fallback_port: u16,
) -> Result<(ProxyScheme, String, u16), UplinkError> {
    if raw.contains("://") {
        let (scheme, host, port, _) = parse_proxy_endpoint_with_auth(raw)?;
        Ok((scheme, host, port))
    } else {
        let (host, port) = parse_host_and_port(raw, fallback_port)?;
        Ok((ProxyScheme::Http, host, port))
    }
}

pub(crate) fn parse_host_and_port(
    host_port: &str,
    default_port: u16,
) -> Result<(String, u16), UplinkError> {
    let trimmed = host_port.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err(UplinkError::InvalidEndpoint {
            detail: format!("malformed proxy host:port '{host_port}'"),
        });
    }
    let (host_raw, port) = if let Some(inner) = trimmed.strip_prefix('[') {
        let Some((v6, after)) = inner.split_once(']') else {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!("unclosed IPv6 literal '{host_port}'"),
            });
        };
        let port = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            parse_nonzero_proxy_port(port_str)?
        } else {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!("malformed bracketed proxy port '{host_port}'"),
            });
        };
        (format!("[{v6}]"), port)
    } else if let Some((h, port_str)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            return Err(UplinkError::InvalidEndpoint {
                detail: format!("unbracketed IPv6 proxy host '{host_port}'"),
            });
        }
        (h.to_string(), parse_nonzero_proxy_port(port_str)?)
    } else {
        (trimmed.to_string(), default_port)
    };
    let validated = parse_proxy_host(&host_raw)?;
    if is_non_canonical_ip_literal(&validated.host) {
        return Err(UplinkError::InvalidEndpoint {
            detail: format!("non-canonical proxy IP literal '{host_port}'"),
        });
    }
    Ok((validated.host, port))
}

const fn default_port_for(scheme: ProxyScheme) -> u16 {
    match scheme {
        ProxyScheme::Https => 443,
        ProxyScheme::Http => 8080,
    }
}

fn parse_nonzero_proxy_port(raw: &str) -> Result<u16, UplinkError> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| UplinkError::InvalidEndpoint {
            detail: format!("invalid proxy TCP port '{raw}'"),
        })?;
    if port == 0 {
        return Err(UplinkError::InvalidEndpoint {
            detail: "explicit proxy port must be non-zero".to_string(),
        });
    }
    Ok(port)
}
