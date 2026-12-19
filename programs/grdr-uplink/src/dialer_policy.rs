// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Destination IP/host isolation, private RFC 1918 origin validation, and proxy endpoint policy
//! helpers backing [`crate::dialer::Dialer`].

use std::net::IpAddr;

use reqwest::header::HeaderValue;

use crate::allowlist::{
    AllowEntry, PrivateAddressPolicy, is_disallowed_private_or_link_local, parse_https_target,
    parse_proxy_host,
};
use crate::dialer_ladder::{NetworkMode, ResolvedProxyEndpoint};
use crate::error::UplinkError;
use crate::private_origin::PrivateServerOrigins;
use crate::proxy_resolver::{
    ProxyAuthHeader, ProxyCredentialKind, ProxyResolver, ProxyScheme, ProxySelection,
    ResolvedProxy, default_proxy_resolver, validate_negotiate_header_value,
};
use crate::tls_pin::resolve_host_bounded;

pub(crate) fn ensure_proxy_credential_compatible(
    proxy: &ProxySelection,
) -> Result<(), UplinkError> {
    let cred = match proxy {
        ProxySelection::Direct => ProxyCredentialKind::None,
        ProxySelection::Explicit { credential, .. }
        | ProxySelection::Pac { credential, .. }
        | ProxySelection::System { credential } => *credential,
    };
    if cred == ProxyCredentialKind::UserInteractive {
        return Err(UplinkError::ProxyAuthUserOnly {
            detail: "proxy authentication requires interactive user credentials unavailable to system uplink".to_string(),
        });
    }
    Ok(())
}

pub(crate) fn enforce_host_allowed(
    network_mode: &NetworkMode,
    host: &str,
    reason: &str,
) -> Result<(), UplinkError> {
    match network_mode {
        NetworkMode::Standard => Ok(()),
        NetworkMode::Isolated { allow_list } => {
            if allow_list.iter().any(|rule| rule.matches_host(host)) {
                Ok(())
            } else {
                Err(err_unlisted(host, reason))
            }
        }
    }
}

pub(crate) fn resolve_active_proxy(
    network_mode: &NetworkMode,
    proxy: &ProxySelection,
    private_policy: PrivateAddressPolicy,
    allowed_private_server_origins: &PrivateServerOrigins,
    proxy_resolver: Option<&dyn ProxyResolver>,
    target_uri: &str,
) -> Result<Option<ResolvedProxyEndpoint>, UplinkError> {
    if matches!(network_mode, NetworkMode::Isolated { .. }) {
        match proxy {
            ProxySelection::Pac { .. } => {
                return Err(err_unlisted(
                    "pac-proxy",
                    "PAC proxy discovery is disallowed in isolated mode",
                ));
            }
            ProxySelection::System { .. } => {
                return Err(err_unlisted(
                    "system-proxy",
                    "ambient system proxy is disallowed in isolated mode",
                ));
            }
            ProxySelection::Direct | ProxySelection::Explicit { .. } => {}
        }
    }
    match proxy {
        ProxySelection::Direct => Ok(None),
        ProxySelection::Explicit {
            scheme,
            host,
            port,
            resolved_ips,
            ..
        } => {
            if *port == 0 {
                return Err(UplinkError::InvalidEndpoint {
                    detail: "explicit proxy port must be non-zero".to_string(),
                });
            }
            let parsed = parse_proxy_host(host)?;
            enforce_host_allowed(
                network_mode,
                &parsed.host,
                "explicit proxy host not in isolated allow_list",
            )?;
            let ip = validate_candidate_ips(
                network_mode,
                private_policy,
                allowed_private_server_origins,
                "explicit proxy",
                &parsed.host,
                parsed.host_ip,
                resolved_ips,
            )?;
            Ok(Some(ResolvedProxyEndpoint {
                scheme: *scheme,
                host: parsed,
                ip,
                port: *port,
                auth: ProxyAuthHeader::None,
            }))
        }
        ProxySelection::Pac {
            pac_url,
            credential,
        } => {
            let parsed_pac = parse_https_target(pac_url)?;
            let pac_ips = if let Some(ip) = parsed_pac.host_ip {
                vec![ip]
            } else {
                resolve_host_bounded(&parsed_pac.host, parsed_pac.port)?
            };
            let _ = validate_candidate_ips(
                network_mode,
                private_policy,
                allowed_private_server_origins,
                "PAC endpoint",
                &parsed_pac.host,
                parsed_pac.host_ip,
                &pac_ips,
            )?;
            let resolver = proxy_resolver.ok_or_else(|| UplinkError::InvalidEndpoint {
                detail: "PAC proxy selection requires a ProxyResolver".to_string(),
            })?;
            validate_resolved_proxy(
                network_mode,
                private_policy,
                allowed_private_server_origins,
                *credential,
                resolver.resolve_for_target(target_uri)?,
            )
        }
        ProxySelection::System { credential } => {
            let resolved = match proxy_resolver {
                Some(resolver) => resolver.resolve_for_target(target_uri)?,
                None => default_proxy_resolver().resolve_for_target(target_uri)?,
            };
            validate_resolved_proxy(
                network_mode,
                private_policy,
                allowed_private_server_origins,
                *credential,
                resolved,
            )
        }
    }
}

fn validate_resolved_proxy(
    network_mode: &NetworkMode,
    private_policy: PrivateAddressPolicy,
    allowed_private_server_origins: &PrivateServerOrigins,
    credential: ProxyCredentialKind,
    resolved: ResolvedProxy,
) -> Result<Option<ResolvedProxyEndpoint>, UplinkError> {
    match resolved {
        ResolvedProxy::Direct => Ok(None),
        ResolvedProxy::Endpoint {
            scheme,
            host,
            port,
            resolved_ips,
            auth,
        } => {
            if port == 0 {
                return Err(UplinkError::InvalidEndpoint {
                    detail: "system proxy port must be non-zero".to_string(),
                });
            }
            let parsed = parse_proxy_host(&host)?;
            let candidate_ips = if parsed.host_ip.is_none() && resolved_ips.is_empty() {
                resolve_host_bounded(&parsed.host, port)?
            } else {
                resolved_ips
            };
            let ip = validate_candidate_ips(
                network_mode,
                private_policy,
                allowed_private_server_origins,
                "system proxy",
                &parsed.host,
                parsed.host_ip,
                &candidate_ips,
            )?;
            let effective_auth = if credential == ProxyCredentialKind::None {
                ProxyAuthHeader::None
            } else {
                auth
            };
            Ok(Some(ResolvedProxyEndpoint {
                scheme,
                host: parsed,
                ip,
                port,
                auth: effective_auth,
            }))
        }
    }
}

pub(crate) fn validate_candidate_ips(
    network_mode: &NetworkMode,
    private_policy: PrivateAddressPolicy,
    allowed_private_server_origins: &PrivateServerOrigins,
    label: &str,
    host: &str,
    host_ip: Option<IpAddr>,
    resolved_ips: &[IpAddr],
) -> Result<IpAddr, UplinkError> {
    let mut candidates = Vec::new();
    if let Some(ip) = host_ip {
        candidates.push(ip);
    }
    candidates.extend_from_slice(resolved_ips);
    if candidates.is_empty() {
        return Err(err_unlisted(
            host,
            &format!("{label} DNS hostname requires resolved IPs prior to dial"),
        ));
    }

    for ip in &candidates {
        match network_mode {
            NetworkMode::Isolated { allow_list } => {
                let has_ip_rules = allow_list.iter().any(AllowEntry::is_ip_rule);
                let ip_ok = allow_list.iter().any(|rule| rule.matches_ip(*ip));
                let host_ok = allow_list.iter().any(|rule| rule.matches_host(host));
                if !ip_ok && is_disallowed_private_or_link_local(*ip) {
                    return Err(err_unlisted(
                        host,
                        &format!("resolved address {ip} for {label} is private/link-local"),
                    ));
                }
                if has_ip_rules && !ip_ok {
                    return Err(err_unlisted(
                        &ip.to_string(),
                        &format!(
                            "resolved IP for {label} outside configured isolated IP allow_list"
                        ),
                    ));
                }
                if !ip_ok && !host_ok {
                    return Err(err_unlisted(
                        &ip.to_string(),
                        &format!("resolved IP for {label} not permitted in isolated mode"),
                    ));
                }
            }
            NetworkMode::Standard => {
                if is_disallowed_private_or_link_local(*ip) {
                    if matches_loopback_test_policy(private_policy, *ip) {
                        continue;
                    }
                    if matches_configured_private_origin(
                        label,
                        host,
                        *ip,
                        allowed_private_server_origins,
                    ) {
                        continue;
                    }
                    return Err(err_unlisted(
                        &ip.to_string(),
                        &format!("private or special-use {label} blocked by SSRF guard"),
                    ));
                }
            }
        }
    }

    candidates
        .first()
        .copied()
        .ok_or_else(|| err_unlisted(host, &format!("{label} lacks validated IP")))
}

pub(crate) fn apply_proxy_auth(
    proxy: reqwest::Proxy,
    scheme: ProxyScheme,
    auth: &ProxyAuthHeader,
) -> Result<reqwest::Proxy, UplinkError> {
    match auth {
        ProxyAuthHeader::None => Ok(proxy),
        ProxyAuthHeader::Basic { username, password } => {
            if scheme != ProxyScheme::Https {
                return Err(UplinkError::ProxyAuthUserOnly {
                    detail: "Basic proxy credentials require https:// proxy".to_string(),
                });
            }
            Ok(proxy.basic_auth(username, password.as_str()))
        }
        ProxyAuthHeader::NegotiateToken(token) => {
            validate_negotiate_header_value(token.as_str())?;
            let mut val =
                HeaderValue::from_str(token.as_str()).map_err(|e| UplinkError::Transport {
                    detail: format!("invalid proxy Negotiate auth header: {e}"),
                })?;
            val.set_sensitive(true);
            Ok(proxy.custom_http_auth(val))
        }
    }
}

fn matches_loopback_test_policy(policy: PrivateAddressPolicy, ip: IpAddr) -> bool {
    let _ = ip;
    match policy {
        PrivateAddressPolicy::BlockPrivateAndLinkLocal => false,
        #[cfg(test)]
        PrivateAddressPolicy::AllowLoopbackForLocalRelay => ip.is_loopback(),
    }
}

fn matches_configured_private_origin(
    label: &str,
    host: &str,
    ip: IpAddr,
    origins: &PrivateServerOrigins,
) -> bool {
    if (label != "egress target" && label != "target")
        || origins.is_empty()
        || !origins.admits_address_class(ip)
    {
        return false;
    }
    let origins = origins.entries();
    let has_ip_rules = origins.iter().any(AllowEntry::is_ip_rule);
    let ip_ok = origins.iter().any(|rule| rule.matches_ip(ip));
    let host_is_literal_ip = host
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .ok()
        .is_some_and(|parsed| parsed == ip);
    if host_is_literal_ip {
        return ip_ok;
    }
    let has_host_rules = origins.iter().any(|rule| !rule.is_ip_rule());
    let host_ok = origins.iter().any(|rule| rule.matches_host(host));
    has_host_rules && host_ok && (!has_ip_rules || ip_ok)
}

pub(crate) fn err_unlisted(host: &str, reason: &str) -> UplinkError {
    UplinkError::EgressUnlisted {
        host: host.to_string(),
        reason: reason.to_string(),
    }
}
