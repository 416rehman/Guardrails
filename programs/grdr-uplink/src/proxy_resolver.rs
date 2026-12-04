// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Proxy selection types, [`ProxyResolver`] port, and [`SystemProxyResolver`] (`D-16`, `D-22`).

use std::net::IpAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::allowlist::parse_https_target;
use crate::error::UplinkError;
use crate::proxy_os::{matches_no_proxy, resolve_os_native_proxy};
use crate::proxy_pac::{evaluate_pac_text, parse_proxy_endpoint_with_auth};

pub use crate::proxy_os::{
    parse_scutil_proxy_output, parse_windows_proxy_server, parse_winhttp_binary_settings,
};
pub use crate::proxy_pac::parse_pac_directive_list;

/// Explicit proxy transport scheme (`http://` CONNECT tunnel or `https://` TLS-to-proxy).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyScheme {
    #[default]
    Https,
    Http,
}

/// Proxy credential availability for non-interactive system daemons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyCredentialKind {
    None,
    ProtectedMachine,
    UserInteractive,
}

/// Configured proxy selection strategy (`D-16`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxySelection {
    Direct,
    Explicit {
        #[serde(default)]
        scheme: ProxyScheme,
        host: String,
        port: u16,
        #[serde(default)]
        resolved_ips: Vec<IpAddr>,
        credential: ProxyCredentialKind,
    },
    Pac {
        pac_url: String,
        credential: ProxyCredentialKind,
    },
    System {
        credential: ProxyCredentialKind,
    },
}

/// Non-interactive proxy authentication material attached to an HTTP `CONNECT` tunnel.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum ProxyAuthHeader {
    #[default]
    None,
    Basic {
        username: String,
        password: Zeroizing<String>,
    },
    NegotiateToken(Zeroizing<String>),
}

/// Normalized proxy routing outcome returned by a [`ProxyResolver`].
#[derive(Clone, Debug)]
pub enum ResolvedProxy {
    Direct,
    Endpoint {
        scheme: ProxyScheme,
        host: String,
        port: u16,
        resolved_ips: Vec<IpAddr>,
        auth: ProxyAuthHeader,
    },
}

/// Port for discovering and evaluating proxy configuration without unsafe OS bindings in uplink.
pub trait ProxyResolver: Send + Sync {
    fn resolve_for_target(&self, target_url: &str) -> Result<ResolvedProxy, UplinkError>;
}

/// Concrete [`ProxyResolver`] supporting process env / `NO_PROXY`, Windows `WinHttpSettings` and
/// Internet Settings, macOS `scutil --proxy`, and PAC rule / directive evaluation.
#[derive(Clone)]
pub struct SystemProxyResolver {
    env_entries: Vec<(String, String)>,
    override_pac_script: Option<String>,
    negotiate_header: Option<Zeroizing<String>>,
    source_kind: ResolverSourceKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResolverSourceKind {
    ProcessAndOs,
    InjectedEnvOnly,
}

impl ProxyScheme {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }
}

impl std::fmt::Debug for ProxyAuthHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("ProxyAuthHeader::None"),
            Self::Basic { username, .. } => f
                .debug_struct("ProxyAuthHeader::Basic")
                .field("username", username)
                .finish_non_exhaustive(),
            Self::NegotiateToken(_) => f.write_str("ProxyAuthHeader::NegotiateToken([redacted])"),
        }
    }
}

impl std::fmt::Debug for SystemProxyResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemProxyResolver")
            .field("env_count", &self.env_entries.len())
            .field("has_pac_override", &self.override_pac_script.is_some())
            .field("has_negotiate_header", &self.negotiate_header.is_some())
            .field("source_kind", &self.source_kind)
            .finish()
    }
}

impl ProxySelection {
    /// Construct an explicit `https://` proxy selection.
    #[must_use]
    pub fn explicit_https(
        host: impl Into<String>,
        port: u16,
        resolved_ips: Vec<IpAddr>,
        credential: ProxyCredentialKind,
    ) -> Self {
        Self::Explicit {
            scheme: ProxyScheme::Https,
            host: host.into(),
            port,
            resolved_ips,
            credential,
        }
    }

    /// Construct an explicit `http://` CONNECT proxy selection.
    #[must_use]
    pub fn explicit_http(
        host: impl Into<String>,
        port: u16,
        resolved_ips: Vec<IpAddr>,
        credential: ProxyCredentialKind,
    ) -> Self {
        Self::Explicit {
            scheme: ProxyScheme::Http,
            host: host.into(),
            port,
            resolved_ips,
            credential,
        }
    }

    /// Parse `http://host[:port]` or `https://host[:port]` into [`ProxySelection::Explicit`].
    pub fn from_proxy_url(
        raw_url: &str,
        resolved_ips: Vec<IpAddr>,
        credential: ProxyCredentialKind,
    ) -> Result<Self, UplinkError> {
        let (scheme, host, port, _) = parse_proxy_endpoint_with_auth(raw_url)?;
        Ok(Self::Explicit {
            scheme,
            host,
            port,
            resolved_ips,
            credential,
        })
    }
}

impl SystemProxyResolver {
    /// Capture current process environment proxy variables and allow OS fallback queries.
    #[must_use]
    pub fn from_process_env() -> Self {
        Self {
            env_entries: std::env::vars().collect(),
            override_pac_script: None,
            negotiate_header: None,
            source_kind: ResolverSourceKind::ProcessAndOs,
        }
    }

    /// Build a deterministic resolver backed solely by supplied environment key/value pairs.
    #[must_use]
    pub fn from_env_pairs(pairs: Vec<(String, String)>) -> Self {
        Self {
            env_entries: pairs,
            override_pac_script: None,
            negotiate_header: None,
            source_kind: ResolverSourceKind::InjectedEnvOnly,
        }
    }

    /// Attach PAC script text or semicolon-separated PAC directives (`PROXY host:port; DIRECT`).
    #[must_use]
    pub fn with_pac_script(mut self, pac_text: impl Into<String>) -> Self {
        self.override_pac_script = Some(pac_text.into());
        self
    }

    /// Attach a pre-acquired SSPI / Negotiate `Proxy-Authorization` header value.
    pub fn with_negotiate_token(
        mut self,
        token_header_value: impl Into<String>,
    ) -> Result<Self, UplinkError> {
        let value = token_header_value.into();
        validate_negotiate_header_value(&value)?;
        self.negotiate_header = Some(Zeroizing::new(value));
        Ok(self)
    }

    fn lookup_env(&self, key: &str) -> Option<&str> {
        self.env_entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.trim().is_empty())
    }

    fn lookup_no_proxy(&self) -> Option<&str> {
        self.lookup_env("NO_PROXY")
            .or_else(|| self.lookup_env("no_proxy"))
    }

    fn default_auth(&self) -> ProxyAuthHeader {
        match &self.negotiate_header {
            Some(tok) if !tok.trim().is_empty() => ProxyAuthHeader::NegotiateToken(tok.clone()),
            _ => ProxyAuthHeader::None,
        }
    }
}

/// Validate that a Negotiate proxy token strictly starts with `"Negotiate "` and contains only
/// RFC 4559 base64/token characters with no tabs, whitespace, CRLF, or scheme smuggling.
pub(crate) fn validate_negotiate_header_value(raw: &str) -> Result<(), UplinkError> {
    let Some(token_b64) = raw.strip_prefix("Negotiate ") else {
        return Err(UplinkError::ProxyAuthUserOnly {
            detail: "Negotiate proxy auth value must begin with 'Negotiate '".to_string(),
        });
    };
    if token_b64.is_empty()
        || !token_b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return Err(UplinkError::ProxyAuthUserOnly {
            detail: "Negotiate proxy auth token contains invalid or unsafe characters".to_string(),
        });
    }
    Ok(())
}

impl ProxyResolver for SystemProxyResolver {
    fn resolve_for_target(&self, target_url: &str) -> Result<ResolvedProxy, UplinkError> {
        let parsed = parse_https_target(target_url)?;
        if let Some(ref pac_text) = self.override_pac_script {
            return evaluate_pac_text(pac_text, &parsed.host, self.default_auth());
        }
        if let Some(no_proxy) = self.lookup_no_proxy()
            && matches_no_proxy(no_proxy, &parsed.host, parsed.port)
        {
            return Ok(ResolvedProxy::Direct);
        }
        let candidate_env = self
            .lookup_env("HTTPS_PROXY")
            .or_else(|| self.lookup_env("https_proxy"))
            .or_else(|| self.lookup_env("ALL_PROXY"))
            .or_else(|| self.lookup_env("all_proxy"))
            .or_else(|| self.lookup_env("HTTP_PROXY"))
            .or_else(|| self.lookup_env("http_proxy"));
        if let Some(raw_proxy) = candidate_env {
            let (scheme, host, port, auth_opt) = parse_proxy_endpoint_with_auth(raw_proxy)?;
            let auth = auth_opt.unwrap_or_else(|| self.default_auth());
            return Ok(ResolvedProxy::Endpoint {
                scheme,
                host,
                port,
                resolved_ips: Vec::new(),
                auth,
            });
        }
        if self.source_kind == ResolverSourceKind::ProcessAndOs {
            return resolve_os_native_proxy(&parsed.host, parsed.port, self.default_auth());
        }
        Ok(ResolvedProxy::Direct)
    }
}

/// Shared default OS-backed proxy resolver handle.
#[must_use]
pub fn default_proxy_resolver() -> Arc<dyn ProxyResolver> {
    Arc::new(SystemProxyResolver::from_process_env())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_reg_internet_settings_parser_handles_enable_bypass_and_proxy() {
        let sample = "\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\n    ProxyEnable    REG_DWORD    0x1\n    ProxyServer    REG_SZ    corp-proxy.internal:8080\n    ProxyOverride    REG_SZ    *.local;10.*\n";
        let resolved = crate::proxy_os::parse_windows_reg_internet_settings(
            sample,
            "fleet.example.com",
            443,
            ProxyAuthHeader::None,
        )
        .expect("reg parse");
        assert!(matches!(
            resolved,
            Some(ResolvedProxy::Endpoint {
                scheme: ProxyScheme::Http,
                port: 8080,
                ..
            })
        ));
    }
}
