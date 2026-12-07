// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Egress `Dialer` enforcing `network.mode = "isolated"` (`P16`), explicit `http://`/`https://`
//! proxy chaining (`D-16`), DNS-rebind IP pinning, private RFC 1918 self-hosted server origins,
//! TLS 1.3 + `X25519MLKEM768` + mTLS + offline CRLs, and 24-hour sticky ladder caching (`D-22`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::Client;
use reqwest::header::{ACCEPT_ENCODING, HeaderMap, HeaderValue};

use crate::allowlist::{
    AllowEntry, ParsedHttpsTarget, PrivateAddressPolicy, ValidatedProxyHost, parse_https_target,
    parse_proxy_host,
};
use crate::dialer_ladder::{insert_ladder_probe, push_channel_for_rung};
use crate::dialer_policy::{
    apply_proxy_auth, enforce_host_allowed, ensure_proxy_credential_compatible,
    resolve_active_proxy, validate_candidate_ips,
};
use crate::error::{UplinkError, UplinkHealthCondition};
use crate::private_origin::PrivateServerOrigins;
use crate::tls_pin::{
    ClientIdentity, TlsPinPolicy, TlsTransportOptions, TlsVersionPolicy,
    apply_tls_options_to_builder, same_host,
};
use crate::zstd_codec::{RequestCompression, decode_http_response_body, maybe_encode_request_body};

pub use crate::dialer_ladder::{
    DEFAULT_LADDER_TTL_MS, DialPurpose, DialTarget, LadderCacheEntry, NetworkCondition,
    NetworkFingerprint, NetworkMode, PinVerification, ResolvedProxyEndpoint, TransportRung,
    ValidatedDialPlan,
};
pub use crate::proxy_resolver::{
    ProxyAuthHeader, ProxyCredentialKind, ProxyResolver, ProxyScheme, ProxySelection,
    ResolvedProxy, SystemProxyResolver,
};

const HTTP_CLIENT_CONNECT_TIMEOUT_MS: u64 = 10_000;
const HTTP_CLIENT_REQUEST_TIMEOUT_MS: u64 = 65_000;
const DEFAULT_MAX_ZSTD_RESPONSE_BYTES: usize = 1_048_576;

/// Enforces `Dialer` allow-list, isolated mode, proxy policy, TLS/SPKI pinning, and sticky ladder state.
#[derive(Clone)]
pub struct Dialer {
    network_mode: NetworkMode,
    proxy: ProxySelection,
    private_policy: PrivateAddressPolicy,
    allowed_private_server_origins: PrivateServerOrigins,
    tls_pins: TlsPinPolicy,
    tls_options: TlsTransportOptions,
    proxy_resolver: Option<Arc<dyn ProxyResolver>>,
    request_compression: RequestCompression,
    ladder_ttl_ms: u64,
    ladder_cache: BTreeMap<NetworkFingerprint, LadderCacheEntry>,
}

impl std::fmt::Debug for Dialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dialer")
            .field("network_mode", &self.network_mode)
            .field("proxy", &self.proxy)
            .field("private_policy", &self.private_policy)
            .field(
                "allowed_private_server_origins",
                &self.allowed_private_server_origins.entries().len(),
            )
            .field("tls_pins", &self.tls_pins)
            .field("tls_options", &self.tls_options)
            .field("has_proxy_resolver", &self.proxy_resolver.is_some())
            .field("request_compression", &self.request_compression)
            .finish()
    }
}

impl Dialer {
    /// Build a new `Dialer` enforcing `network_mode`, private/SSRF blocks, and proxy policy.
    #[must_use]
    pub fn new(network_mode: NetworkMode, proxy: ProxySelection) -> Self {
        Self {
            network_mode,
            proxy,
            private_policy: PrivateAddressPolicy::BlockPrivateAndLinkLocal,
            allowed_private_server_origins: PrivateServerOrigins::default(),
            tls_pins: TlsPinPolicy::default(),
            tls_options: TlsTransportOptions::default(),
            proxy_resolver: None,
            request_compression: RequestCompression::Disabled,
            ladder_ttl_ms: DEFAULT_LADDER_TTL_MS,
            ladder_cache: BTreeMap::new(),
        }
    }

    /// Attach X.509 certificate and SPKI SHA-256 pinning policy to outbound TLS dials.
    #[must_use]
    pub fn with_tls_pins(mut self, tls_pins: TlsPinPolicy) -> Self {
        self.tls_pins = tls_pins;
        self
    }

    /// Configure full TLS 1.3 transport options (version floor, offline CRLs, mTLS identity, FIPS).
    #[must_use]
    pub fn with_tls_options(mut self, options: TlsTransportOptions) -> Self {
        self.tls_options = options;
        self
    }

    /// Set the TLS protocol floor (`Tls13Only` default or `AllowTls12FallbackWhenUnpinned`).
    #[must_use]
    pub fn with_tls_version_policy(mut self, version_policy: TlsVersionPolicy) -> Self {
        self.tls_options.version_policy = version_policy;
        self
    }

    /// Attach offline DER or PEM CRLs checked locally during certificate verification.
    #[must_use]
    pub fn with_offline_crls(mut self, crls_der: Vec<Vec<u8>>) -> Self {
        self.tls_options.offline_crls_der = crls_der;
        self
    }

    /// Attach an optional client mTLS identity for outbound fleet connections.
    #[must_use]
    pub fn with_client_identity(mut self, identity: ClientIdentity) -> Self {
        self.tls_options.client_identity = Some(identity);
        self
    }

    /// Permit explicitly configured RFC 1918 self-hosted server origins in `NetworkMode::Standard`
    /// while continuing to block loopback, link-local, metadata, and unlisted private ranges.
    pub fn with_allowed_private_server_origins(
        mut self,
        origins: Vec<AllowEntry>,
    ) -> Result<Self, UplinkError> {
        self.allowed_private_server_origins = PrivateServerOrigins::configured(origins)?;
        Ok(self)
    }

    /// Permit exactly the origin of a server pinned by CA certificate or by key,
    /// loopback included, so a pinned self-hosted server on the same machine stays reachable.
    #[must_use]
    pub fn with_pinned_server_origin(mut self, target: &ParsedHttpsTarget) -> Self {
        self.allowed_private_server_origins = PrivateServerOrigins::pinned(target);
        self
    }

    /// Attach an explicit [`ProxyResolver`] port overriding OS proxy discovery.
    #[must_use]
    pub fn with_proxy_resolver(mut self, resolver: Arc<dyn ProxyResolver>) -> Self {
        self.proxy_resolver = Some(resolver);
        self
    }

    /// Configure outbound `Content-Encoding: zstd` body compression mode.
    #[must_use]
    pub fn with_request_compression(mut self, compression: RequestCompression) -> Self {
        self.request_compression = compression;
        self
    }

    /// Encode an HTTP request body according to this dialer's compression configuration.
    pub fn prepare_request_body(
        &self,
        raw: Vec<u8>,
    ) -> Result<(Option<&'static str>, Vec<u8>), UplinkError> {
        maybe_encode_request_body(self.request_compression, raw)
    }

    /// Decode an HTTP response body (including `Content-Encoding: zstd`) under frame limits.
    pub fn decode_response_body(
        &self,
        content_encoding: Option<&str>,
        body: &[u8],
    ) -> Result<Vec<u8>, UplinkError> {
        decode_http_response_body(content_encoding, body, DEFAULT_MAX_ZSTD_RESPONSE_BYTES)
    }

    /// Test-only override allowing local loopback relay harnesses.
    #[cfg(test)]
    #[must_use]
    pub fn with_loopback_relay_for_tests(mut self) -> Self {
        self.private_policy = PrivateAddressPolicy::AllowLoopbackForLocalRelay;
        self
    }

    /// Override sticky ladder cache TTL.
    #[must_use]
    pub fn with_ladder_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.ladder_ttl_ms = ttl_ms;
        self
    }

    /// Record an observed egress ladder probe in the 24h sticky cache.
    pub fn record_ladder_probe(
        &mut self,
        fingerprint: NetworkFingerprint,
        rung: TransportRung,
        condition: NetworkCondition,
        pin: PinVerification,
        kex: impl Into<String>,
        now_mono_ms: u64,
    ) -> UplinkHealthCondition {
        let entry = LadderCacheEntry {
            rung,
            condition,
            pin,
            kex: kex.into(),
            push_channel: push_channel_for_rung(rung),
            expires_at_mono_ms: now_mono_ms.saturating_add(self.ladder_ttl_ms),
        };
        insert_ladder_probe(&mut self.ladder_cache, fingerprint, entry)
    }

    /// Look up cached sticky ladder state if it has not expired.
    #[must_use]
    pub fn cached_ladder(
        &self,
        fingerprint: &NetworkFingerprint,
        now_mono_ms: u64,
    ) -> Option<&LadderCacheEntry> {
        self.ladder_cache
            .get(fingerprint)
            .filter(|entry| now_mono_ms <= entry.expires_at_mono_ms)
    }

    /// Validate proxy credential availability, target URI, `network.mode`, and resolved IPs.
    pub fn authorize_dial(
        &self,
        target: &DialTarget,
        fingerprint: Option<&NetworkFingerprint>,
        now_mono_ms: u64,
    ) -> Result<ValidatedDialPlan, UplinkError> {
        ensure_proxy_credential_compatible(&self.proxy)?;
        let parsed = parse_https_target(&target.uri)?;
        let active_proxy = resolve_active_proxy(
            &self.network_mode,
            &self.proxy,
            self.private_policy,
            &self.allowed_private_server_origins,
            self.proxy_resolver.as_deref(),
            &target.uri,
        )?;
        let selected_proxy_ip = active_proxy.as_ref().map(|p| p.ip);

        enforce_host_allowed(
            &self.network_mode,
            &parsed.host,
            "target destination not in isolated allow_list",
        )?;
        let selected_ip = if active_proxy.is_some()
            && self.tls_pins.pins_server()
            && parsed.host_ip.is_none()
            && target.resolved_ips.is_empty()
        {
            None
        } else {
            Some(validate_candidate_ips(
                &self.network_mode,
                self.private_policy,
                &self.allowed_private_server_origins,
                "egress target",
                &parsed.host,
                parsed.host_ip,
                &target.resolved_ips,
            )?)
        };

        let cached = fingerprint.and_then(|fp| self.cached_ladder(fp, now_mono_ms));
        let rung = match (cached, &self.proxy, selected_proxy_ip) {
            (Some(entry), _, _) => entry.rung,
            (None, ProxySelection::Explicit { .. }, _) | (None, _, Some(_)) => {
                TransportRung::ExplicitProxyHttp11
            }
            (None, _, None) => TransportRung::Http2Direct,
        };

        let health = if cached.is_some_and(|e| {
            e.rung > TransportRung::Http2Direct
                || matches!(e.condition, NetworkCondition::TlsInspected { .. })
                || matches!(e.pin, PinVerification::SystemRootFallback)
        }) {
            UplinkHealthCondition::UplinkDowngraded
        } else {
            UplinkHealthCondition::Healthy
        };

        Ok(ValidatedDialPlan {
            host: parsed.host,
            port: parsed.port,
            selected_ip,
            selected_proxy_ip,
            proxy: self.proxy.clone(),
            rung,
            health,
            resolved_proxy: active_proxy,
        })
    }

    /// Reports whether `target_url` routes through an active proxy with server TLS pins and no
    /// literal IP host, so the proxy resolves the target host instead of requiring local DNS.
    pub fn proxy_resolves_pinned_target(&self, target_url: &str) -> Result<bool, UplinkError> {
        let parsed = parse_https_target(target_url)?;
        if !self.tls_pins.pins_server() || parsed.host_ip.is_some() {
            return Ok(false);
        }
        let active_proxy = resolve_active_proxy(
            &self.network_mode,
            &self.proxy,
            self.private_policy,
            &self.allowed_private_server_origins,
            self.proxy_resolver.as_deref(),
            target_url,
        )?;
        Ok(active_proxy.is_some())
    }

    /// Check destination host against `NetworkMode::Isolated` BEFORE any DNS query (P16).
    pub fn check_host_allowed(&self, host: &str, reason: &str) -> Result<(), UplinkError> {
        enforce_host_allowed(&self.network_mode, host, reason)
    }

    /// Build an HTTPS `reqwest::Client` pinning resolved target and proxy IPs cleanly.
    pub fn build_http_client_for_plan(
        &self,
        plan: Option<&ValidatedDialPlan>,
    ) -> Result<Client, UplinkError> {
        ensure_proxy_credential_compatible(&self.proxy)?;
        let explicit_tls_proxy = self.canonical_explicit_tls_proxy()?;
        self.check_pins_cover_target(plan, explicit_tls_proxy.as_ref())?;
        let active_proxy = match plan {
            Some(p) => p.resolved_proxy.clone(),
            None => match &self.proxy {
                ProxySelection::Direct => None,
                ProxySelection::Explicit { .. } => resolve_active_proxy(
                    &self.network_mode,
                    &self.proxy,
                    self.private_policy,
                    &self.allowed_private_server_origins,
                    self.proxy_resolver.as_deref(),
                    "https://self-test.invalid:443/",
                )?,
                ProxySelection::Pac { .. } | ProxySelection::System { .. } => {
                    return Err(UplinkError::InvalidEndpoint {
                        detail: "PAC and System proxy modes require an authorized DialTarget plan"
                            .to_string(),
                    });
                }
            },
        };

        let mut default_headers = HeaderMap::new();
        let _ = default_headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("zstd, identity"));

        let mut builder = Client::builder()
            .https_only(true)
            .default_headers(default_headers)
            .connect_timeout(Duration::from_millis(HTTP_CLIENT_CONNECT_TIMEOUT_MS))
            .timeout(Duration::from_millis(HTTP_CLIENT_REQUEST_TIMEOUT_MS))
            .redirect(reqwest::redirect::Policy::none());

        if let Some(p) = plan {
            if p.port == 0 || p.host.trim().is_empty() {
                return Err(UplinkError::InvalidEndpoint {
                    detail: "dial plan requires non-empty host and non-zero port".to_string(),
                });
            }
            if let Some(selected_ip) = p.selected_ip {
                let _ = validate_candidate_ips(
                    &self.network_mode,
                    self.private_policy,
                    &self.allowed_private_server_origins,
                    "target",
                    &p.host,
                    Some(selected_ip),
                    &[],
                )?;
                builder = builder.resolve(&p.host, SocketAddr::new(selected_ip, p.port));
            } else if active_proxy.is_none() || !self.tls_pins.pins_server() {
                return Err(UplinkError::InvalidEndpoint {
                    detail: "dial plan omitted target IP without an active proxy and server pins"
                        .to_string(),
                });
            }
        }

        let mut proxy_tls_bypass_host: Option<String> = None;
        if let Some(proxy_ep) = active_proxy {
            let proxy_ip = plan
                .and_then(|p| p.selected_proxy_ip)
                .unwrap_or(proxy_ep.ip);
            if proxy_ep.host.host_ip.is_none() {
                builder = builder.resolve(
                    &proxy_ep.host.host,
                    SocketAddr::new(proxy_ip, proxy_ep.port),
                );
            }
            if proxy_ep.scheme == ProxyScheme::Https {
                self.check_pins_cover_target(plan, Some(&proxy_ep.host))?;
                proxy_tls_bypass_host = Some(proxy_ep.host.host.clone());
            }
            let formatted_host = if proxy_ep.host.host.contains(':') {
                format!("[{}]", proxy_ep.host.host)
            } else {
                proxy_ep.host.host.clone()
            };
            let proxy_url = format!(
                "{}://{formatted_host}:{}",
                proxy_ep.scheme.as_str(),
                proxy_ep.port
            );
            let mut reqwest_proxy =
                reqwest::Proxy::all(proxy_url).map_err(|e| UplinkError::Transport {
                    detail: format!("invalid proxy configuration: {e}"),
                })?;
            reqwest_proxy = apply_proxy_auth(reqwest_proxy, proxy_ep.scheme, &proxy_ep.auth)?;
            builder = builder.proxy(reqwest_proxy);
        } else {
            builder = builder.no_proxy();
        }

        let builder = apply_tls_options_to_builder(
            builder,
            &self.tls_pins,
            &self.tls_options,
            proxy_tls_bypass_host.as_deref(),
        )?;
        builder.build().map_err(|e| UplinkError::Transport {
            detail: format!("failed to build HTTPS client: {e}"),
        })
    }

    fn canonical_explicit_tls_proxy(&self) -> Result<Option<ValidatedProxyHost>, UplinkError> {
        match &self.proxy {
            ProxySelection::Explicit {
                scheme: ProxyScheme::Https,
                host,
                ..
            } => parse_proxy_host(host).map(Some),
            ProxySelection::Explicit {
                scheme: ProxyScheme::Http,
                host,
                ..
            } => {
                let _ = parse_proxy_host(host)?;
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    fn check_pins_cover_target(
        &self,
        plan: Option<&ValidatedDialPlan>,
        proxy: Option<&ValidatedProxyHost>,
    ) -> Result<(), UplinkError> {
        let Some(proxy) = proxy else {
            return Ok(());
        };
        if self.tls_pins.pinned_spki_sha256.is_empty() {
            return Ok(());
        }
        match plan {
            Some(p) if !same_host(&p.host, &proxy.host) => Ok(()),
            _ => Err(UplinkError::InvalidEndpoint {
                detail: "SPKI pins with an explicit proxy need a dial target that is a different host than the proxy".to_string(),
            }),
        }
    }
}
