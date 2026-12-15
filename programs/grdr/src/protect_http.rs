// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Dialer-validated, DNS-pinned blocking HTTPS client and bounded TUF mirror reader.

use std::io::Read as _;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use grdr_crypto::constant_time_eq;
use grdr_update::canonical_sha256;
use grdr_wire::dialer::{
    DialPurpose, EgressDialRequest, EgressRouteError, IsolatedAllowRule,
    NetworkMode as WireNetworkMode, ProxySelection, validate_egress_request,
};
use reqwest::Url;
use reqwest::blocking::Client;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::egress::{NetworkMode, check_destination_allowed};
use crate::enrol::{EnrolCliError, ProtectOptions};
use crate::protect_source::verify_err;
use crate::version::LocalInstallConfig;

const CODE_ENROL_PROTECT_NO_SOURCE: &str = "GRDR-ENROL-0006";
const CODE_ENROL_PROTECT_VERIFY: &str = "GRDR-ENROL-0007";

#[derive(Debug)]
pub(crate) struct PinnedRemoteOrigin {
    base_url: String,
    client: Client,
}

#[derive(Debug)]
struct PinnedDnsResolver {
    allowed_host: String,
    pinned_addrs: Vec<SocketAddr>,
}

impl Resolve for PinnedDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        if name.as_str() == self.allowed_host {
            let addrs: Addrs = Box::new(self.pinned_addrs.clone().into_iter());
            return Box::pin(std::future::ready(Ok(addrs)));
        }
        let err: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing unpinned DNS resolution for `{}` (only `{}` is permitted)",
                name.as_str(),
                self.allowed_host
            ),
        ));
        Box::pin(std::future::ready(Err(err)))
    }
}

impl PinnedRemoteOrigin {
    #[cfg(test)]
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    #[cfg(test)]
    pub(crate) fn for_test_tls_on_loopback(
        base_url: String,
        host: &str,
        addr: SocketAddr,
        ca_der: &[u8],
    ) -> Result<Self, EnrolCliError> {
        let cert = reqwest::Certificate::from_der(ca_der)
            .map_err(|e| verify_err(format!("parse test TLS certificate: {e}")))?;
        let pinned_resolver = Arc::new(PinnedDnsResolver {
            allowed_host: host.to_owned(),
            pinned_addrs: vec![addr],
        });
        let limits = crate::airgap_limits::airgap_limits()
            .map_err(|e| verify_err(format!("load airgap limits: {e}")))?;
        let client = Client::builder()
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(limits.mirror_http_timeout_s))
            .tls_certs_only([cert])
            .dns_resolver(pinned_resolver)
            .resolve_to_addrs(host, &[addr])
            .build()
            .map_err(|e| verify_err(format!("build test HTTP client: {e}")))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            client,
        })
    }

    pub(crate) fn fetch_optional_bounded(
        &self,
        rel_path: &str,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, EnrolCliError> {
        let clean = rel_path.trim_start_matches('/');
        let url = format!("{}/{clean}", self.base_url);
        let resp = self
            .client
            .get(&url)
            .send()
            .map_err(|e| EnrolCliError::ProtectUnreachable {
                code: CODE_ENROL_PROTECT_NO_SOURCE,
                detail: format!("fetch `{url}` failed: {e}"),
            })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status.is_redirection() {
            return Err(EnrolCliError::ProtectRefused {
                code: CODE_ENROL_PROTECT_VERIFY,
                detail: format!("HTTP redirect refused from `{url}` ({status})"),
            });
        }
        if !status.is_success() {
            return Err(verify_err(format!("fetch `{url}` returned HTTP {status}")));
        }
        if let Some(len) = resp.content_length()
            && len > max_bytes
        {
            return Err(verify_err(format!(
                "response from `{url}` declares {len} bytes exceeding {max_bytes}-byte limit"
            )));
        }
        let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        resp.take(max_bytes.saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| verify_err(format!("read response from `{url}`: {e}")))?;
        if out.len() > max_usize {
            return Err(verify_err(format!(
                "response from `{url}` exceeded maximum allowed {max_bytes} bytes"
            )));
        }
        Ok(Some(out))
    }

    pub(crate) fn read_target_verified(
        &self,
        candidates: &[String],
        expected_sha256: &str,
        expected_len: u64,
        max_bytes: u64,
    ) -> Result<Vec<u8>, EnrolCliError> {
        if expected_len > max_bytes {
            return Err(verify_err(format!(
                "target length {expected_len} exceeds {max_bytes}-byte limit"
            )));
        }
        for rel in candidates {
            if let Some(bytes) = self.fetch_optional_bounded(rel, expected_len)? {
                let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                let actual_sha = canonical_sha256(&bytes);
                if actual_len != expected_len
                    || !constant_time_eq(actual_sha.as_bytes(), expected_sha256.as_bytes())
                {
                    return Err(verify_err(format!(
                        "downloaded target `{rel}` digest or length mismatch"
                    )));
                }
                return Ok(bytes);
            }
        }
        Err(EnrolCliError::ProtectSourceUnavailable(format!(
            "remote TUF origin `{}` does not contain target `{}`",
            self.base_url,
            candidates.last().map_or("package", String::as_str)
        )))
    }
}

/// Validates a remote HTTPS update origin via `grdr_wire::dialer`, resolves DNS, and pins IPs.
pub(crate) fn validate_and_pin_remote_origin(
    origin: &str,
    opts: &ProtectOptions,
    cfg: &LocalInstallConfig,
) -> Result<PinnedRemoteOrigin, EnrolCliError> {
    validate_and_pin_remote_origin_with(origin, opts, cfg, resolve_system_dns)
}

pub(crate) fn validate_and_pin_remote_origin_with<F>(
    origin: &str,
    opts: &ProtectOptions,
    cfg: &LocalInstallConfig,
    resolve_dns: F,
) -> Result<PinnedRemoteOrigin, EnrolCliError>
where
    F: FnOnce(&str, u16) -> Result<Vec<SocketAddr>, EnrolCliError>,
{
    let parsed = Url::parse(origin.trim())
        .map_err(|e| verify_err(format!("invalid update source URL: {e}")))?;
    if parsed.scheme() != "https" || parsed.cannot_be_a_base() {
        return Err(EnrolCliError::ProtectRefused {
            code: CODE_ENROL_PROTECT_VERIFY,
            detail: format!("update source `{origin}` must use an `https://` origin"),
        });
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(EnrolCliError::ProtectRefused {
            code: CODE_ENROL_PROTECT_VERIFY,
            detail: format!(
                "update source `{origin}` must not carry userinfo, query parameters, or fragments"
            ),
        });
    }
    let Some(host_parsed) = parsed.host() else {
        return Err(verify_err(format!("update source `{origin}` has no host")));
    };
    let port = parsed.port_or_known_default().unwrap_or(443);
    let host = normalize_url_host(origin, &host_parsed)?;
    let mut normalized_url = parsed.clone();
    if matches!(host_parsed, url::Host::Domain(_)) {
        normalized_url
            .set_host(Some(&host))
            .map_err(|e| verify_err(format!("normalize update source host: {e}")))?;
    }
    if is_forbidden_hostname(&host) {
        return Err(EnrolCliError::ProtectRefused {
            code: CODE_ENROL_PROTECT_VERIFY,
            detail: format!("update host `{host}` is disallowed"),
        });
    }

    let wire_mode = build_effective_wire_network_mode(&host, port, opts, cfg)?;

    let addrs = match host_parsed {
        url::Host::Ipv4(v4) => vec![SocketAddr::new(IpAddr::V4(v4), port)],
        url::Host::Ipv6(v6) => vec![SocketAddr::new(IpAddr::V6(v6), port)],
        url::Host::Domain(_) => resolve_dns(&host, port)?,
    };
    if addrs.is_empty() {
        return Err(EnrolCliError::ProtectUnreachable {
            code: CODE_ENROL_PROTECT_NO_SOURCE,
            detail: format!("update host `{host}` resolved to no addresses"),
        });
    }
    let mut pinned_addrs = Vec::new();
    let mut resolved_ips = Vec::new();
    for addr in addrs {
        let pinned = SocketAddr::new(addr.ip(), port);
        if !pinned_addrs.contains(&pinned) {
            pinned_addrs.push(pinned);
        }
        if !resolved_ips.contains(&addr.ip()) {
            resolved_ips.push(addr.ip());
        }
    }

    let dial_req = EgressDialRequest {
        purpose: DialPurpose::ArtifactDownload,
        host: host.clone(),
        port,
        tls_required: true,
        proxy: ProxySelection::Direct,
    };
    validate_egress_request(&wire_mode, &dial_req, &resolved_ips).map_err(map_dialer_error)?;

    let limits = crate::airgap_limits::airgap_limits()
        .map_err(|e| verify_err(format!("load airgap limits: {e}")))?;
    let pinned_resolver = Arc::new(PinnedDnsResolver {
        allowed_host: host.clone(),
        pinned_addrs: pinned_addrs.clone(),
    });
    let client = Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(limits.mirror_http_timeout_s))
        .dns_resolver(pinned_resolver)
        .resolve_to_addrs(&host, &pinned_addrs)
        .build()
        .map_err(|e| verify_err(format!("build pinned HTTP client: {e}")))?;
    Ok(PinnedRemoteOrigin {
        base_url: normalized_url.as_str().trim_end_matches('/').to_owned(),
        client,
    })
}

fn build_effective_wire_network_mode(
    host: &str,
    port: u16,
    opts: &ProtectOptions,
    cfg: &LocalInstallConfig,
) -> Result<WireNetworkMode, EnrolCliError> {
    let mut any_isolated = false;
    if cfg.network_mode == Some(NetworkMode::Isolated) {
        any_isolated = true;
        check_destination_allowed(
            NetworkMode::Isolated,
            &cfg.network_allow,
            host,
            "updates.sources",
        )
        .map_err(|e| EnrolCliError::ProtectRefused {
            code: CODE_ENROL_PROTECT_VERIFY,
            detail: e.to_string(),
        })?;
    }
    if opts.network_mode == NetworkMode::Isolated {
        any_isolated = true;
        check_destination_allowed(NetworkMode::Isolated, &opts.allow, host, "updates.sources")
            .map_err(|e| EnrolCliError::ProtectRefused {
                code: CODE_ENROL_PROTECT_VERIFY,
                detail: e.to_string(),
            })?;
    }
    if any_isolated {
        Ok(WireNetworkMode::Isolated {
            allow_list: vec![IsolatedAllowRule {
                host: host.to_owned(),
                port,
                purposes: vec![DialPurpose::ArtifactDownload],
            }],
        })
    } else {
        Ok(WireNetworkMode::Standard)
    }
}

fn map_dialer_error(err: EgressRouteError) -> EnrolCliError {
    EnrolCliError::ProtectRefused {
        code: CODE_ENROL_PROTECT_VERIFY,
        detail: err.to_string(),
    }
}

fn normalize_url_host(origin: &str, host: &url::Host<&str>) -> Result<String, EnrolCliError> {
    let raw = match host {
        url::Host::Domain(d) => {
            let trimmed = d.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('.')
                || trimmed.ends_with('.')
                || trimmed.contains("..")
            {
                return Err(EnrolCliError::ProtectRefused {
                    code: CODE_ENROL_PROTECT_VERIFY,
                    detail: format!(
                        "update source `{origin}` host `{trimmed}` must not contain leading/trailing dots or empty DNS labels"
                    ),
                });
            }
            trimmed.to_ascii_lowercase()
        }
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    if raw.is_empty() {
        return Err(verify_err("update source host must not be empty"));
    }
    Ok(raw)
}

fn is_forbidden_hostname(host: &str) -> bool {
    matches!(
        host,
        "localhost" | "metadata.google.internal" | "169.254.169.254" | "100.100.100.200"
    ) || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
}

fn resolve_system_dns(host: &str, port: u16) -> Result<Vec<SocketAddr>, EnrolCliError> {
    (host, port)
        .to_socket_addrs()
        .map(|iter| iter.collect())
        .map_err(|e| EnrolCliError::ProtectUnreachable {
            code: CODE_ENROL_PROTECT_NO_SOURCE,
            detail: format!("DNS resolution failed for `{host}`: {e}"),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn dialer_rejects_dns_resolution_to_private_or_special_use_ips() {
        let blocked_ips: [IpAddr; 8] = [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2002, 0x0a00, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1)),
        ];
        for ip in blocked_ips {
            let err = validate_and_pin_remote_origin_with(
                "https://updates.example.com/tuf",
                &ProtectOptions::default(),
                &LocalInstallConfig::default(),
                |_, port| Ok(vec![SocketAddr::new(ip, port)]),
            )
            .expect_err("non-public resolved IP must be refused");
            assert!(
                matches!(err, EnrolCliError::ProtectRefused { .. }),
                "expected ProtectRefused for {ip}, got {err:?}"
            );
        }

        let mapped_and_special: [IpAddr; 4] = [
            "::ffff:127.0.0.1".parse().unwrap(),
            "64:ff9b::10.0.0.1".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
        ];
        for ip in mapped_and_special {
            let err = validate_and_pin_remote_origin_with(
                "https://updates.example.com/tuf",
                &ProtectOptions::default(),
                &LocalInstallConfig::default(),
                |_, port| Ok(vec![SocketAddr::new(ip, port)]),
            )
            .expect_err("special/mapped IP must be refused");
            assert!(matches!(err, EnrolCliError::ProtectRefused { .. }));
        }

        for bad_url in [
            "http://updates.example.com/tuf",
            "https://127.0.0.1/tuf",
            "https://user:pass@updates.example.com/tuf",
            "https://localhost/tuf",
            "https://updates.example.com./tuf",
            "https://.updates.example.com/tuf",
            "https://updates..example.com/tuf",
        ] {
            let err = validate_and_pin_remote_origin_with(
                bad_url,
                &ProtectOptions::default(),
                &LocalInstallConfig::default(),
                |_, port| {
                    Ok(vec![SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                        port,
                    )])
                },
            )
            .expect_err("unsafe URL must be refused");
            assert!(
                matches!(err, EnrolCliError::ProtectRefused { .. }),
                "expected ProtectRefused for {bad_url}, got {err:?}"
            );
        }
    }

    #[test]
    fn pinned_dns_resolver_rejects_trailing_dot_and_unpinned_hosts() {
        let pinned_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        let resolver = PinnedDnsResolver {
            allowed_host: "updates.example.com".to_owned(),
            pinned_addrs: vec![pinned_ip],
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("build current-thread runtime");
        let exact: Vec<SocketAddr> = rt
            .block_on(resolver.resolve("updates.example.com".parse().expect("valid host")))
            .expect("pinned host resolves")
            .collect();
        assert_eq!(exact, vec![pinned_ip]);

        for rejected in ["updates.example.com.", "other.example.com"] {
            let err = rt
                .block_on(resolver.resolve(rejected.parse().expect("valid host")))
                .err()
                .expect("unpinned host must be rejected fail-closed");
            assert!(
                err.to_string().contains("refusing unpinned DNS resolution"),
                "unexpected error for {rejected}: {err}"
            );
        }
        drop(rt);

        let dummy_ca = rcgen::generate_simple_self_signed(vec!["updates.example.com".to_owned()])
            .expect("generate test cert");
        let dotted = PinnedRemoteOrigin::for_test_tls_on_loopback(
            "https://updates.example.com.".to_owned(),
            "updates.example.com",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
            dummy_ca.cert.der(),
        )
        .expect("build test remote origin");
        let fetch_err = dotted
            .fetch_optional_bounded("tuf/timestamp.json", 4096)
            .expect_err("trailing-dot client lookup must fail closed via PinnedDnsResolver");
        assert!(matches!(
            fetch_err,
            EnrolCliError::ProtectUnreachable { .. }
        ));

        let origin = validate_and_pin_remote_origin_with(
            "https://Updates.Example.COM/tuf/",
            &ProtectOptions::default(),
            &LocalInstallConfig::default(),
            |_, port| Ok(vec![SocketAddr::new(pinned_ip.ip(), port)]),
        )
        .expect("mixed-case public host succeeds");
        assert_eq!(origin.base_url(), "https://updates.example.com/tuf");
    }

    #[test]
    fn install_toml_isolated_network_mode_blocks_unlisted_https_origin_even_with_standard_cli() {
        let cfg = LocalInstallConfig {
            network_mode: Some(NetworkMode::Isolated),
            network_allow: vec![".trusted.example".to_owned()],
            ..LocalInstallConfig::default()
        };
        let opts = ProtectOptions {
            network_mode: NetworkMode::Standard,
            ..ProtectOptions::default()
        };
        let blocked = validate_and_pin_remote_origin_with(
            "https://updates.untrusted.com/tuf",
            &opts,
            &cfg,
            |_, port| {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    port,
                )])
            },
        )
        .expect_err("install.toml network.mode=isolated must block unlisted host");
        assert!(matches!(blocked, EnrolCliError::ProtectRefused { .. }));

        let allowed = validate_and_pin_remote_origin_with(
            "https://updates.trusted.example/tuf",
            &opts,
            &cfg,
            |_, port| {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    port,
                )])
            },
        )
        .expect("allowlisted host resolving to public IP must succeed");
        assert_eq!(allowed.base_url(), "https://updates.trusted.example/tuf");
    }
}
