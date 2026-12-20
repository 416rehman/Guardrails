// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use grdr_schema::limits::{EgressDeliveryLimits, LimitsConfig, load_embedded_limits};
use ipnet::IpNet;
use rustls::ClientConfig;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};

use crate::EgressError;
use crate::address::{
    is_internal_ip, is_metadata_ip, matches_dns_suffix, overlaps_ipv4_carrying_v6,
};
use crate::tls::{parse_pem_ca_roots, tls_client_config_with_roots};

static EMBEDDED_LIMITS: LazyLock<Result<LimitsConfig, String>> =
    LazyLock::new(|| load_embedded_limits().map_err(|e| e.to_string()));

/// What an organisation administrator may change about its outgoing deliveries. Unset
/// timeouts take the `[egress.delivery]` defaults of `contracts/limits.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgEgressSettings {
    /// Internal ranges (CIDR) that on-site destinations live in, for example an air-gapped
    /// SIEM. Every other internal address stays refused.
    #[serde(default)]
    pub allowed_internal_ranges: Vec<String>,
    #[serde(default)]
    pub request_timeout_ms: Option<u64>,
    #[serde(default)]
    pub smtp_timeout_ms: Option<u64>,
}

/// The rules one delivery follows: where it may go and how long it may take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    allowed_internal_ranges: Vec<IpNet>,
    host_constraints: Vec<String>,
    host_constraints_blocked: bool,
    request_timeout: Duration,
    smtp_timeout: Duration,
    max_response_bytes: usize,
    custom_tls_roots: Vec<CertificateDer<'static>>,
}

impl EgressPolicy {
    /// The policy every organisation starts with: public destinations only.
    #[must_use]
    pub fn from_limits(limits: &EgressDeliveryLimits) -> Self {
        Self {
            allowed_internal_ranges: Vec::new(),
            host_constraints: Vec::new(),
            host_constraints_blocked: false,
            request_timeout: Duration::from_millis(limits.request_timeout_ms),
            smtp_timeout: Duration::from_millis(limits.smtp_timeout_ms),
            max_response_bytes: limits.max_response_bytes,
            custom_tls_roots: Vec::new(),
        }
    }

    /// `from_limits` over the limits built into this binary.
    pub fn embedded() -> Result<Self, EgressError> {
        embedded_limits().map(Self::from_limits)
    }

    /// The embedded policy with an organisation's settings applied.
    pub fn for_org(settings: &OrgEgressSettings) -> Result<Self, EgressError> {
        let limits = embedded_limits()?;
        Self::from_limits(limits).with_org_settings(settings, limits)
    }

    /// Applies an organisation's settings, refusing any value outside the limits' bounds.
    pub fn with_org_settings(
        mut self,
        settings: &OrgEgressSettings,
        limits: &EgressDeliveryLimits,
    ) -> Result<Self, EgressError> {
        self.allowed_internal_ranges = parse_allowed_ranges(settings, limits)?;
        if let Some(ms) = settings.request_timeout_ms {
            self.request_timeout = bounded_timeout("request_timeout_ms", ms, limits)?;
        }
        if let Some(ms) = settings.smtp_timeout_ms {
            self.smtp_timeout = bounded_timeout("smtp_timeout_ms", ms, limits)?;
        }
        Ok(self)
    }

    /// Intersects existing host constraints with additional suffixes, never widening the policy.
    #[must_use]
    pub fn with_host_constraints(mut self, host_constraints: Vec<String>) -> Self {
        if self.host_constraints_blocked {
            return self;
        }
        if self.host_constraints.is_empty() {
            self.host_constraints = host_constraints;
            return self;
        }
        if host_constraints.is_empty() {
            return self;
        }
        let narrowed = intersect_host_suffixes(&self.host_constraints, &host_constraints);
        if narrowed.is_empty() {
            self.host_constraints.clear();
            self.host_constraints_blocked = true;
        } else {
            self.host_constraints = narrowed;
        }
        self
    }

    /// Narrows existing host constraints with `additional`, failing closed if the sets are disjoint.
    pub fn try_narrow_host_constraints(
        mut self,
        additional: &[String],
    ) -> Result<Self, EgressError> {
        if self.host_constraints_blocked {
            return Err(EgressError::Denied(
                "host constraint intersection left no permitted hosts".to_owned(),
            ));
        }
        if additional.is_empty() {
            return Ok(self);
        }
        if self.host_constraints.is_empty() {
            self.host_constraints = additional.to_vec();
            return Ok(self);
        }
        let narrowed = intersect_host_suffixes(&self.host_constraints, additional);
        if narrowed.is_empty() {
            return Err(EgressError::Denied(
                "host constraints do not intersect existing egress policy".to_owned(),
            ));
        }
        self.host_constraints = narrowed;
        Ok(self)
    }

    /// Shortens the request timeout to at most `cap`, for callers with a tighter budget.
    #[must_use]
    pub fn with_request_timeout_cap(mut self, cap: Duration) -> Self {
        self.request_timeout = self.request_timeout.min(cap);
        self
    }

    /// Shrinks the response size cap to at most `cap`, for callers fetching bounded metadata documents.
    #[must_use]
    pub fn with_max_response_bytes_cap(mut self, cap: usize) -> Self {
        self.max_response_bytes = self.max_response_bytes.min(cap);
        self
    }

    /// Adds PEM root CA certificates for TLS endpoints; configured roots replace platform trust.
    pub fn with_custom_ca_pem(mut self, ca_pem: &[u8]) -> Result<Self, EgressError> {
        self.custom_tls_roots.extend(parse_pem_ca_roots(ca_pem)?);
        Ok(self)
    }

    /// Returns a custom TLS client config when private CA roots were supplied.
    pub fn tls_client_config(&self) -> Result<Option<Arc<ClientConfig>>, EgressError> {
        if self.custom_tls_roots.is_empty() {
            Ok(None)
        } else {
            tls_client_config_with_roots(&self.custom_tls_roots).map(Some)
        }
    }

    #[must_use]
    pub fn host_constraints(&self) -> &[String] {
        &self.host_constraints
    }

    #[must_use]
    pub fn host_constraints_blocked(&self) -> bool {
        self.host_constraints_blocked
    }

    #[must_use]
    pub fn allowed_internal_ranges(&self) -> &[IpNet] {
        &self.allowed_internal_ranges
    }

    #[must_use]
    pub fn has_custom_tls_roots(&self) -> bool {
        !self.custom_tls_roots.is_empty()
    }

    /// Raw DER bytes for each configured custom root CA certificate.
    pub fn custom_tls_roots_der(&self) -> impl Iterator<Item = &[u8]> {
        self.custom_tls_roots.iter().map(CertificateDer::as_ref)
    }

    #[must_use]
    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    #[must_use]
    pub fn smtp_timeout(&self) -> Duration {
        self.smtp_timeout
    }

    #[must_use]
    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// True when the organisation allowed at least one internal range.
    #[must_use]
    pub fn has_allowed_internal_ranges(&self) -> bool {
        !self.allowed_internal_ranges.is_empty()
    }

    /// True when `ip` is internal and sits inside a range the organisation allowed.
    #[must_use]
    pub fn allows_internal(&self, ip: IpAddr) -> bool {
        is_internal_ip(ip)
            && self
                .allowed_internal_ranges
                .iter()
                .any(|net| net.contains(&ip))
    }

    /// True when a delivery may connect to `ip`.
    #[must_use]
    pub fn permits_ip(&self, ip: IpAddr) -> bool {
        !is_metadata_ip(ip) && (!is_internal_ip(ip) || self.allows_internal(ip))
    }
}

pub(crate) fn embedded_limits_config() -> Result<&'static LimitsConfig, EgressError> {
    EMBEDDED_LIMITS
        .as_ref()
        .map_err(|detail| EgressError::Settings(format!("embedded limits unusable: {detail}")))
}

fn embedded_limits() -> Result<&'static EgressDeliveryLimits, EgressError> {
    embedded_limits_config().map(|cfg| &cfg.egress.delivery)
}

fn parse_allowed_ranges(
    settings: &OrgEgressSettings,
    limits: &EgressDeliveryLimits,
) -> Result<Vec<IpNet>, EgressError> {
    if settings.allowed_internal_ranges.len() > limits.max_allowed_internal_ranges {
        return Err(EgressError::Settings(format!(
            "at most {} allowed internal ranges",
            limits.max_allowed_internal_ranges
        )));
    }
    settings
        .allowed_internal_ranges
        .iter()
        .map(|raw| {
            let net: IpNet = raw.trim().parse().map_err(|_| {
                EgressError::Settings(format!("allowed internal range `{raw}` is not a CIDR"))
            })?;
            let min_prefix = match net {
                IpNet::V4(_) => limits.min_allowed_range_prefix_v4,
                IpNet::V6(_) => limits.min_allowed_range_prefix_v6,
            };
            if net.prefix_len() < min_prefix {
                return Err(EgressError::Settings(format!(
                    "allowed internal range `{raw}` is wider than /{min_prefix}"
                )));
            }
            let carries_ipv4 = matches!(net, IpNet::V6(v6) if overlaps_ipv4_carrying_v6(&v6));
            if carries_ipv4 || !is_internal_ip(net.network()) || !is_internal_ip(net.broadcast()) {
                return Err(EgressError::Settings(format!(
                    "allowed internal range `{raw}` reaches public address space"
                )));
            }
            Ok(net.trunc())
        })
        .collect()
}

fn bounded_timeout(
    key: &str,
    ms: u64,
    limits: &EgressDeliveryLimits,
) -> Result<Duration, EgressError> {
    if (limits.min_timeout_ms..=limits.max_timeout_ms).contains(&ms) {
        Ok(Duration::from_millis(ms))
    } else {
        Err(EgressError::Settings(format!(
            "{key} must lie in {}..={}",
            limits.min_timeout_ms, limits.max_timeout_ms
        )))
    }
}

fn intersect_host_suffixes(base: &[String], extra: &[String]) -> Vec<String> {
    let mut narrowed = Vec::new();
    for candidate in extra {
        if base
            .iter()
            .any(|allowed| matches_dns_suffix(candidate, allowed))
        {
            push_unique_ci(&mut narrowed, candidate);
        }
    }
    for candidate in base {
        if extra
            .iter()
            .any(|allowed| matches_dns_suffix(candidate, allowed))
        {
            push_unique_ci(&mut narrowed, candidate);
        }
    }
    narrowed
}

fn push_unique_ci(out: &mut Vec<String>, value: &str) {
    if !out
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(value))
    {
        out.push(value.to_owned());
    }
}
