// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![deny(clippy::arithmetic_side_effects)]

//! Sticky 24-hour transport ladder cache and egress dial plan/mode types (`D-22`).

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::allowlist::{AllowEntry, ValidatedProxyHost};
use crate::error::{OfflineReason, UplinkHealthCondition};
use crate::proxy_resolver::{ProxyAuthHeader, ProxyScheme, ProxySelection};

/// Default sticky cache window for egress ladder probing (24 hours).
pub const DEFAULT_LADDER_TTL_MS: u64 = 86_400_000;

/// Egress operating mode for `grdr-uplink`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// Standard fleet mode enforcing strict private/SSRF destination blocks.
    Standard,
    /// Strict isolated mode (`P16` / `network.mode = "isolated"`): drops all default origins.
    Isolated { allow_list: Vec<AllowEntry> },
}

/// Purpose for an outbound dial request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DialPurpose {
    FleetControl,
    FleetPush,
    ArtifactDownload,
    ThreatFeed,
    Lookup,
    DirectorySync,
}

/// Transport fallback ladder rung ordered from cleanest to most restricted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportRung {
    Http3Direct = 0,
    Http2Direct = 1,
    Http11Tls = 2,
    ExplicitProxyHttp11 = 3,
    DegradedBlocked = 4,
}

/// Pinning validation posture observed on the active network segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinVerification {
    SpkiPinVerified,
    SystemRootFallback,
}

/// Middlebox or TLS inspection classification observed along a path.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkCondition {
    Normal,
    TlsInspected { issuer: String },
    MtlsRequired,
    RestrictiveFirewall,
}

/// Network fingerprint key (gateway MAC hash + DNS suffix) for 24h ladder caching.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkFingerprint {
    pub gateway_mac_hash: String,
    pub dns_suffix: String,
}

/// Sticky cached ladder state for one network fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LadderCacheEntry {
    pub rung: TransportRung,
    pub condition: NetworkCondition,
    pub pin: PinVerification,
    pub kex: String,
    pub push_channel: String,
    pub expires_at_mono_ms: u64,
}

/// Target metadata supplied at dial/resolve time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialTarget {
    pub uri: String,
    pub purpose: DialPurpose,
    pub resolved_ips: Vec<IpAddr>,
}

/// Resolved and policy-checked proxy endpoint cached inside [`ValidatedDialPlan`] so dialer
/// client construction never re-resolves or drifts from the authorized dial plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedProxyEndpoint {
    pub(crate) scheme: ProxyScheme,
    pub(crate) host: ValidatedProxyHost,
    pub(crate) ip: IpAddr,
    pub(crate) port: u16,
    pub(crate) auth: ProxyAuthHeader,
}

/// Authorized dial plan pinning resolved target and proxy IPs for `reqwest::Client::builder().resolve(...)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedDialPlan {
    pub host: String,
    pub port: u16,
    pub selected_ip: Option<IpAddr>,
    pub selected_proxy_ip: Option<IpAddr>,
    pub proxy: ProxySelection,
    pub rung: TransportRung,
    pub health: UplinkHealthCondition,
    pub resolved_proxy: Option<ResolvedProxyEndpoint>,
}

impl NetworkFingerprint {
    /// Canonical stable lookup key without leaking raw local network names.
    #[must_use]
    pub fn key(&self) -> String {
        format!("{}:{}", self.gateway_mac_hash, self.dns_suffix)
    }
}

pub(crate) fn insert_ladder_probe(
    cache: &mut BTreeMap<NetworkFingerprint, LadderCacheEntry>,
    fingerprint: NetworkFingerprint,
    entry: LadderCacheEntry,
) -> UplinkHealthCondition {
    let degraded = entry.rung > TransportRung::Http2Direct
        || matches!(entry.condition, NetworkCondition::TlsInspected { .. })
        || matches!(entry.pin, PinVerification::SystemRootFallback);
    let rung = entry.rung;
    cache.insert(fingerprint, entry);

    if rung == TransportRung::DegradedBlocked {
        UplinkHealthCondition::UplinkOffline(OfflineReason::TlsHandshakeFailed)
    } else if degraded {
        UplinkHealthCondition::UplinkDowngraded
    } else {
        UplinkHealthCondition::Healthy
    }
}

pub(crate) fn push_channel_for_rung(rung: TransportRung) -> String {
    match rung {
        TransportRung::Http3Direct | TransportRung::Http2Direct => "subscribe",
        TransportRung::Http11Tls | TransportRung::ExplicitProxyHttp11 => "long_poll",
        TransportRung::DegradedBlocked => "none",
    }
    .to_string()
}
